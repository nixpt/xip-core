/// How far a legacy-signed envelope's `ts` may be from the verifier's clock, either
/// way. Legacy signatures do not bind field boundaries, so a short window is what
/// stops a captured envelope being replayed with `ts` digits moved into the nonce
/// (review S2). The value is the captain's (2026-11-09); 0.2.0 removes legacy.
pub const LEGACY_ENVELOPE_MAX_SKEW_SECS: i64 = 300;

use crate::capability::{sdf_err, SigFormat, LEGACY_REMOVED_IN, SDF_SIG_PREFIX};
use crate::identity::XipIdentity;
use crate::sdf::{self, encoding, Context, JsonError, Object, Registry, Value};
use crate::{
    capability::CapabilityToken,
    constraints::CapabilityConstraints,
    error::{ProtoError, ProtoResult},
    invocation::InvocationType,
    types::{Did, MessageId, Nonce, Signature, Timestamp},
    XIP_PROTOCOL_VERSION,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Signed XIP message envelope — the core wire unit on the mesh.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct XipEnvelope {
    /// Protocol version; must equal [`XIP_PROTOCOL_VERSION`] to verify.
    pub xip: String,
    /// Message id, generated at creation.
    pub id: MessageId,
    /// Sender DID. The signing key must be this DID's.
    pub from: Did,
    /// Recipient DID.
    pub to: Did,
    /// Invocation kind and capability name; flattened into the envelope as `type` and `cap`.
    #[serde(flatten)]
    pub invocation: InvocationType,
    /// Payload. Signed as the SHA-256 of its canonical JSON bytes; signing refuses a body holding a float.
    pub body: serde_json::Value,
    /// Optional capability token; omitted from the wire when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_token: Option<CapabilityToken>,
    /// Capability constraints claimed for this invocation.
    /// Omitted from the wire when absent (skip + default) so the CBOR codec never
    /// sees a `null` here — see [`crate::constraints`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "mycelium_constraints"
    )]
    pub constraints: Option<CapabilityConstraints>,
    /// Per-message nonce, generated at creation.
    pub nonce: Nonce,
    /// Creation time, unix seconds. Signed as `iat`.
    pub ts: Timestamp,
    /// Signature over the message by `from`: `sdf1:` plus base64url, or a bs58 legacy signature.
    pub sig: Signature,
}

/// Unsigned XIP message (pre-signature canonical form).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct XipMessage {
    /// Protocol version; must equal [`XIP_PROTOCOL_VERSION`] to verify.
    pub xip: String,
    /// Message id.
    pub id: MessageId,
    /// Sender DID. The signing key must be this DID's.
    pub from: Did,
    /// Recipient DID.
    pub to: Did,
    /// Invocation kind and capability name; flattened into the message as `type` and `cap`.
    #[serde(flatten)]
    pub invocation: InvocationType,
    /// Payload. Signed as the SHA-256 of its canonical JSON bytes; signing refuses a body holding a float.
    pub body: serde_json::Value,
    /// Optional capability token; omitted from the wire when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_token: Option<CapabilityToken>,
    /// Optional constraint claim, bound into the signature when present.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "mycelium_constraints"
    )]
    pub constraints: Option<CapabilityConstraints>,
    /// Per-message nonce.
    pub nonce: Nonce,
    /// Creation time, unix seconds. Signed as `iat`.
    pub ts: Timestamp,
}

impl XipEnvelope {
    /// Build and sign an envelope with no constraints. The id, nonce and `ts` are generated; `signing_key` must be `from`'s. See [`Self::new_with_constraints`].
    pub fn new(
        from: Did,
        to: Did,
        invocation: InvocationType,
        body: serde_json::Value,
        capability_token: Option<CapabilityToken>,
        signing_key: &SigningKey,
    ) -> ProtoResult<Self> {
        Self::new_with_constraints(
            from,
            to,
            invocation,
            body,
            capability_token,
            None,
            signing_key,
        )
    }

    /// Build a signed envelope carrying Mycelium capability constraints.
    ///
    /// The constraint is part of the signed bytes (when present), so a node can
    /// trust the claimed ceiling came from the caller, not a man-in-the-middle.
    /// [`Self::new`] delegates here with `constraints = None`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_constraints(
        from: Did,
        to: Did,
        invocation: InvocationType,
        body: serde_json::Value,
        capability_token: Option<CapabilityToken>,
        constraints: Option<CapabilityConstraints>,
        signing_key: &SigningKey,
    ) -> ProtoResult<Self> {
        let id = generate_message_id();
        let nonce = generate_nonce();
        let ts = current_timestamp();

        let message = XipMessage {
            xip: XIP_PROTOCOL_VERSION.to_string(),
            id: id.clone(),
            from: from.clone(),
            to: to.clone(),
            invocation: invocation.clone(),
            body: body.clone(),
            capability_token: capability_token.clone(),
            constraints: constraints.clone(),
            nonce: nonce.clone(),
            ts,
        };

        let signature = message.sign(signing_key)?;

        Ok(Self {
            xip: message.xip,
            id,
            from,
            to,
            invocation,
            body,
            capability_token,
            constraints,
            nonce,
            ts,
            sig: signature,
        })
    }

    /// True if `ts` is more than `max_age_secs` (default 300) from now, in either direction.
    pub fn is_expired(&self, max_age_secs: Option<i64>) -> bool {
        let max_age = max_age_secs.unwrap_or(300);
        older_than(current_timestamp(), self.ts, max_age)
    }

    /// The capability name carried by `invocation`.
    pub fn capability(&self) -> &str {
        match &self.invocation {
            InvocationType::Invoke(cap) => cap,
            InvocationType::Stream(cap) => cap,
            InvocationType::Subscribe(cap) => cap,
            InvocationType::Signal(cap) => cap,
        }
    }

    /// The invocation kind as a lowercase string: `invoke`, `stream`, `subscribe` or `signal`.
    pub fn invocation_type(&self) -> &str {
        match &self.invocation {
            InvocationType::Invoke(_) => "invoke",
            InvocationType::Stream(_) => "stream",
            InvocationType::Subscribe(_) => "subscribe",
            InvocationType::Signal(_) => "signal",
        }
    }

    /// Verify against `verifying_key`, which must be `from`'s, at the current time.
    ///
    /// For a legacy-signed envelope this does not tie `from` to the key; the caller must.
    /// Use [`Self::verify_from_did`], which does.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> ProtoResult<()> {
        self.verify_format(verifying_key, Utc::now()).map(|_| ())
    }

    /// Verify against the key `from` names, so the claimed sender is the signer.
    /// Prefer this to [`Self::verify`], which trusts the caller to pass the right key.
    pub fn verify_from_did(&self) -> ProtoResult<()> {
        self.verify(&crate::verifying_key_from_did(&self.from)?)
    }

    /// Verify and say which form matched; see [`XipMessage::verify_format`].
    pub fn verify_format(
        &self,
        verifying_key: &VerifyingKey,
        now: DateTime<Utc>,
    ) -> ProtoResult<SigFormat> {
        self.message().verify_format(verifying_key, &self.sig, now)
    }

    fn message(&self) -> XipMessage {
        XipMessage {
            xip: self.xip.clone(),
            id: self.id.clone(),
            from: self.from.clone(),
            to: self.to.clone(),
            invocation: self.invocation.clone(),
            body: self.body.clone(),
            capability_token: self.capability_token.clone(),
            constraints: self.constraints.clone(),
            nonce: self.nonce.clone(),
            ts: self.ts,
        }
    }
}

impl TryFrom<serde_json::Value> for XipEnvelope {
    type Error = ProtoError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        serde_json::from_value(value).map_err(|e| ProtoError::Serialization(e.to_string()))
    }
}

impl XipMessage {
    /// Sign as SDF/1 `xip.envelope` v1: `SDF_SIG_PREFIX` + the base64url signature.
    /// The key must be `from`'s; a body holding a float is refused (XIP-1 D1).
    pub fn sign(&self, signing_key: &SigningKey) -> ProtoResult<Signature> {
        let payload = self.to_sdf()?;
        let me = XipIdentity::from_signing_key_bytes(signing_key.to_bytes());
        let signed = sdf::sign(&Registry::sdf_v1(), &payload, &me).map_err(|e| {
            ProtoError::InvalidCapability(format!("xip.envelope v1: {}: {e:?}", e.code()))
        })?;
        let sig = signed["sigs"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|e| match e {
                Value::Object(o) => o.get("sig").and_then(Value::as_str),
                _ => None,
            })
            .expect("sdf::sign appends a signature");
        Ok(format!("{SDF_SIG_PREFIX}{sig}"))
    }

    /// The `xip.envelope` v1 payload (no `sigs`) this message signs: SIGNING-SPEC
    /// §13 with the captain's XIP-1 decisions (2026-11-09). `iat` is `ts` (D3); the
    /// body is bound as `body_sha256` of its JCS bytes (D1); `token` is the token's
    /// `xip.cap` document, or its JSON while legacy tokens are accepted; mycelium's
    /// constraints go in `constraints` (D4).
    pub fn to_sdf(&self) -> ProtoResult<Object> {
        let refuse = |m: &str| ProtoError::InvalidCapability(format!("xip.envelope v1: {m}"));
        let jcs = |v: &serde_json::Value, what: &str| -> ProtoResult<Value> {
            Value::from_serde(v).map_err(|e| match e {
                JsonError::Float => refuse(&format!(
                    "{what} holds a float; SDF/1 signs integers only, so send it as a string or bytes"
                )),
                e => refuse(&format!("{what}: {e:?}")),
            })
        };
        let body = jcs(&self.body, "body")?;
        let body_bytes = sdf::json::to_jcs(&body).map_err(|e| refuse(&format!("body: {e:?}")))?;
        let mut o = Object::new();
        let mut put = |k: &str, v: Value| {
            o.insert(k.to_string(), v);
        };
        put("type", Value::String("xip.envelope".into()));
        put("v", Value::Int(1));
        put("from", Value::String(self.from.clone()));
        put("iat", Value::Int(self.ts));
        put("to", Value::String(self.to.clone()));
        put("id", Value::String(self.id.clone()));
        put(
            "invocation",
            jcs(&serde_json::to_value(&self.invocation)?, "invocation")?,
        );
        put(
            "body_sha256",
            Value::String(encoding::sha256_digest(&body_bytes)),
        );
        put("nonce", Value::String(self.nonce.clone()));
        if let Some(t) = &self.capability_token {
            let doc = match t.to_sdf_doc()? {
                Some(doc) => Value::Object(doc),
                // a legacy-signed token, bound as its JSON until LEGACY_REMOVED_IN
                None => jcs(&serde_json::to_value(t)?, "token")?,
            };
            put("token", doc);
        }
        if let Some(c) = &self.constraints {
            put(
                "constraints",
                jcs(&serde_json::to_value(c)?, "constraints")?,
            );
        }
        Ok(o)
    }

    /// Dual verify at the current time; see [`Self::verify_format`].
    pub fn verify_signature(
        &self,
        verifying_key: &VerifyingKey,
        signature_str: &Signature,
    ) -> ProtoResult<()> {
        self.verify_format(verifying_key, signature_str, Utc::now())
            .map(|_| ())
    }

    /// SDF/1: SIGNING-SPEC §9 with the key as the only anchor, so the key must be
    /// `from`'s and `ts` (the document's `iat`) may not be in the future; `xip`
    /// must be [`XIP_PROTOCOL_VERSION`]. Legacy: the old bytes, logged at warn and
    /// refused from [`LEGACY_REMOVED_IN`]; `xip` must also be the protocol version
    /// and `ts` within [`LEGACY_ENVELOPE_MAX_SKEW_SECS`] of `now`, but the key is not
    /// checked against `from` (the legacy bytes cannot bind it).
    pub fn verify_format(
        &self,
        verifying_key: &VerifyingKey,
        signature_str: &Signature,
        now: DateTime<Utc>,
    ) -> ProtoResult<SigFormat> {
        if self.xip != XIP_PROTOCOL_VERSION {
            return Err(ProtoError::InvalidSignature(format!(
                "unsupported xip version {:?}",
                self.xip
            )));
        }
        if let Some(sig) = signature_str.strip_prefix(SDF_SIG_PREFIX) {
            let me = sdf::did_from_key(verifying_key);
            if self.from != me {
                return Err(ProtoError::InvalidSignature(
                    "unauthorised-signer: the key is not from's".into(),
                ));
            }
            let mut doc = self.to_sdf()?;
            let entry = Object::from([
                ("by".to_string(), Value::String(self.from.clone())),
                ("sig".to_string(), Value::String(sig.to_string())),
            ]);
            doc.insert("sigs".into(), Value::Array(vec![Value::Object(entry)]));
            let bytes = sdf::to_jcs(&doc).map_err(sdf_err)?;
            let ctx = Context::new().anchor(me);
            sdf::verify(
                &bytes,
                "xip.envelope",
                &Registry::sdf_v1(),
                &ctx,
                now.timestamp(),
            )
            .map_err(sdf_err)?;
            return Ok(SigFormat::Sdf1);
        }
        if older_than(now.timestamp(), self.ts, LEGACY_ENVELOPE_MAX_SKEW_SECS) {
            return Err(ProtoError::InvalidSignature(format!(
                "legacy envelope outside its window: ts {} is more than {LEGACY_ENVELOPE_MAX_SKEW_SECS} s from now",
                self.ts
            )));
        }
        self.verify_legacy(verifying_key, signature_str)?;
        log::warn!(
            "xip-core: envelope {} from {} verified with a legacy signature; legacy is refused from {LEGACY_REMOVED_IN}",
            self.id,
            self.from
        );
        Ok(SigFormat::Legacy)
    }

    fn verify_legacy(
        &self,
        verifying_key: &VerifyingKey,
        signature_str: &Signature,
    ) -> ProtoResult<()> {
        if verifying_key.is_weak() {
            return Err(ProtoError::InvalidSignature(
                "weak (small-order) public key".into(),
            ));
        }
        let message_bytes = self.to_signable_bytes()?;
        let signature_bytes = bs58::decode(signature_str).into_vec().map_err(|e| {
            ProtoError::InvalidSignature(format!("invalid signature encoding: {e}"))
        })?;

        let signature_bytes_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| ProtoError::InvalidSignature("signature must be 64 bytes".to_string()))?;
        let signature = Ed25519Signature::from_bytes(&signature_bytes_array);

        verifying_key
            .verify_strict(&message_bytes, &signature)
            .map_err(|e| {
                ProtoError::InvalidSignature(format!("signature verification failed: {e}"))
            })
    }

    /// The legacy (pre-SDF/1) signed bytes, kept only to verify old envelopes
    /// until [`LEGACY_REMOVED_IN`].
    pub fn to_signable_bytes(&self) -> ProtoResult<Vec<u8>> {
        let mut canonical = format!(
            "{}{}{}{}{}{}{}{}{}",
            self.xip,
            self.id,
            self.from,
            self.to,
            serde_json::to_string(&self.invocation)?,
            serde_json::to_string(&self.body)?,
            serde_json::to_string(&self.capability_token)?,
            self.nonce,
            self.ts
        );
        // Bind the constraint claim into the signature, but ONLY when
        // present, so envelopes that carry no constraint produce byte-identical
        // canonical input to the pre-constraints form. A `None` here appends nothing
        // (not `"null"`) → existing signatures stay valid across the upgrade and
        // mixed-version meshes don't spuriously fail verification.
        if let Some(constraints) = &self.constraints {
            canonical.push_str(&serde_json::to_string(constraints)?);
        }
        Ok(canonical.into_bytes())
    }
}

fn generate_message_id() -> MessageId {
    use rand::Rng;
    let id: u64 = rand::thread_rng().gen();
    format!("{id:016x}")
}

fn generate_nonce() -> Nonce {
    use rand::Rng;
    let nonce: [u8; 16] = rand::thread_rng().gen();
    bs58::encode(nonce).into_string()
}

fn current_timestamp() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as Timestamp
}

/// `|now - ts| > max`, without overflow for any `ts` a peer sends (a plain
/// subtraction panics on `i64::MIN` in builds with overflow checks).
fn older_than(now: i64, ts: i64, max: i64) -> bool {
    i64::try_from(now.abs_diff(ts)).map_or(true, |d| d > max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::XipIdentity;

    #[test]
    fn test_envelope_creation_and_verify() {
        let alice = XipIdentity::generate();
        let envelope = XipEnvelope::new(
            alice.did().to_string(),
            XipIdentity::generate().did().to_string(),
            InvocationType::Invoke("test.capability".to_string()),
            serde_json::json!({"test": "data"}),
            None,
            alice.signing_key(),
        )
        .unwrap();

        assert_eq!(envelope.xip, XIP_PROTOCOL_VERSION);
        assert_eq!(envelope.from, alice.did());
        assert_eq!(envelope.capability(), "test.capability");
        assert_eq!(envelope.invocation_type(), "invoke");
        assert!(envelope.verify(alice.verifying_key()).is_ok());
    }

    #[test]
    fn test_envelope_verify_wrong_key_fails() {
        let (alice, wrong) = (XipIdentity::generate(), XipIdentity::generate());
        let envelope = XipEnvelope::new(
            alice.did().to_string(),
            wrong.did().to_string(),
            InvocationType::Invoke("test.cap".to_string()),
            serde_json::json!({}),
            None,
            alice.signing_key(),
        )
        .unwrap();

        assert!(envelope.verify(wrong.verifying_key()).is_err());
    }

    #[test]
    fn test_invocation_types_coverage() {
        let a = XipIdentity::generate();

        for (inv, expected_type) in [
            (InvocationType::Invoke("x".into()), "invoke"),
            (InvocationType::Stream("x".into()), "stream"),
            (InvocationType::Subscribe("x".into()), "subscribe"),
            (InvocationType::Signal("x".into()), "signal"),
        ] {
            let env = XipEnvelope::new(
                a.did().into(),
                a.did().into(),
                inv,
                serde_json::json!({}),
                None,
                a.signing_key(),
            )
            .unwrap();
            assert_eq!(env.invocation_type(), expected_type);
        }
    }
}
