use crate::{
    error::{ProtoError, ProtoResult},
    types::{Did, ServiceId},
};
use chrono::{DateTime, Timelike, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::identity::XipIdentity;
use crate::sdf::{self, Context, Object, Registry, SdfError, Value};

/// A v1 signature is `SDF_SIG_PREFIX` + the SDF/1 base64url signature. A legacy
/// (bs58) signature never contains `:`, so the two cannot be confused.
pub const SDF_SIG_PREFIX: &str = "sdf1:";

/// The release that stops verifying legacy (pre-SDF/1) signatures (XIP-1, captain
/// 2026-11-09: dual-verify for one release).
pub const LEGACY_REMOVED_IN: &str = "0.2.0";

/// Which signed form a verified token or envelope used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigFormat {
    /// SDF/1 (`xip.cap` v1 / `xip.envelope` v1).
    Sdf1,
    /// The pre-SDF/1 concatenated bytes. Accepted, and logged, until
    /// [`LEGACY_REMOVED_IN`].
    Legacy,
}

pub(crate) fn sdf_err(e: SdfError) -> ProtoError {
    match e {
        SdfError::Expired | SdfError::NotYetValid | SdfError::FutureIat => {
            ProtoError::ExpiredToken(format!("{}: {e:?}", e.code()))
        }
        _ => ProtoError::InvalidSignature(format!("{}: {e:?}", e.code())),
    }
}

/// XIP capability token — core wire type carried inside `XipEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub id: String,
    pub aud: Did,
    pub iss: Did,
    pub capability: String,
    pub scope: CapabilityScope,
    pub exp: Option<DateTime<Utc>>,
    pub nbf: Option<DateTime<Utc>>,
    pub iat: DateTime<Utc>,
    pub metadata: HashMap<String, serde_json::Value>,
    pub sig: String,
}

/// Scope of a capability grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum CapabilityScope {
    Global,
    Service(ServiceId),
    Resource(String),
    Path(String),
    Network(NetworkScope),
    Custom(HashMap<String, serde_json::Value>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkScope {
    pub host: String,
    pub port: Option<(u16, u16)>,
    pub protocol: String,
}

impl CapabilityToken {
    /// `exp` is required: an `xip.cap` v1 token always expires (XIP-1 D5, captain
    /// 2026-11-09; there is no default lifetime).
    pub fn new(
        aud: Did,
        iss: Did,
        capability: impl Into<String>,
        scope: CapabilityScope,
        exp: DateTime<Utc>,
        signing_key: &SigningKey,
    ) -> ProtoResult<Self> {
        let id = generate_token_id();
        let iat = Utc::now();

        let mut token = Self {
            id,
            aud,
            iss,
            capability: capability.into(),
            scope,
            exp: Some(exp),
            nbf: None,
            iat,
            metadata: HashMap::new(),
            sig: String::new(),
        };

        token.sign(signing_key)?;
        Ok(token)
    }

    /// Sign as SDF/1 `xip.cap` v1. The key must be `iss`'s; Path/Network/Custom
    /// scopes, non-string metadata and a missing `exp` are refused (XIP-1).
    /// SDF/1 signs whole seconds, so the sub-second part of `iat`/`exp`/`nbf` is
    /// dropped first.
    pub fn sign(&mut self, signing_key: &SigningKey) -> ProtoResult<()> {
        self.iat = whole_seconds(self.iat);
        self.exp = self.exp.map(whole_seconds);
        self.nbf = self.nbf.map(whole_seconds);
        let payload = self.to_sdf()?;
        let me = XipIdentity::from_signing_key_bytes(signing_key.to_bytes());
        let signed = sdf::sign(&Registry::sdf_v1(), &payload, &me).map_err(|e| {
            ProtoError::InvalidCapability(format!("xip.cap v1: {}: {e:?}", e.code()))
        })?;
        let sig = signed["sigs"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|e| match e {
                Value::Object(o) => o.get("sig").and_then(Value::as_str),
                _ => None,
            });
        self.sig = format!(
            "{SDF_SIG_PREFIX}{}",
            sig.expect("sdf::sign appends a signature")
        );
        Ok(())
    }

    /// The `xip.cap` v1 payload (no `sigs`) this token signs: SIGNING-SPEC §13.
    pub fn to_sdf(&self) -> ProtoResult<Object> {
        let refuse = |m: String| ProtoError::InvalidCapability(format!("xip.cap v1 {m}"));
        let scope = match &self.scope {
            CapabilityScope::Global => "*".to_string(),
            CapabilityScope::Service(s) => format!("service:{s}"),
            CapabilityScope::Resource(r) => format!("resource:{r}"),
            other => {
                return Err(refuse(format!(
                    "has no {other:?} scope: only Global, Service and Resource (XIP-3)"
                )))
            }
        };
        let exp = self.exp.ok_or_else(|| refuse("needs exp".into()))?;
        for (name, t) in [
            ("iat", Some(self.iat)),
            ("exp", self.exp),
            ("nbf", self.nbf),
        ] {
            if t.is_some_and(|t| t.timestamp_subsec_nanos() != 0) {
                return Err(refuse(format!(
                    "signs whole seconds: {name} has a sub-second part"
                )));
            }
        }
        let mut meta = Object::new();
        for (k, v) in &self.metadata {
            let s = v
                .as_str()
                .ok_or_else(|| refuse(format!("metadata values are strings: {k:?} is not")))?;
            meta.insert(k.clone(), Value::String(s.to_string()));
        }
        let mut o = Object::new();
        let mut put = |k: &str, v: Value| {
            o.insert(k.to_string(), v);
        };
        put("type", Value::String("xip.cap".into()));
        put("v", Value::Int(1));
        put("iss", Value::String(self.iss.clone()));
        put("iat", Value::Int(self.iat.timestamp()));
        put("aud", Value::String(self.aud.clone()));
        put("cap", Value::String(self.capability.clone()));
        put("scope", Value::String(scope));
        put("exp", Value::Int(exp.timestamp()));
        if let Some(nbf) = self.nbf {
            put("nbf", Value::Int(nbf.timestamp()));
        }
        put("jti", Value::String(self.id.clone()));
        put("meta", Value::Object(meta));
        Ok(o)
    }

    /// The full `xip.cap` v1 document (payload + `sigs`), as an envelope embeds it.
    pub(crate) fn to_sdf_doc(&self) -> ProtoResult<Option<Object>> {
        let Some(sig) = self.sig.strip_prefix(SDF_SIG_PREFIX) else {
            return Ok(None);
        };
        let mut doc = self.to_sdf()?;
        let entry = Object::from([
            ("by".to_string(), Value::String(self.iss.clone())),
            ("sig".to_string(), Value::String(sig.to_string())),
        ]);
        doc.insert("sigs".into(), Value::Array(vec![Value::Object(entry)]));
        Ok(Some(doc))
    }

    /// Verify against `verifying_key`, which must be `iss`'s, at the current time.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> ProtoResult<()> {
        self.verify_format(verifying_key, Utc::now()).map(|_| ())
    }

    /// Verify and say which form matched. SDF/1: SIGNING-SPEC §9 with the key as
    /// the only anchor, so the key must be `iss`'s and `exp`/`nbf`/`iat` are checked
    /// at `now`. Legacy: the old bytes, time-blind as before, logged at warn; it
    /// stops being accepted in [`LEGACY_REMOVED_IN`].
    pub fn verify_format(
        &self,
        verifying_key: &VerifyingKey,
        now: DateTime<Utc>,
    ) -> ProtoResult<SigFormat> {
        if let Some(doc) = self.to_sdf_doc()? {
            let me = sdf::did_from_key(verifying_key);
            if self.iss != me {
                return Err(ProtoError::InvalidSignature(
                    "unauthorised-signer: the key is not iss's".into(),
                ));
            }
            let bytes = sdf::to_jcs(&doc).map_err(sdf_err)?;
            sdf::verify(
                &bytes,
                "xip.cap",
                &Registry::sdf_v1(),
                &Context::new().anchor(me),
                now.timestamp(),
            )
            .map_err(sdf_err)?;
            return Ok(SigFormat::Sdf1);
        }
        self.verify_legacy(verifying_key)?;
        log::warn!(
            "xip-core: capability token {} verified with a legacy signature; re-issue it, legacy is refused from {LEGACY_REMOVED_IN}",
            self.id
        );
        Ok(SigFormat::Legacy)
    }

    fn verify_legacy(&self, verifying_key: &VerifyingKey) -> ProtoResult<()> {
        let message = self.to_signable_bytes()?;
        let signature_bytes = bs58::decode(&self.sig).into_vec().map_err(|e| {
            ProtoError::InvalidSignature(format!("invalid signature encoding: {e}"))
        })?;

        let signature_bytes_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| ProtoError::InvalidSignature("signature must be 64 bytes".to_string()))?;
        let signature = Ed25519Signature::from_bytes(&signature_bytes_array);

        verifying_key.verify(&message, &signature).map_err(|e| {
            ProtoError::InvalidSignature(format!("signature verification failed: {e}"))
        })
    }

    pub fn is_valid(&self, current_time: Option<DateTime<Utc>>) -> ProtoResult<()> {
        let now = current_time.unwrap_or_else(Utc::now);

        if let Some(nbf) = self.nbf {
            if now < nbf {
                return Err(ProtoError::ExpiredToken(format!(
                    "token not yet valid (nbf: {nbf})"
                )));
            }
        }

        if let Some(exp) = self.exp {
            if now > exp {
                return Err(ProtoError::ExpiredToken(format!(
                    "token expired (exp: {exp})"
                )));
            }
        }

        Ok(())
    }

    pub fn grants_capability(&self, capability: &str, scope: &CapabilityScope) -> bool {
        if self.capability != capability {
            return false;
        }
        match (&self.scope, scope) {
            (CapabilityScope::Global, _) => true,
            (CapabilityScope::Service(a), CapabilityScope::Service(b)) => a == b,
            (CapabilityScope::Resource(a), CapabilityScope::Resource(b)) => a == b,
            (CapabilityScope::Path(a), CapabilityScope::Path(b)) => b.starts_with(a),
            (CapabilityScope::Network(a), CapabilityScope::Network(b)) => a.matches(b),
            (CapabilityScope::Custom(a), CapabilityScope::Custom(b)) => {
                a.iter().all(|(k, v)| b.get(k).is_some_and(|bv| bv == v))
            }
            _ => false,
        }
    }

    pub fn with_expiration(mut self, exp: DateTime<Utc>) -> Self {
        self.exp = Some(exp);
        self
    }

    pub fn with_not_before(mut self, nbf: DateTime<Utc>) -> Self {
        self.nbf = Some(nbf);
        self
    }

    pub fn with_metadata(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }

    pub fn capability(&self) -> &str {
        &self.capability
    }

    pub fn scope(&self) -> &CapabilityScope {
        &self.scope
    }

    pub fn audience(&self) -> &Did {
        &self.aud
    }

    pub fn issuer(&self) -> &Did {
        &self.iss
    }

    /// The legacy (pre-SDF/1) signed bytes, kept only to verify old tokens until
    /// [`LEGACY_REMOVED_IN`].
    fn to_signable_bytes(&self) -> ProtoResult<Vec<u8>> {
        let sorted_metadata: std::collections::BTreeMap<_, _> = self.metadata.iter().collect();

        let canonical = format!(
            "{}{}{}{}{}{}{}{}{}",
            self.id,
            self.aud,
            self.iss,
            self.capability,
            serde_json::to_string(&self.scope)?,
            serde_json::to_string(&self.exp)?,
            serde_json::to_string(&self.nbf)?,
            serde_json::to_string(&self.iat)?,
            serde_json::to_string(&sorted_metadata)?,
        );

        Ok(canonical.into_bytes())
    }
}

impl NetworkScope {
    pub fn new(host: impl Into<String>, protocol: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: None,
            protocol: protocol.into(),
        }
    }

    pub fn with_port_range(mut self, start: u16, end: u16) -> Self {
        self.port = Some((start, end));
        self
    }

    pub fn matches(&self, other: &NetworkScope) -> bool {
        if !self.host_matches(&other.host) {
            return false;
        }
        if self.protocol != other.protocol {
            return false;
        }
        if let Some((start, end)) = self.port {
            if let Some(other_port) = other.port {
                return other_port.0 >= start && other_port.1 <= end;
            } else {
                return false;
            }
        }
        true
    }

    fn host_matches(&self, other_host: &str) -> bool {
        if self.host == "*" || self.host == other_host {
            return true;
        }
        if self.host.ends_with('*') {
            let prefix = &self.host[..self.host.len() - 1];
            return other_host.starts_with(prefix);
        }
        false
    }
}

/// Builder for constructing signed capability tokens.
pub struct CapabilityTokenBuilder {
    aud: Did,
    iss: Did,
    capability: String,
    scope: CapabilityScope,
    exp: Option<DateTime<Utc>>,
    nbf: Option<DateTime<Utc>>,
    metadata: HashMap<String, serde_json::Value>,
}

impl CapabilityTokenBuilder {
    pub fn new(aud: Did, iss: Did, capability: impl Into<String>, scope: CapabilityScope) -> Self {
        Self {
            aud,
            iss,
            capability: capability.into(),
            scope,
            exp: None,
            nbf: None,
            metadata: HashMap::new(),
        }
    }

    pub fn expires_at(mut self, exp: DateTime<Utc>) -> Self {
        self.exp = Some(exp);
        self
    }

    pub fn not_before(mut self, nbf: DateTime<Utc>) -> Self {
        self.nbf = Some(nbf);
        self
    }

    pub fn with_metadata(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }

    pub fn build(self, signing_key: &SigningKey) -> ProtoResult<CapabilityToken> {
        let mut token = CapabilityToken {
            id: generate_token_id(),
            aud: self.aud,
            iss: self.iss,
            capability: self.capability,
            scope: self.scope,
            exp: self.exp,
            nbf: self.nbf,
            iat: Utc::now(),
            metadata: self.metadata,
            sig: String::new(),
        };
        token.sign(signing_key)?;
        Ok(token)
    }
}

fn whole_seconds(t: DateTime<Utc>) -> DateTime<Utc> {
    t.with_nanosecond(0).expect("0 is a valid nanosecond")
}

/// A delegated capability chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenDelegation {
    pub id: String,
    pub original_token: CapabilityToken,
    pub delegated_token: CapabilityToken,
    pub delegated_at: DateTime<Utc>,
    pub depth: u32,
}

impl TokenDelegation {
    pub fn new(
        original_token: CapabilityToken,
        delegated_token: CapabilityToken,
        depth: u32,
    ) -> Self {
        Self {
            id: generate_delegation_id(),
            original_token,
            delegated_token,
            delegated_at: Utc::now(),
            depth,
        }
    }

    pub fn validate_chain(
        &self,
        issuer_key: &VerifyingKey,
        delegating_key: &VerifyingKey,
    ) -> ProtoResult<()> {
        self.original_token.verify(issuer_key)?;
        self.delegated_token.verify(delegating_key)?;

        if self.original_token.capability != self.delegated_token.capability {
            return Err(ProtoError::InvalidCapability(
                "delegated capability must match original".to_string(),
            ));
        }

        if !self
            .original_token
            .scope
            .grants_scope(&self.delegated_token.scope)
        {
            return Err(ProtoError::InvalidCapability(
                "delegated scope cannot be broader than original".to_string(),
            ));
        }

        if let Some(original_exp) = self.original_token.exp {
            if let Some(delegated_exp) = self.delegated_token.exp {
                if delegated_exp > original_exp {
                    return Err(ProtoError::InvalidCapability(
                        "delegated token cannot expire after original".to_string(),
                    ));
                }
            }
        }

        Ok(())
    }
}

impl CapabilityScope {
    pub fn grants_scope(&self, other: &CapabilityScope) -> bool {
        match (self, other) {
            (CapabilityScope::Global, _) => true,
            (CapabilityScope::Service(a), CapabilityScope::Service(b)) => a == b,
            (CapabilityScope::Resource(a), CapabilityScope::Resource(b)) => a == b,
            (CapabilityScope::Path(a), CapabilityScope::Path(b)) => b.starts_with(a),
            (CapabilityScope::Network(a), CapabilityScope::Network(b)) => a.matches(b),
            (CapabilityScope::Custom(a), CapabilityScope::Custom(b)) => {
                a.iter().all(|(k, v)| b.get(k).is_some_and(|bv| bv == v))
            }
            _ => false,
        }
    }
}

/// Mint a signed capability token with Global scope and 5-minute expiry.
///
/// Rung-(a) bootstrap helper: caller may self-issue (`aud == iss`) when the service
/// has not yet issued an out-of-band token.
pub fn mint_capability_token(
    aud: &str,
    iss: &str,
    capability: &str,
    signing_key: &SigningKey,
) -> ProtoResult<CapabilityToken> {
    CapabilityTokenBuilder::new(
        aud.to_string(),
        iss.to_string(),
        capability,
        CapabilityScope::Global,
    )
    .expires_at(Utc::now() + chrono::Duration::minutes(5))
    .build(signing_key)
}

fn generate_token_id() -> String {
    use rand::Rng;
    let id: u64 = rand::thread_rng().gen();
    format!("token_{id:016x}")
}

fn generate_delegation_id() -> String {
    use rand::Rng;
    let id: u64 = rand::thread_rng().gen();
    format!("delegation_{id:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::XipIdentity;

    fn exp() -> DateTime<Utc> {
        Utc::now() + chrono::Duration::hours(1)
    }

    #[test]
    fn test_capability_token_creation() {
        let (alice, notes) = (XipIdentity::generate(), XipIdentity::generate());
        let token = CapabilityToken::new(
            alice.did().to_string(),
            notes.did().to_string(),
            "notes.read",
            CapabilityScope::Global,
            exp(),
            notes.signing_key(),
        )
        .unwrap();

        assert_eq!(token.aud, alice.did());
        assert_eq!(token.iss, notes.did());
        assert_eq!(token.capability, "notes.read");
        assert!(token.verify(notes.verifying_key()).is_ok());
    }

    #[test]
    fn test_capability_scope_matching() {
        let global = CapabilityScope::Global;
        let service = CapabilityScope::Service("notes".to_string());
        let path = CapabilityScope::Path("/docs/".to_string());

        assert!(global.grants_scope(&service));
        assert!(global.grants_scope(&path));
        assert!(service.grants_scope(&CapabilityScope::Service("notes".to_string())));
        assert!(!service.grants_scope(&CapabilityScope::Service("other".to_string())));
        assert!(path.grants_scope(&CapabilityScope::Path("/docs/spec.md".to_string())));
        assert!(!path.grants_scope(&CapabilityScope::Path("/other/file.md".to_string())));
    }

    #[test]
    fn test_token_delegation() {
        let (notes, alice, bob) = (
            XipIdentity::generate(),
            XipIdentity::generate(),
            XipIdentity::generate(),
        );
        let exp = exp();
        let exp = || exp; // one expiry: a delegated token may not outlive the original

        let original = CapabilityToken::new(
            alice.did().to_string(),
            notes.did().to_string(),
            "notes.read",
            CapabilityScope::Global,
            exp(),
            notes.signing_key(),
        )
        .unwrap();

        let delegated = CapabilityToken::new(
            bob.did().to_string(),
            alice.did().to_string(),
            "notes.read",
            CapabilityScope::Service("notes".to_string()),
            exp(),
            alice.signing_key(),
        )
        .unwrap();

        let delegation = TokenDelegation::new(original, delegated, 1);
        assert!(delegation
            .validate_chain(notes.verifying_key(), alice.verifying_key())
            .is_ok());
    }
}
