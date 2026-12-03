//! **LEGACY, read-only (removed in 0.2.0, [`LEGACY_NAME_REMOVED_IN`]).** The okd
//! RFC-0012-v2 `NameClaim`: parent on the right (`db.alice` is a child of
//! `alice`), base58 signatures, no signed expiry. It stays only so a claim that is
//! already published can still be read and checked during the migration. Outside this
//! crate it can only be deserialized and verified ([`verify_chain`]): the fields and the
//! signing helpers are crate-private. It cannot be
//! minted any more, and `expires_at` is **not authenticated** (the signature does not
//! cover it): never rely on it. New code uses the SDF/1 `xip.name` API in the
//! parent module (owner first, `nixpt.vega` is a child of `nixpt`).
//!
//! `NameClaim` — RFC-0012-v2 named-account claim, wire-compatible with okd.
//!
//! Mirrors `okd_names::NameClaim` (the okd name registry,
//! branch `feat/rfc-0012-v2-named-accounts`) field-for-field so the serde JSON
//! encodings are byte-compatible: a claim minted by the okd registrar
//! deserializes here unchanged, and vice versa.
//!
//! Trust model (self-rooting, no external DID resolution): every claim stores
//! the SUBJECT's public key. A claim's signature is verified against the
//! *issuer's* key, which is derived from the chain — the federation registrar
//! key for a top-level name, the PARENT claim's stored `subject_pubkey` for a
//! subaccount. The whole chain is therefore verifiable from the claims plus
//! one root key, which is exactly what lets a mesh-delivered claim be trusted
//! regardless of who relayed it (the name-connect step).
//!
//! Unlike okd's `NameStore::verify_chain` (which walks its SQLite store),
//! [`verify_chain`] here is a pure function over a caller-supplied slice —
//! mesh-proto has no storage; the resolver fetches the chain from the DHT.

use crate::error::{ProtoError, ProtoResult};
use serde::{Deserialize, Serialize};

/// The release in which this module is removed.
pub const LEGACY_NAME_REMOVED_IN: &str = "0.2.0";

/// A signed name-claim record (RFC-0012-v2). Field names and types mirror
/// okd's `NameClaim` exactly — do not rename or reorder without coordinating
/// with the okd side (serde JSON byte-compatibility is load-bearing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameClaim {
    /// Fully-qualified within the federation, e.g. "db.alice" or "alice".
    pub(crate) name: String,
    /// The DID this name binds to (its sovereign holder).
    pub(crate) subject_did: String,
    /// The subject's Ed25519 public key (z-base58btc multibase, raw 32 bytes —
    /// no multicodec prefix). A subaccount of this name must be signed by this key.
    pub(crate) subject_pubkey: String,
    /// Parent name ("alice" for "db.alice"); "" for a top-level name.
    pub(crate) parent: String,
    /// Who authorized the claim: the registrar for a top-level name, the
    /// parent's owner for a subaccount.
    pub(crate) issuer_did: String,
    /// Ed25519 signature (z-base58btc) over [`canonical_bytes`], by the issuer key.
    pub(crate) sig: String,
    pub(crate) created_at: String,
    pub(crate) expires_at: Option<String>,
}

/// The canonical message an issuer signs to authorize a name binding.
/// Byte-identical to the okd name registry's `canonical_bytes` —
/// domain-separated + deterministic; both signer and verifier derive it
/// identically on both sides of the mesh.
pub(crate) fn canonical_bytes(
    name: &str,
    subject_did: &str,
    subject_pubkey: &str,
    issuer_did: &str,
) -> Vec<u8> {
    format!("openko-name-claim:v1\n{name}\n{subject_did}\n{subject_pubkey}\n{issuer_did}")
        .into_bytes()
}

/// Parent of a name = everything after the first dot. "" if top-level.
/// Mirrors okd `parent_of`.
pub fn parent_of(name: &str) -> String {
    match name.find('.') {
        Some(i) => name[i + 1..].to_string(),
        None => String::new(),
    }
}

/// RFC-0012-v2 naming rules (NEAR-style): 2–64 chars, dot-separated labels of
/// lowercase `[a-z0-9-_]`, no empty/leading/trailing/double-dot labels.
/// Mirrors okd `validate_name`.
pub fn validate_name(name: &str) -> ProtoResult<()> {
    if name.len() < 2 || name.len() > 64 {
        return Err(ProtoError::InvalidName(format!(
            "name '{name}' must be 2-64 characters"
        )));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err(ProtoError::InvalidName(format!(
            "name '{name}' must not start or end with a dot"
        )));
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(ProtoError::InvalidName(format!(
                "name '{name}' has an empty label (no double dots)"
            )));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(ProtoError::InvalidName(format!(
                "label '{label}' has invalid chars (allowed: a-z 0-9 - _)"
            )));
        }
    }
    Ok(())
}

/// Decode a z-base58btc multibase signature (strip `z`, bs58-decode).
/// Mirrors okd `decode_sig`.
pub fn decode_sig(sig_mb: &str) -> ProtoResult<Vec<u8>> {
    let b58 = sig_mb.strip_prefix('z').ok_or_else(|| {
        ProtoError::InvalidSignature("signature not in z-base58btc multibase".to_string())
    })?;
    bs58::decode(b58)
        .into_vec()
        .map_err(|e| ProtoError::InvalidSignature(format!("invalid base58 signature: {e}")))
}

/// Encode a raw Ed25519 signature as z-base58btc multibase (okd's `sig` format).
#[cfg(test)]
pub(crate) fn encode_sig(sig: &[u8]) -> String {
    format!("z{}", bs58::encode(sig).into_string())
}

/// Encode an Ed25519 verifying key as z-base58btc multibase — okd's
/// `public_key_multibase` format: `z` + bs58 of the RAW 32 key bytes. Note
/// this is NOT the `did:key` encoding (no 0xed01 multicodec prefix).
#[cfg(test)]
pub(crate) fn pubkey_to_multibase(key: &ed25519_dalek::VerifyingKey) -> String {
    format!("z{}", bs58::encode(key.as_bytes()).into_string())
}

/// Verify an Ed25519 signature against a z-base58btc multibase public key
/// (raw 32 bytes). Returns false on any decode/parse failure (fail-closed).
/// Mirrors okd `okd_core::did::verify_signature`.
pub fn verify_signature_mb(public_key_multibase: &str, msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    // a raw 32-byte key is 44 base58 characters: bound the work before decoding
    if public_key_multibase.len() > 64 {
        return false;
    }
    let Some(b58) = public_key_multibase.strip_prefix('z') else {
        return false;
    };
    let Ok(pk_bytes) = bs58::decode(b58).into_vec() else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    !vk.is_weak()
        && vk
            .verify_strict(msg, &Signature::from_bytes(&sig_arr))
            .is_ok()
}

impl NameClaim {
    /// Build and sign a legacy claim. **Test-only**: the legacy encoding is
    /// read-only, so nothing outside this crate's tests can mint one.
    #[cfg(test)]
    pub(crate) fn new_signed(
        name: impl Into<String>,
        subject_did: impl Into<String>,
        subject_pubkey: impl Into<String>,
        issuer_did: impl Into<String>,
        created_at: impl Into<String>,
        issuer_key: &ed25519_dalek::SigningKey,
    ) -> Self {
        use ed25519_dalek::Signer;
        let name = name.into();
        let subject_did = subject_did.into();
        let subject_pubkey = subject_pubkey.into();
        let issuer_did = issuer_did.into();
        let msg = canonical_bytes(&name, &subject_did, &subject_pubkey, &issuer_did);
        let sig = encode_sig(&issuer_key.sign(&msg).to_bytes());
        let parent = parent_of(&name);
        Self {
            name,
            subject_did,
            subject_pubkey,
            parent,
            issuer_did,
            sig,
            created_at: created_at.into(),
            expires_at: None,
        }
    }

    /// Verify this claim's signature against the issuer's public key
    /// (z-base58btc multibase, raw 32 bytes). The caller supplies the key per
    /// the chain rule: the registrar key for a top-level name, the parent
    /// claim's `subject_pubkey` for a subaccount — see [`verify_chain`].
    pub fn verify(&self, issuer_pubkey_mb: &str) -> ProtoResult<()> {
        let sig = decode_sig(&self.sig)?;
        let msg = canonical_bytes(
            &self.name,
            &self.subject_did,
            &self.subject_pubkey,
            &self.issuer_did,
        );
        if !verify_signature_mb(issuer_pubkey_mb, &msg, &sig) {
            return Err(ProtoError::InvalidSignature(format!(
                "name claim '{}' is not signed by the authorizing key",
                self.name
            )));
        }
        Ok(())
    }
}

/// Verify a name-claim chain, leaf-first: `claims[0]` is the name being
/// resolved, `claims[i + 1]` is the parent of `claims[i]`, and the last
/// element is a top-level claim whose signature must verify against
/// `root_registrar_pubkey_mb` (the federation registrar key, z-base58btc).
///
/// Same semantics as okd `NameStore::verify_chain`, but over a caller-supplied
/// slice: at each level the ownership link (`issuer_did` == parent's
/// `subject_did`) AND the Ed25519 signature against the issuer's key are
/// checked. Any structural or cryptographic failure rejects the whole chain.
pub fn verify_chain(claims: &[NameClaim], root_registrar_pubkey_mb: &str) -> ProtoResult<()> {
    if claims.is_empty() {
        return Err(ProtoError::InvalidName(
            "empty name-claim chain".to_string(),
        ));
    }
    for (i, claim) in claims.iter().enumerate() {
        validate_name(&claim.name)?;
        // The parent field is NOT covered by the signature (canonical_bytes
        // omits it), so never trust it as-is: it must match the name's
        // structure, and the link checks below bind it cryptographically.
        if claim.parent != parent_of(&claim.name) {
            return Err(ProtoError::InvalidName(format!(
                "claim '{}' carries parent '{}' but the name implies '{}'",
                claim.name,
                claim.parent,
                parent_of(&claim.name)
            )));
        }

        if claim.parent.is_empty() {
            // Top-level: must terminate the chain, signed by the registrar.
            if i + 1 != claims.len() {
                return Err(ProtoError::InvalidName(format!(
                    "chain continues past top-level claim '{}'",
                    claim.name
                )));
            }
            return claim.verify(root_registrar_pubkey_mb);
        }

        // Subaccount: the next element must be its parent claim, the issuer
        // must be the parent's subject, and the signature must verify against
        // the parent owner's key.
        let parent = claims.get(i + 1).ok_or_else(|| {
            ProtoError::InvalidName(format!(
                "truncated chain: '{}' has parent '{}' but the chain ends",
                claim.name, claim.parent
            ))
        })?;
        if parent.name != claim.parent {
            return Err(ProtoError::InvalidName(format!(
                "chain order broken: '{}' expects parent '{}', got '{}'",
                claim.name, claim.parent, parent.name
            )));
        }
        if claim.issuer_did != parent.subject_did {
            return Err(ProtoError::InvalidName(format!(
                "'{}' was issued by {} but its parent '{}' is owned by {}",
                claim.name, claim.issuer_did, claim.parent, parent.subject_did
            )));
        }
        claim.verify(&parent.subject_pubkey)?;
    }
    // Unreachable while the loop's top-level arm returns, but keep the
    // fail-closed terminator okd has.
    Err(ProtoError::InvalidName(
        "name-claim chain did not terminate at a top-level claim".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn did_for(_label: &str, key: &SigningKey) -> String {
        // Test DID: did:key over the raw pubkey, enough for issuer_did
        // equality checks (verify_chain compares DIDs as opaque strings).
        format!(
            "did:key:z{}",
            bs58::encode(key.verifying_key().as_bytes()).into_string()
        )
    }

    /// Self-owned claim: subject == issuer == `owner`.
    fn claim_self(name: &str, owner: &SigningKey) -> NameClaim {
        let did = did_for(name, owner);
        let pk = pubkey_to_multibase(&owner.verifying_key());
        NameClaim::new_signed(name, did.clone(), pk, did, "2026-06-09T00:00:00Z", owner)
    }

    /// Pins the exact okd byte format. Literal expected bytes cite okd
    /// the okd name registry's `canonical_bytes`:
    /// `"openko-name-claim:v1\n{name}\n{subject_did}\n{subject_pubkey}\n{issuer_did}"`.
    #[test]
    fn canonical_bytes_is_byte_identical_to_okd() {
        let bytes = canonical_bytes("db.alice", "did:key:zSubj", "zSubjPk", "did:key:zIssuer");
        assert_eq!(
            bytes,
            b"openko-name-claim:v1\ndb.alice\ndid:key:zSubj\nzSubjPk\ndid:key:zIssuer".to_vec()
        );
    }

    /// The serde JSON encoding must be byte-compatible with okd's struct —
    /// same field names, same shapes (flat strings + nullable expires_at).
    #[test]
    fn json_field_names_match_okd() {
        let claim = claim_self("alice", &key(1));
        let json = serde_json::to_value(&claim).unwrap();
        let obj = json.as_object().unwrap();
        let mut keys: Vec<_> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "created_at",
                "expires_at",
                "issuer_did",
                "name",
                "parent",
                "sig",
                "subject_did",
                "subject_pubkey"
            ]
        );
        assert!(obj["expires_at"].is_null());
        let back: NameClaim = serde_json::from_value(json).unwrap();
        assert_eq!(back, claim);
    }

    #[test]
    fn naming_rules_mirror_okd() {
        assert!(validate_name("alice").is_ok());
        assert!(validate_name("db.alice").is_ok());
        assert!(validate_name("a").is_err());
        assert!(validate_name("Alice").is_err());
        assert!(validate_name(".alice").is_err());
        assert!(validate_name("db..alice").is_err());
        assert_eq!(parent_of("inference.db.alice"), "db.alice");
        assert_eq!(parent_of("alice"), "");
    }

    #[test]
    fn sign_verify_roundtrip() {
        let registrar = key(1);
        let claim = claim_self("alice", &registrar);
        claim
            .verify(&pubkey_to_multibase(&registrar.verifying_key()))
            .unwrap();
        // Wrong key → rejected.
        assert!(claim
            .verify(&pubkey_to_multibase(&key(2).verifying_key()))
            .is_err());
    }

    #[test]
    fn tampered_subject_breaks_signature() {
        let registrar = key(1);
        let mut claim = claim_self("alice", &registrar);
        claim.subject_did = "did:key:zEvil".to_string();
        assert!(claim
            .verify(&pubkey_to_multibase(&registrar.verifying_key()))
            .is_err());
    }

    /// registrar → bob (delegated) → gpu.bob (signed by bob): the full
    /// self-rooting chain verifies with only the claims + the root key.
    #[test]
    fn delegated_chain_verifies() {
        let registrar = key(1);
        let bob = key(2);
        let registrar_did = did_for("registrar", &registrar);
        let bob_did = did_for("bob", &bob);
        let bob_pk = pubkey_to_multibase(&bob.verifying_key());

        // Registrar delegates top-level "bob" to bob's key.
        let bob_claim = NameClaim::new_signed(
            "bob",
            bob_did.clone(),
            bob_pk.clone(),
            registrar_did,
            "2026-06-09T00:00:00Z",
            &registrar,
        );
        // bob mints the subaccount gpu.bob with his own key.
        let gpu_claim = NameClaim::new_signed(
            "gpu.bob",
            bob_did.clone(),
            bob_pk,
            bob_did,
            "2026-06-09T00:00:00Z",
            &bob,
        );

        let root_pk = pubkey_to_multibase(&registrar.verifying_key());
        verify_chain(&[gpu_claim.clone(), bob_claim.clone()], &root_pk).unwrap();
        verify_chain(&[bob_claim], &root_pk).unwrap();

        // The same chain against the wrong root key is rejected.
        let wrong_root = pubkey_to_multibase(&key(9).verifying_key());
        let bob_claim2 = claim_self("bob", &registrar);
        assert!(verify_chain(&[gpu_claim, bob_claim2], &wrong_root).is_err());
    }

    /// Mallory signs `gpu.bob` with her own key while naming bob as issuer —
    /// the ownership link passes textually but the signature check fails
    /// (okd's `subaccount_requires_parent_owner_signature`).
    #[test]
    fn forged_subaccount_rejected() {
        let registrar = key(1);
        let bob = key(2);
        let mallory = key(3);
        let bob_did = did_for("bob", &bob);
        let bob_claim = NameClaim::new_signed(
            "bob",
            bob_did.clone(),
            pubkey_to_multibase(&bob.verifying_key()),
            did_for("registrar", &registrar),
            "2026-06-09T00:00:00Z",
            &registrar,
        );
        let forged = NameClaim::new_signed(
            "gpu.bob",
            did_for("mallory", &mallory),
            pubkey_to_multibase(&mallory.verifying_key()),
            bob_did, // claims bob authorized it…
            "2026-06-09T00:00:00Z",
            &mallory, // …but signs with mallory's key
        );
        let root_pk = pubkey_to_multibase(&registrar.verifying_key());
        assert!(verify_chain(&[forged, bob_claim], &root_pk).is_err());
    }

    #[test]
    fn structural_breaks_rejected() {
        let registrar = key(1);
        let root_pk = pubkey_to_multibase(&registrar.verifying_key());

        // Empty chain.
        assert!(verify_chain(&[], &root_pk).is_err());

        // Truncated chain: subaccount with no parent claim supplied.
        let bob = key(2);
        let gpu = NameClaim::new_signed(
            "gpu.bob",
            did_for("bob", &bob),
            pubkey_to_multibase(&bob.verifying_key()),
            did_for("bob", &bob),
            "2026-06-09T00:00:00Z",
            &bob,
        );
        assert!(verify_chain(std::slice::from_ref(&gpu), &root_pk).is_err());

        // Forged parent pointer: parent field disagrees with the name.
        let mut bad_parent = gpu;
        bad_parent.parent = "mallory".to_string();
        let mallory_claim = claim_self("mallory", &registrar);
        assert!(verify_chain(&[bad_parent, mallory_claim], &root_pk).is_err());

        // Chain continuing past a top-level claim.
        let alice = claim_self("alice", &registrar);
        let extra = claim_self("extra", &registrar);
        assert!(verify_chain(&[alice, extra], &root_pk).is_err());
    }

    /// Past wire-format lesson: prove the claim survives the REAL mesh codec
    /// (cbor4ii, the same crate libp2p request_response links) — `expires_at:
    /// None` is exactly the Option field the codec mangled for tokens
    /// (`Value::Null` → `[]`). DHT records carry the claim as opaque JSON
    /// bytes (kad `Record.value` is a raw byte field, never re-encoded), but
    /// this guards any future structured-CBOR carry too.
    #[test]
    fn claim_survives_cbor4ii_roundtrip() {
        let claim = claim_self("alice", &key(1));
        assert!(
            claim.expires_at.is_none(),
            "the None field is the trap being tested"
        );
        let bytes = cbor4ii::serde::to_vec(Vec::new(), &claim).expect("cbor encode");
        let back: NameClaim = cbor4ii::serde::from_slice(&bytes).expect("cbor decode");
        assert_eq!(back, claim);

        let mut leased = claim;
        leased.expires_at = Some("2027-01-01T00:00:00Z".to_string());
        let bytes = cbor4ii::serde::to_vec(Vec::new(), &leased).expect("cbor encode");
        let back: NameClaim = cbor4ii::serde::from_slice(&bytes).expect("cbor decode");
        assert_eq!(back, leased);
    }

    /// And the actual DHT carry: JSON bytes in, identical claim out.
    #[test]
    fn claim_survives_json_bytes_roundtrip() {
        let claim = claim_self("alice", &key(1));
        let bytes = serde_json::to_vec(&claim).unwrap();
        let back: NameClaim = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, claim);
    }

    #[test]
    fn legacy_verify_refuses_a_weak_key_and_an_oversized_one() {
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let mb = format!("z{}", bs58::encode(weak).into_string());
        assert!(!verify_signature_mb(&mb, b"anything", &sig));
        let long = format!("z{}", "9".repeat(200_000));
        let t = std::time::Instant::now();
        assert!(!verify_signature_mb(&long, b"anything", &sig));
        assert!(t.elapsed() < std::time::Duration::from_millis(100));
    }
}
