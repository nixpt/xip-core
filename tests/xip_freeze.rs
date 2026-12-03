//! P6 (XIP-2 and XIP-5): the strict-verification and error-taxonomy fixes that touch the
//! wire, and the renames that settle permanent names.

use chrono::{Duration, Utc};
use xip_core::{
    verifying_key_from_did, CapabilityToken, InvocationType, ProtoError, XipEnvelope, XipIdentity,
    XipResponse,
};

fn id(n: u8) -> XipIdentity {
    XipIdentity::from_signing_key_bytes([n; 32])
}

fn did_of(raw: &[u8]) -> String {
    let mut b = vec![0xed, 0x01];
    b.extend_from_slice(raw);
    format!("did:key:z{}", bs58::encode(b).into_string())
}

/// The identity point: a small-order key under which (R = identity, S = 0) "verifies" anything.
fn weak_raw() -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = 1;
    k
}

#[test]
fn a_weak_key_is_not_an_identity() {
    let did = did_of(&weak_raw());
    assert!(matches!(
        verifying_key_from_did(&did),
        Err(ProtoError::InvalidDid(_))
    ));
    assert_eq!(XipIdentity::did_to_public_key(&did), None);
    // and a forged signature under it does not verify
    let mut sig = [0u8; 64];
    sig[0] = 1;
    assert!(!XipIdentity::verify(&weak_raw(), b"anything", &sig));
}

#[test]
fn one_did_parser_exact_length_no_aliases() {
    let good = id(1).did().to_string();
    assert!(verifying_key_from_did(&good).is_ok());
    assert_eq!(
        XipIdentity::did_to_public_key(&good),
        Some(id(1).public_key_bytes())
    );
    // the legacy prefix names the same bytes, on the identity parser only
    let legacy = good.replacen("did:key:z", "did:exo:", 1);
    assert_eq!(
        XipIdentity::did_to_public_key(&legacy),
        Some(id(1).public_key_bytes())
    );
    assert!(verifying_key_from_did(&legacy).is_err());
    // trailing bytes after the 32-byte key: refused by both (was accepted by one)
    let mut b = vec![0xed, 0x01];
    b.extend_from_slice(&id(1).public_key_bytes());
    b.push(0);
    let trailing = format!("did:key:z{}", bs58::encode(b).into_string());
    assert!(verifying_key_from_did(&trailing).is_err());
    assert_eq!(XipIdentity::did_to_public_key(&trailing), None);
    // over-length input is refused before any base58 work
    let long = format!("did:key:z{}", "9".repeat(200_000));
    let t = std::time::Instant::now();
    assert!(
        matches!(verifying_key_from_did(&long), Err(ProtoError::InvalidDid(m)) if m.contains("64"))
    );
    assert_eq!(XipIdentity::did_to_public_key(&long), None);
    assert!(t.elapsed() < std::time::Duration::from_millis(100));
}

#[test]
fn the_envelope_and_token_are_bound_to_their_named_signer() {
    let (a, b) = (id(2), id(3));
    let env = XipEnvelope::new(
        a.did().into(),
        b.did().into(),
        InvocationType::Invoke("x".into()),
        serde_json::json!({}),
        None,
        a.signing_key(),
    )
    .unwrap();
    env.verify_from_did().unwrap();
    // a verifier that passes the wrong key is still caught by the by-name path
    let mut forged = env.clone();
    forged.from = b.did().into();
    assert!(forged.verify_from_did().is_err());
    assert!(env.verify(b.verifying_key()).is_err());

    let tok = xip_core::CapabilityTokenBuilder::new(
        b.did().into(),
        a.did().into(),
        "net.echo",
        xip_core::CapabilityScope::Global,
    )
    .expires_at(Utc::now() + Duration::hours(1))
    .build(a.signing_key())
    .unwrap();
    tok.verify_issuer().unwrap();
    let mut t2: CapabilityToken = tok.clone();
    t2.iss = b.did().into();
    assert!(t2.verify_issuer().is_err());
}

#[test]
fn errors_are_classified() {
    let (a, b) = (id(2), id(3));
    let tok = xip_core::CapabilityTokenBuilder::new(
        b.did().into(),
        a.did().into(),
        "net.echo",
        xip_core::CapabilityScope::Global,
    )
    .not_before(Utc::now() + Duration::hours(1))
    .expires_at(Utc::now() + Duration::hours(2))
    .build(a.signing_key())
    .unwrap();
    assert!(matches!(
        tok.is_valid(None),
        Err(ProtoError::NotYetValid(_))
    ));
    assert!(matches!(
        verifying_key_from_did("did:web:example"),
        Err(ProtoError::InvalidDid(_))
    ));
    // an error code this version does not know is kept, not folded into "invalid capability"
    let r = XipResponse::error("i".to_string(), -32099, "odd");
    assert!(matches!(
        r.into_result(),
        Err(ProtoError::UnknownErrorCode { code: -32099, .. })
    ));
    let r = XipResponse::error("i".to_string(), -32001, "denied");
    assert!(matches!(
        r.into_result(),
        Err(ProtoError::InvalidCapability(_))
    ));
}

#[test]
fn an_event_keeps_its_type() {
    let e = XipResponse::event("i".to_string(), "tick", serde_json::json!(1));
    assert_eq!(
        e.metadata.get("event_type").map(String::as_str),
        Some("tick")
    );
}

#[test]
fn the_constraint_claim_has_one_wire_name() {
    let a = id(2);
    let env = XipEnvelope::new(
        a.did().into(),
        id(3).did().into(),
        InvocationType::Invoke("x".into()),
        serde_json::json!({}),
        None,
        a.signing_key(),
    )
    .unwrap();
    let mut v = serde_json::to_value(&env).unwrap();
    v["constraints"] = serde_json::json!({"resource": {}});
    let json = v.to_string();
    assert!(!json.contains("mycelium"));
    let back: XipEnvelope = serde_json::from_str(&json).unwrap();
    assert!(back.constraints.is_some());
    // an envelope written under the old name still reads
    let old = json.replace("\"constraints\"", "\"mycelium_constraints\"");
    let back: XipEnvelope = serde_json::from_str(&old).unwrap();
    assert!(back.constraints.is_some());
    assert!(!serde_json::to_string(&back).unwrap().contains("mycelium"));
}

/// R = identity, S = 0 under the identity point verifies any message under plain
/// `verify`. Every legacy path must refuse it.
fn forged_sig_b58() -> String {
    let mut sig = [0u8; 64];
    sig[0] = 1;
    bs58::encode(sig).into_string()
}

#[test]
fn a_weak_key_forges_nothing_on_the_legacy_envelope() {
    let weak = ed25519_dalek::VerifyingKey::from_bytes(&weak_raw()).unwrap();
    let a = id(2);
    let mut env = XipEnvelope::new(
        a.did().into(),
        id(3).did().into(),
        InvocationType::Invoke("x".into()),
        serde_json::json!({}),
        None,
        a.signing_key(),
    )
    .unwrap();
    env.from = did_of(&weak_raw());
    env.sig = forged_sig_b58();
    assert!(matches!(
        env.verify(&weak),
        Err(ProtoError::InvalidSignature(_))
    ));
    assert!(env.verify_from_did().is_err());
}

#[test]
fn a_weak_key_forges_nothing_on_the_legacy_token() {
    let weak = ed25519_dalek::VerifyingKey::from_bytes(&weak_raw()).unwrap();
    let a = id(2);
    let mut tok = xip_core::CapabilityTokenBuilder::new(
        id(3).did().into(),
        a.did().into(),
        "net.echo",
        xip_core::CapabilityScope::Global,
    )
    .expires_at(Utc::now() + Duration::hours(1))
    .build(a.signing_key())
    .unwrap();
    tok.iss = did_of(&weak_raw());
    tok.sig = forged_sig_b58();
    assert!(matches!(
        tok.verify(&weak),
        Err(ProtoError::InvalidSignature(_))
    ));
}

#[test]
fn a_future_nbf_through_verify_is_not_yet_valid() {
    let (a, b) = (id(2), id(3));
    let tok = xip_core::CapabilityTokenBuilder::new(
        b.did().into(),
        a.did().into(),
        "net.echo",
        xip_core::CapabilityScope::Global,
    )
    .not_before(Utc::now() + Duration::hours(1))
    .expires_at(Utc::now() + Duration::hours(2))
    .build(a.signing_key())
    .unwrap();
    assert!(matches!(
        tok.verify(a.verifying_key()),
        Err(ProtoError::NotYetValid(_))
    ));
}
