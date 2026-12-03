//! XIP-1, capability tokens: signed as SDF/1 `xip.cap` v1 (SIGNING-SPEC §13), with
//! legacy (concatenated-bytes) signatures still verified, and flagged, until 0.2.0.
//! Captain decisions 2026-11-09: D2 (scope as one string; Path/Network/Custom and
//! non-string metadata refused at sign), D5 (exp required, no default lifetime) and
//! time-aware verify (key == iss; exp/nbf/iat checked).

use chrono::{DateTime, Duration, TimeZone, Utc};
use xip_core::capability::{SigFormat, SDF_SIG_PREFIX};
use xip_core::{
    CapabilityScope, CapabilityToken, CapabilityTokenBuilder, NetworkScope, XipIdentity,
};

fn id(n: u8) -> XipIdentity {
    XipIdentity::from_signing_key_bytes([n; 32])
}
fn far() -> DateTime<Utc> {
    Utc.timestamp_opt(4_102_444_800, 0).unwrap() // 2100-01-01
}
fn token(scope: CapabilityScope) -> CapabilityToken {
    let (iss, aud) = (id(1), id(2));
    CapabilityTokenBuilder::new(aud.did().into(), iss.did().into(), "net.echo", scope)
        .expires_at(far())
        .with_metadata("purpose", serde_json::json!("test"))
        .with_metadata("zone", serde_json::json!("lan"))
        .with_metadata("owner", serde_json::json!("captain"))
        .build(iss.signing_key())
        .unwrap()
}

type Tamper = Box<dyn Fn(&mut CapabilityToken)>;

#[test]
fn signs_as_sdf1_and_verifies() {
    let t = token(CapabilityScope::Service("echo".into()));
    assert!(t.sig.starts_with(SDF_SIG_PREFIX), "{}", t.sig);
    let key = *id(1).verifying_key();
    assert_eq!(t.verify_format(&key, Utc::now()).unwrap(), SigFormat::Sdf1);
    assert!(t.verify(&key).is_ok());
    for scope in [
        CapabilityScope::Global,
        CapabilityScope::Resource("repo/x".into()),
    ] {
        assert!(token(scope).verify(&key).is_ok());
    }
}

/// The s473 bug: metadata (a HashMap) re-serialized in another order broke the
/// signature 50/50. JCS sorts at sign and at verify, so a JSON round trip is free.
#[test]
fn survives_a_json_round_trip() {
    let key = *id(1).verifying_key();
    for _ in 0..50 {
        let t = token(CapabilityScope::Service("echo".into()));
        let back: CapabilityToken =
            serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert!(back.verify(&key).is_ok());
    }
}

#[test]
fn every_field_is_signed() {
    let key = *id(1).verifying_key();
    let t = token(CapabilityScope::Service("echo".into()));
    let tampered: Vec<(&str, Tamper)> = vec![
        ("id", Box::new(|t| t.id.push('x'))),
        ("aud", Box::new(|t| t.aud = id(3).did().into())),
        ("capability", Box::new(|t| t.capability.push('x'))),
        (
            "scope",
            Box::new(|t| t.scope = CapabilityScope::Service("echoo".into())),
        ),
        (
            "scope kind",
            Box::new(|t| t.scope = CapabilityScope::Resource("echo".into())),
        ),
        (
            "exp",
            Box::new(|t| t.exp = Some(far() + Duration::seconds(1))),
        ),
        ("nbf", Box::new(|t| t.nbf = Some(t.iat))),
        ("iat", Box::new(|t| t.iat -= Duration::seconds(1))),
        (
            "metadata value",
            Box::new(|t| {
                t.metadata.insert("zone".into(), serde_json::json!("wan"));
            }),
        ),
        (
            "metadata key",
            Box::new(|t| {
                t.metadata.insert("extra".into(), serde_json::json!(""));
            }),
        ),
    ];
    for (what, f) in tampered {
        let mut m = t.clone();
        f(&mut m);
        assert!(m.verify(&key).is_err(), "{what} is not signed");
    }
}

/// Key == iss (XIP-2's binding), even for a signature that is valid for its key.
#[test]
fn the_key_must_be_the_issuer() {
    let t = token(CapabilityScope::Global);
    assert!(t.verify(id(2).verifying_key()).is_err());
    // A token claiming iss = 1 but signed by 3 is refused at sign.
    let err = CapabilityTokenBuilder::new(
        id(2).did().into(),
        id(1).did().into(),
        "net.echo",
        CapabilityScope::Global,
    )
    .expires_at(far())
    .build(id(3).signing_key())
    .unwrap_err();
    assert!(err.to_string().contains("unauthorised-signer"), "{err}");
}

#[test]
fn verify_checks_time() {
    let key = *id(1).verifying_key();
    let t = token(CapabilityScope::Global);
    assert!(t.verify_format(&key, far() + Duration::seconds(1)).is_err()); // expired
    assert!(t.verify_format(&key, t.iat - Duration::hours(1)).is_err()); // iat in the future
    let mut n = t.clone();
    n.nbf = Some(t.iat + Duration::hours(1));
    n.sign(id(1).signing_key()).unwrap();
    assert!(n.verify_format(&key, t.iat + Duration::minutes(1)).is_err()); // not yet valid
    assert!(n.verify_format(&key, t.iat + Duration::hours(2)).is_ok());
}

#[test]
fn sign_refuses_what_xip_cap_v1_cannot_say() {
    let (iss, aud) = (id(1), id(2));
    let b = |scope| {
        CapabilityTokenBuilder::new(aud.did().into(), iss.did().into(), "c", scope)
            .expires_at(far())
    };
    for scope in [
        CapabilityScope::Path("/tmp".into()),
        CapabilityScope::Network(NetworkScope::new("h", "tcp")),
        CapabilityScope::Custom(Default::default()),
    ] {
        let err = b(scope).build(iss.signing_key()).unwrap_err().to_string();
        assert!(err.contains("xip.cap v1"), "{err}");
    }
    let err = b(CapabilityScope::Global)
        .with_metadata("n", serde_json::json!(1))
        .build(iss.signing_key())
        .unwrap_err()
        .to_string();
    assert!(err.contains("metadata"), "{err}");
    // D5: no exp, no token.
    let err = CapabilityTokenBuilder::new(
        aud.did().into(),
        iss.did().into(),
        "c",
        CapabilityScope::Global,
    )
    .build(iss.signing_key())
    .unwrap_err()
    .to_string();
    assert!(err.contains("xip.cap v1 needs exp"), "{err}");
    // `new` takes exp.
    let t = CapabilityToken::new(
        aud.did().into(),
        iss.did().into(),
        "c",
        CapabilityScope::Global,
        far(),
        iss.signing_key(),
    )
    .unwrap();
    assert_eq!(t.exp, Some(far()));
}

/// A token signed by xip-core main 69fa02b (the legacy concatenated bytes) still
/// verifies until 0.2.0, flagged as Legacy; tampering it still fails.
#[test]
fn legacy_tokens_verify_until_0_2_0() {
    let fx: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/legacy-69fa02b.json")).unwrap();
    let t: CapabilityToken = serde_json::from_value(fx["token"].clone()).unwrap();
    assert!(!t.sig.starts_with(SDF_SIG_PREFIX));
    let key = *XipIdentity::from_signing_key_bytes([7; 32]).verifying_key();
    assert_eq!(
        t.verify_format(&key, Utc::now()).unwrap(),
        SigFormat::Legacy
    );
    let mut bad = t.clone();
    bad.capability.push('x');
    assert!(bad.verify(&key).is_err());
    // An SDF signature with its prefix stripped is not a legacy signature.
    let mut v1 = token(CapabilityScope::Global);
    v1.sig = v1.sig.trim_start_matches(SDF_SIG_PREFIX).to_string();
    assert!(v1.verify(id(1).verifying_key()).is_err());
}

/// SDF/1 signs whole seconds, so a token carries no sub-second part: sign drops it,
/// and verify refuses a token whose times have one (satya S1: otherwise a changed
/// sub-second exp still verifies, and `is_valid` reads a time `verify` did not).
#[test]
fn sub_second_times_are_dropped_at_sign_and_refused_at_verify() {
    let key = *id(1).verifying_key();
    let t = CapabilityTokenBuilder::new(
        id(2).did().into(),
        id(1).did().into(),
        "net.echo",
        CapabilityScope::Global,
    )
    .expires_at(far() + Duration::milliseconds(900))
    .not_before(far() - Duration::days(365 * 80) + Duration::nanoseconds(7))
    .build(id(1).signing_key())
    .unwrap();
    for ts in [t.iat, t.exp.unwrap(), t.nbf.unwrap()] {
        assert_eq!(ts.timestamp_subsec_nanos(), 0, "{ts}");
    }
    assert_eq!(t.exp, Some(far()));
    assert!(t.verify(&key).is_ok());
    let tampered: Vec<(&str, Tamper)> = vec![
        (
            "exp",
            Box::new(|t| t.exp = t.exp.map(|e| e + Duration::milliseconds(999))),
        ),
        ("iat", Box::new(|t| t.iat += Duration::nanoseconds(1))),
        (
            "nbf",
            Box::new(|t| t.nbf = t.nbf.map(|n| n + Duration::milliseconds(1))),
        ),
    ];
    for (what, f) in tampered {
        let mut m = t.clone();
        f(&mut m);
        let err = m.verify(&key).unwrap_err().to_string();
        assert!(err.contains("whole seconds"), "{what}: {err}");
    }
}
