//! XIP-1, envelopes: signed as SDF/1 `xip.envelope` v1 (SIGNING-SPEC §13; `from`
//! replaces `iss`, captain 2026-11-03), legacy signatures verified, and flagged, until
//! 0.2.0. Captain decisions 2026-11-09: D1 (body stays a JSON value, signed as
//! `body_sha256` = sha256 of its JCS bytes; a float is refused at sign), D3 (`iat` =
//! `ts`, `ts` not repeated), D4 (optional `constraints` member).

use chrono::{TimeZone, Utc};
use xip_core::capability::{SigFormat, SDF_SIG_PREFIX};
use xip_core::constraints::{InferenceConstraints, MyceliumCapabilityConstraints};
use xip_core::envelope::LEGACY_ENVELOPE_MAX_SKEW_SECS;
use xip_core::sdf::Registry;
use xip_core::{
    CapabilityScope, CapabilityToken, CapabilityTokenBuilder, InvocationType, XipEnvelope,
    XipIdentity,
};

fn id(n: u8) -> XipIdentity {
    XipIdentity::from_signing_key_bytes([n; 32])
}
fn token() -> CapabilityToken {
    CapabilityTokenBuilder::new(
        id(1).did().into(),
        id(2).did().into(),
        "net.echo",
        CapabilityScope::Global,
    )
    .expires_at(Utc.timestamp_opt(4_102_444_800, 0).unwrap())
    .with_metadata("a", serde_json::json!("1"))
    .with_metadata("b", serde_json::json!("2"))
    .with_metadata("c", serde_json::json!("3"))
    .build(id(2).signing_key())
    .unwrap()
}
fn envelope(body: serde_json::Value) -> XipEnvelope {
    XipEnvelope::new(
        id(1).did().into(),
        id(2).did().into(),
        InvocationType::Invoke("net.echo".into()),
        body,
        Some(token()),
        id(1).signing_key(),
    )
    .unwrap()
}

type Tamper = Box<dyn Fn(&mut XipEnvelope)>;

#[test]
fn signs_as_sdf1_and_verifies() {
    let e = envelope(serde_json::json!({"d": "aGk=", "n": 3}));
    assert!(e.sig.starts_with(SDF_SIG_PREFIX), "{}", e.sig);
    assert_eq!(
        e.verify_format(id(1).verifying_key(), Utc::now()).unwrap(),
        SigFormat::Sdf1
    );
    assert!(e.verify(id(1).verifying_key()).is_ok());
    // The key must be `from`'s.
    assert!(e.verify(id(2).verifying_key()).is_err());
}

#[test]
fn xip_envelope_v1_is_registered_with_from_as_issuer() {
    let r = Registry::sdf_v1();
    let s = r.get("xip.envelope", 1).expect("registered");
    assert_eq!(s.issuer, "from");
}

/// A past bug: an envelope carrying a token with metadata failed 46/50 after a
/// JSON round trip. Canonical bytes make the round trip free.
#[test]
fn survives_a_json_round_trip() {
    for _ in 0..50 {
        let e = envelope(serde_json::json!({"z": 1, "a": {"y": "2", "b": [1, 2]}}));
        let back: XipEnvelope = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert!(back.verify(id(1).verifying_key()).is_ok());
        let via_value: XipEnvelope = serde_json::to_value(&e).unwrap().try_into().unwrap();
        assert!(via_value.verify(id(1).verifying_key()).is_ok());
    }
}

#[test]
fn every_field_is_signed() {
    let e = envelope(serde_json::json!({"d": "aGk="}));
    let k = *id(1).verifying_key();
    let tampered: Vec<(&str, Tamper)> = vec![
        ("xip", Box::new(|e| e.xip = "1.1".into())),
        ("id", Box::new(|e| e.id.push('0'))),
        ("to", Box::new(|e| e.to = id(3).did().into())),
        (
            "invocation kind",
            Box::new(|e| e.invocation = InvocationType::Stream("net.echo".into())),
        ),
        (
            "invocation cap",
            Box::new(|e| e.invocation = InvocationType::Invoke("net.echoo".into())),
        ),
        (
            "body",
            Box::new(|e| e.body = serde_json::json!({"d": "aGl="})),
        ),
        (
            "token",
            Box::new(|e| {
                e.capability_token
                    .as_mut()
                    .unwrap()
                    .metadata
                    .insert("a".into(), serde_json::json!("9"))
                    .map(|_| ())
                    .unwrap_or(())
            }),
        ),
        ("token removed", Box::new(|e| e.capability_token = None)),
        (
            "constraints added",
            Box::new(|e| {
                e.mycelium_constraints = Some(MyceliumCapabilityConstraints {
                    inference: Some(InferenceConstraints::default()),
                    ..Default::default()
                })
            }),
        ),
        ("nonce", Box::new(|e| e.nonce.push('x'))),
        ("ts", Box::new(|e| e.ts -= 1)),
    ];
    for (what, f) in tampered {
        let mut m = e.clone();
        f(&mut m);
        assert!(m.verify(&k).is_err(), "{what} is not signed");
    }
    // `from` changed: the key no longer matches, and with the new sender's key the
    // signature does not verify either.
    let mut m = e.clone();
    m.from = id(3).did().into();
    assert!(m.verify(&k).is_err());
    assert!(m.verify(id(3).verifying_key()).is_err());
}

#[test]
fn constraints_are_signed_when_present() {
    let c = MyceliumCapabilityConstraints {
        inference: Some(InferenceConstraints::default()),
        ..Default::default()
    };
    let e = XipEnvelope::new_with_constraints(
        id(1).did().into(),
        id(2).did().into(),
        InvocationType::Invoke("x".into()),
        serde_json::json!({}),
        None,
        Some(c),
        id(1).signing_key(),
    )
    .unwrap();
    assert!(e.verify(id(1).verifying_key()).is_ok());
    let mut m = e.clone();
    m.mycelium_constraints = None;
    assert!(m.verify(id(1).verifying_key()).is_err());
}

/// D1: a float cannot be signed (SDF/1 is integers only). The error says what to do.
#[test]
fn a_float_body_is_refused_at_sign() {
    let err = XipEnvelope::new(
        id(1).did().into(),
        id(2).did().into(),
        InvocationType::Invoke("x".into()),
        serde_json::json!({"x": 1.5}),
        None,
        id(1).signing_key(),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        err,
        "invalid capability: xip.envelope v1: body holds a float; SDF/1 signs integers only, so send it as a string or bytes"
    );
}

#[test]
fn a_future_ts_is_refused() {
    let e = envelope(serde_json::json!({}));
    let k = *id(1).verifying_key();
    let now = Utc.timestamp_opt(e.ts, 0).unwrap();
    assert!(e.verify_format(&k, now).is_ok());
    assert!(e
        .verify_format(&k, now - chrono::Duration::hours(1))
        .is_err());
}

/// An envelope signed by main 69fa02b still verifies until 0.2.0, as Legacy.
#[test]
fn legacy_envelopes_verify_until_0_2_0() {
    let fx: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/legacy-69fa02b.json")).unwrap();
    let e: XipEnvelope = serde_json::from_value(fx["envelope"].clone()).unwrap();
    let k = *XipIdentity::from_signing_key_bytes([8; 32]).verifying_key();
    let at = Utc.timestamp_opt(e.ts, 0).unwrap();
    assert_eq!(e.verify_format(&k, at).unwrap(), SigFormat::Legacy);
    let mut bad = e.clone();
    bad.nonce.push('x');
    assert!(bad.verify_format(&k, at).is_err());
}

/// Review S2: legacy envelopes are short-lived, so one is accepted only within
/// LEGACY_ENVELOPE_MAX_SKEW of `ts`. That also kills the field-boundary shift a
/// legacy signature allows: moving `ts`'s leading digit into the nonce changes
/// `ts` about tenfold.
#[test]
fn a_legacy_envelope_is_refused_outside_its_time_window() {
    let fx: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/legacy-69fa02b.json")).unwrap();
    let e: XipEnvelope = serde_json::from_value(fx["envelope"].clone()).unwrap();
    let k = *XipIdentity::from_signing_key_bytes([8; 32]).verifying_key();
    let at = Utc.timestamp_opt(e.ts, 0).unwrap();
    let w = chrono::Duration::seconds(LEGACY_ENVELOPE_MAX_SKEW_SECS);
    assert!(e.verify_format(&k, at + w).is_ok());
    assert!(e.verify_format(&k, at - w).is_ok());
    for now in [
        at + w + chrono::Duration::seconds(1),
        at - w - chrono::Duration::seconds(1),
    ] {
        let err = e.verify_format(&k, now).unwrap_err().to_string();
        assert!(err.contains("legacy envelope"), "{err}");
    }
    // The ts/nonce digit shift: still a valid legacy signature, refused on time.
    let mut shifted = e.clone();
    let ts = shifted.ts.to_string();
    shifted.nonce.push_str(&ts[..1]);
    shifted.ts = ts[1..].parse().unwrap();
    assert!(shifted.verify_format(&k, at).is_err());
}

/// Mixed meshes during the window: a v1 envelope may carry a legacy-signed token
/// (issued by a node still on the old xip-core); the token is bound into the
/// envelope's signature and verified on its own, as before.
#[test]
fn a_v1_envelope_can_carry_a_legacy_token() {
    let fx: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/legacy-69fa02b.json")).unwrap();
    let old: CapabilityToken = serde_json::from_value(fx["token"].clone()).unwrap();
    let e = XipEnvelope::new(
        id(1).did().into(),
        old.iss.clone(),
        InvocationType::Invoke("net.echo".into()),
        serde_json::json!({}),
        Some(old),
        id(1).signing_key(),
    )
    .unwrap();
    assert_eq!(
        e.verify_format(id(1).verifying_key(), Utc::now()).unwrap(),
        SigFormat::Sdf1
    );
    let mut m = e.clone();
    m.capability_token.as_mut().unwrap().capability.push('x');
    assert!(m.verify(id(1).verifying_key()).is_err());
}

/// satya re-review: the legacy window must not overflow on an extreme `ts` from the
/// wire (it runs before the signature check, so a panic there is a pre-auth DoS in
/// any build with overflow checks).
#[test]
fn an_extreme_legacy_ts_is_refused_without_panicking() {
    let fx: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/legacy-69fa02b.json")).unwrap();
    let e: XipEnvelope = serde_json::from_value(fx["envelope"].clone()).unwrap();
    let k = *XipIdentity::from_signing_key_bytes([8; 32]).verifying_key();
    for ts in [i64::MIN, i64::MIN + 1, i64::MAX] {
        let mut m = e.clone();
        m.ts = ts;
        assert!(m.verify_format(&k, Utc::now()).is_err(), "ts {ts}");
        assert!(m.is_expired(None), "ts {ts}");
    }
}
