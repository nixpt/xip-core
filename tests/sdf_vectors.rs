//! SIGNING-SPEC §10: golden vectors V1–V5 byte for byte, and N1–N9 rejected
//! with the error the spec names.

#[path = "sdf/vectors.rs"]
mod vectors;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use vectors::*;
use xip_core::sdf::{
    self, encoding, json, Context, EncodingError, JsonError, Malformed, Object, Registry, SdfError,
    SigFailure, Value,
};
use xip_core::XipIdentity;

/// RFC 8032 §7.1 TEST 1/2/3 secret keys.
const SEED_A: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const SEED_B: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const SEED_C: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
const DID_A: &str = "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw";
const DID_B: &str = "did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT";
const DID_C: &str = "did:key:z6MkwSD8dBdqcXQzKJZQFPy2hh2izzxskndKCjdmC2dBpfME";
const WEAK_DID: &str = "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj";
const NOW: i64 = 1_791_288_000;

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&h[k..k + 2], 16).unwrap())
        .collect()
}

fn identity(seed: &str) -> XipIdentity {
    XipIdentity::from_signing_key_bytes(unhex(seed).try_into().unwrap())
}

struct Vector {
    name: &'static str,
    type_name: &'static str,
    input_hex: &'static str,
    doc_id: &'static str,
    by: &'static str,
    sig: &'static str,
    seed: &'static str,
    anchor: &'static str,
}

const VECTORS: [Vector; 5] = [
    Vector {
        name: "V1",
        type_name: "deck12.token",
        input_hex: V1_INPUT_HEX,
        doc_id: V1_DOC_ID,
        by: V1_BY,
        sig: V1_SIG,
        seed: SEED_A,
        anchor: DID_A,
    },
    Vector {
        name: "V2",
        type_name: "deck12.ref-state",
        input_hex: V2_INPUT_HEX,
        doc_id: V2_DOC_ID,
        by: V2_BY,
        sig: V2_SIG,
        seed: SEED_A,
        anchor: DID_B,
    },
    Vector {
        name: "V3",
        type_name: "deck12.cert",
        input_hex: V3_INPUT_HEX,
        doc_id: V3_DOC_ID,
        by: V3_BY,
        sig: V3_SIG,
        seed: SEED_B,
        anchor: DID_B,
    },
    Vector {
        name: "V4",
        type_name: "deck12.ref-state",
        input_hex: V4_INPUT_HEX,
        doc_id: V4_DOC_ID,
        by: V4_BY,
        sig: V4_SIG,
        seed: SEED_A,
        anchor: DID_A,
    },
    Vector {
        name: "V5",
        type_name: "deck12.pin",
        input_hex: V5_INPUT_HEX,
        doc_id: V5_DOC_ID,
        by: V5_BY,
        sig: V5_SIG,
        seed: SEED_B,
        anchor: DID_B,
    },
];

/// The JCS payload bytes inside a published signing input (after the third NUL).
fn payload_bytes(input: &[u8]) -> &[u8] {
    let mut nuls = input.iter().enumerate().filter(|(_, b)| **b == 0);
    let third = nuls.nth(2).unwrap().0;
    &input[third + 1..]
}

/// The full wire document: payload + the published `sigs`.
fn wire(v: &Vector) -> Vec<u8> {
    let input = unhex(v.input_hex);
    let mut doc = json::parse(payload_bytes(&input)).unwrap();
    doc.insert("sigs".into(), sigs(&[(v.by, v.sig)]));
    sdf::to_jcs(&doc).unwrap()
}

fn sigs(entries: &[(&str, &str)]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|(by, sig)| {
                Value::Object(Object::from([
                    ("by".to_string(), Value::String(by.to_string())),
                    ("sig".to_string(), Value::String(sig.to_string())),
                ]))
            })
            .collect(),
    )
}

fn reg() -> Registry {
    Registry::sdf_v1()
}

fn ctx(anchor: &str) -> Context {
    Context::new().anchor(anchor)
}

#[test]
fn golden_v1_to_v5_byte_exact() {
    for v in &VECTORS {
        let input = unhex(v.input_hex);
        let payload = json::parse(payload_bytes(&input)).unwrap();

        // Signing input, from our own canonicaliser.
        let ours = sdf::signing_input(v.type_name, 1, &payload).unwrap();
        assert_eq!(ours, input, "{}: signing input", v.name);
        // doc_id.
        assert_eq!(sdf::doc_id(&ours), v.doc_id, "{}: doc_id", v.name);
        // Signature: re-sign with the RFC 8032 seed (ed25519 is deterministic).
        let signed = sdf::sign(&reg(), &payload, &identity(v.seed)).unwrap();
        let expect_sigs = sigs(&[(v.by, v.sig)]);
        assert_eq!(signed["sigs"], expect_sigs, "{}: signature", v.name);
        // And the full verifier accepts the wire form.
        let ok = sdf::verify(&wire(v), v.type_name, &reg(), &ctx(v.anchor), NOW)
            .unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(ok.doc_id, v.doc_id, "{}: verified doc_id", v.name);
        assert_eq!(ok.signers, vec![v.by.to_string()]);
        println!(
            "{}: signing input {} bytes OK, {} OK, sig {}… OK, verify OK",
            v.name,
            input.len(),
            v.doc_id,
            &v.sig[..16]
        );
    }
}

#[test]
fn golden_displayed_payloads_match_the_signing_inputs() {
    for (n, text, hex) in [
        (1, V1_PAYLOAD_TEXT, V1_INPUT_HEX),
        (2, V2_PAYLOAD_TEXT, V2_INPUT_HEX),
        (3, V3_PAYLOAD_TEXT, V3_INPUT_HEX),
        (4, V4_PAYLOAD_TEXT, V4_INPUT_HEX),
    ] {
        let input = unhex(hex);
        assert_eq!(text.as_bytes(), payload_bytes(&input), "V{n}");
    }
}

#[test]
fn v2_pretty_printed_in_serde_order_verifies_to_the_same_doc_id() {
    let wire = wire(&VECTORS[1]);
    let as_serde: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    let pretty = serde_json::to_vec_pretty(&as_serde).unwrap();
    assert_ne!(pretty, wire);
    let ok = sdf::verify(&pretty, "deck12.ref-state", &reg(), &ctx(DID_B), NOW).unwrap();
    assert_eq!(ok.doc_id, V2_DOC_ID);
    assert_eq!(ok.accountable, DID_B);
}

#[test]
fn v4_utf16_order_differs_from_code_point_order() {
    let input = unhex(V4_INPUT_HEX);
    let payload = json::parse(payload_bytes(&input)).unwrap();
    let refs = payload["refs"].as_object().unwrap();
    // BTreeMap (code point / UTF-8 order) puts …/ﬁx before …/😀; JCS reverses them.
    let cp_order: Vec<&str> = refs.keys().map(String::as_str).collect();
    assert_eq!(cp_order[2], "refs/heads/ﬁx");
    let text = String::from_utf8(json::object_to_jcs(refs).unwrap()).unwrap();
    assert!(text.find("😀").unwrap() < text.find("ﬁx").unwrap());
    // serde_json's map (code-point order) emits …/ﬁx before …/😀; parsed back,
    // it still canonicalises to V4's exact signing input.
    let cp_text = serde_json::to_string(&Value::Object(payload.clone()).to_serde()).unwrap();
    assert!(cp_text.find("ﬁx").unwrap() < cp_text.find("😀").unwrap());
    let reparsed = json::parse(cp_text.as_bytes()).unwrap();
    assert_eq!(
        sdf::signing_input("deck12.ref-state", 1, &reparsed).unwrap(),
        input
    );
}

#[test]
fn v5_escaping() {
    let input = unhex(V5_INPUT_HEX);
    let payload = payload_bytes(&input);
    let p = json::parse(payload).unwrap();
    assert_eq!(
        p["reason"].as_str().unwrap(),
        "keep \"tinyparse\" \\ forever\n\t\u{1f}\u{7f}\u{2028}/end"
    );
    // \u001f escaped lowercase; U+007F and U+2028 raw.
    let w = |n: &[u8]| payload.windows(n.len()).any(|x| x == n);
    assert!(w(b"\\u001f\x7f\xe2\x80\xa8/end"));
}

// ---------------------------------------------------------------- negatives

fn v1_payload() -> Object {
    json::parse(payload_bytes(&unhex(V1_INPUT_HEX))).unwrap()
}

fn v1_wire_text() -> String {
    String::from_utf8(wire(&VECTORS[0])).unwrap()
}

fn verify_v1(bytes: &[u8]) -> Result<sdf::Verified, SdfError> {
    sdf::verify(bytes, "deck12.token", &reg(), &ctx(DID_A), NOW)
}

/// R = identity (0x01, 0 × 31), S = 0.
const FORGED_SIG: &str =
    "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn n1_doc() -> Object {
    let mut p = v1_payload();
    p.insert("iss".into(), Value::String(WEAK_DID.into()));
    p.insert(
        "grants".into(),
        json::parse(br#"{"g":[{"cap":"steward.admin","scope":"rid:*"}]}"#).unwrap()["g"].clone(),
    );
    p
}

#[test]
fn n1_weak_key_universal_forgery_is_rejected() {
    let mut doc = n1_doc();
    doc.insert("sigs".into(), sigs(&[(WEAK_DID, FORGED_SIG)]));
    let err = verify_v1(&sdf::to_jcs(&doc).unwrap()).unwrap_err();
    assert_eq!(
        err,
        SdfError::BadSignature(SigFailure::Did(EncodingError::WeakKey))
    );
    assert_eq!(err.to_string(), "bad-signature: weak (small-order) key");
}

#[test]
fn n1_evidence_the_adversary_is_real() {
    // ed25519-dalek's non-strict `verify` accepts the forgery for ANY message.
    let mut key = [0u8; 32];
    key[0] = 1; // the identity point
    let vk = VerifyingKey::from_bytes(&key).unwrap();
    assert!(vk.is_weak());
    assert_eq!(encoding::did_from_key(&vk), WEAK_DID);
    let input = sdf::signing_input("deck12.token", 1, &n1_doc()).unwrap();
    let sig = Signature::from_bytes(&encoding::decode_signature(FORGED_SIG).unwrap());
    assert!(vk.verify(&input, &sig).is_ok(), "non-strict verify accepts");
    assert!(vk.verify_strict(&input, &sig).is_err());
}

#[test]
fn n2_tampering() {
    let t = v1_wire_text().replace("\"exp\":1791892800", "\"exp\":1791892801");
    assert_eq!(
        verify_v1(t.as_bytes()).unwrap_err(),
        SdfError::BadSignature(SigFailure::Invalid)
    );
}

#[test]
fn n3a_wrong_type() {
    let err = verify_v1(&wire(&VECTORS[2])).unwrap_err();
    assert_eq!(err.code(), "wrong-type");
}

#[test]
fn n3b_relabelled_type() {
    let t = String::from_utf8(wire(&VECTORS[2]))
        .unwrap()
        .replace("\"type\":\"deck12.cert\"", "\"type\":\"deck12.token\"");
    // A full verifier rejects at step 5: a cert's members aren't a token's.
    let err = sdf::verify(t.as_bytes(), "deck12.token", &reg(), &ctx(DID_B), NOW).unwrap_err();
    assert_eq!(err.code(), "schema");
    // And the signature alone is already enough: the tag changed.
    let mut p = json::parse(payload_bytes(&unhex(V3_INPUT_HEX))).unwrap();
    p.insert("type".into(), Value::String("deck12.token".into()));
    let input = sdf::signing_input("deck12.token", 1, &p).unwrap();
    let vk = encoding::parse_did(DID_B).unwrap();
    let sig = Signature::from_bytes(&encoding::decode_signature(V3_SIG).unwrap());
    assert!(vk.verify_strict(&input, &sig).is_err());
}

#[test]
fn n4_duplicate_member() {
    let t = v1_wire_text().replace(
        "\"exp\":1791892800",
        "\"exp\":2107512000,\"exp\":1791892800",
    );
    let err = verify_v1(t.as_bytes()).unwrap_err();
    assert_eq!(
        err,
        SdfError::Malformed(Malformed::Json(JsonError::DuplicateMember("exp".into())))
    );
    assert_eq!(err.to_string(), "malformed: duplicate member \"exp\"");
}

#[test]
fn n5_float() {
    let t = v1_wire_text().replace("\"iat\":1791288000", "\"iat\":1791288000.0");
    let err = verify_v1(t.as_bytes()).unwrap_err();
    assert_eq!(err, SdfError::Malformed(Malformed::Json(JsonError::Float)));
    assert_eq!(err.to_string(), "malformed: floats are forbidden");
}

#[test]
fn n6_unknown_version() {
    let t = v1_wire_text().replace("\"v\":1", "\"v\":2");
    assert_eq!(
        verify_v1(t.as_bytes()).unwrap_err(),
        SdfError::UnknownVersion
    );
    // Re-signed v2 is still unknown.
    let mut p = v1_payload();
    p.insert("v".into(), Value::Int(2));
    assert_eq!(
        sdf::sign(&reg(), &p, &identity(SEED_A)).unwrap_err(),
        SdfError::UnknownVersion
    );
}

#[test]
fn n7_non_canonical_signature_string() {
    // V1's sig ends in 'A' (unused bits 0000); 'B' sets one unused bit and
    // decodes to the same 64 bytes under a lax decoder.
    assert!(V1_SIG.ends_with('A'));
    let flipped = format!("{}B", &V1_SIG[..85]);
    let t = v1_wire_text().replace(V1_SIG, &flipped);
    let err = verify_v1(t.as_bytes()).unwrap_err();
    assert_eq!(
        err,
        SdfError::BadSignature(SigFailure::Signature(EncodingError::MalformedSignature))
    );
    assert_eq!(err.to_string(), "bad-signature: malformed signature");
}

#[test]
fn n8_signed_by_someone_else() {
    let p = v1_payload();
    let input = sdf::signing_input("deck12.token", 1, &p).unwrap();
    let c = identity(SEED_C);
    let sig = encoding::b64url_encode(&c.sign(&input));
    let mut doc = p.clone();
    doc.insert("sigs".into(), sigs(&[(DID_C, &sig)]));
    let err = verify_v1(&sdf::to_jcs(&doc).unwrap()).unwrap_err();
    assert_eq!(err.code(), "unauthorised-signer");
    // The signing API refuses to produce it in the first place.
    assert_eq!(
        sdf::sign(&reg(), &p, &c).unwrap_err().code(),
        "unauthorised-signer"
    );
}

#[test]
fn n9_lone_surrogate() {
    let t = v1_wire_text().replace(
        "\"name\":\"krishna@nixpt.main\"",
        "\"name\":\"krishna\\ud800@nixpt.main\"",
    );
    assert_eq!(
        verify_v1(t.as_bytes()).unwrap_err(),
        SdfError::Malformed(Malformed::Json(JsonError::LoneSurrogate))
    );
}

// ------------------------------------------------- strict verify, by itself

/// A signature with R = identity and S = k·a (mod ℓ) by a perfectly good key
/// (A, not weak). `[S]B = [k]A = R + [k]A`, so the cofactorless non-strict
/// check accepts it; `verify_strict` refuses the small-order R.
fn small_order_r_signature(seed: &str, msg: &[u8]) -> [u8; 64] {
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha512};
    let h = Sha512::digest(unhex(seed));
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let a = Scalar::from_bytes_mod_order(a);
    let mut r = [0u8; 32];
    r[0] = 1;
    let pk = identity(seed).public_key_bytes();
    let mut hk = Sha512::new();
    hk.update(r);
    hk.update(pk);
    hk.update(msg);
    let k = Scalar::from_bytes_mod_order_wide(&hk.finalize().into());
    let s = k * a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

#[test]
fn strict_verify_rejects_small_order_r_that_lax_verify_accepts() {
    let p = v1_payload();
    let input = sdf::signing_input("deck12.token", 1, &p).unwrap();
    let raw = small_order_r_signature(SEED_A, &input);
    let vk = encoding::parse_did(DID_A).unwrap();
    assert!(!vk.is_weak());
    assert!(vk.verify(&input, &Signature::from_bytes(&raw)).is_ok());
    let mut doc = p;
    doc.insert(
        "sigs".into(),
        sigs(&[(DID_A, &encoding::b64url_encode(&raw))]),
    );
    assert_eq!(
        verify_v1(&sdf::to_jcs(&doc).unwrap()).unwrap_err(),
        SdfError::BadSignature(SigFailure::Invalid)
    );
}

/// The adversary behind N9: a parser that substitutes U+FFFD for a lone
/// surrogate makes `\ud800` and a real U+FFFD the same signed string. Sign
/// with U+FFFD, send `\ud800`: the strict parser refuses it.
#[test]
fn n9_lone_surrogate_does_not_alias_replacement_char() {
    let mut p = v1_payload();
    p.insert(
        "name".into(),
        Value::String("krishna\u{fffd}@nixpt.main".into()),
    );
    let signed = sdf::sign(&reg(), &p, &identity(SEED_A)).unwrap();
    let honest = String::from_utf8(sdf::to_jcs(&signed).unwrap()).unwrap();
    assert!(verify_v1(honest.as_bytes()).is_ok());
    let aliased = honest.replace('\u{fffd}', "\\ud800");
    assert_eq!(
        verify_v1(aliased.as_bytes()).unwrap_err(),
        SdfError::Malformed(Malformed::Json(JsonError::LoneSurrogate))
    );
}

/// N1 against a careless caller who pinned the weak DID itself: the anchor step
/// can't help, so weak-key rejection and `verify_strict` are what stop it.
#[test]
fn n1_forgery_fails_even_if_a_caller_pins_the_weak_did() {
    let mut doc = n1_doc();
    doc.insert("sigs".into(), sigs(&[(WEAK_DID, FORGED_SIG)]));
    let careless = Context::new().anchor(WEAK_DID);
    let err = sdf::verify(
        &sdf::to_jcs(&doc).unwrap(),
        "deck12.token",
        &reg(),
        &careless,
        NOW,
    )
    .unwrap_err();
    assert_eq!(err.code(), "bad-signature");
}
