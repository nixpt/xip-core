//! XIP-1 golden vectors: `xip.cap` v1 and `xip.envelope` v1 from fixed keys and
//! fields, byte for byte (docs/ENCODING.md prints the same values). Ed25519 is
//! deterministic, so the signatures are fixed too.

use chrono::{TimeZone, Utc};
use std::collections::HashMap;
use xip_core::sdf::{self, Object};
use xip_core::{CapabilityScope, CapabilityToken, InvocationType, XipIdentity, XipMessage};

pub fn vector_token() -> CapabilityToken {
    let iss = XipIdentity::from_signing_key_bytes([1; 32]);
    let aud = XipIdentity::from_signing_key_bytes([2; 32]);
    let mut t = CapabilityToken {
        id: "token_0123456789abcdef".into(),
        aud: aud.did().into(),
        iss: iss.did().into(),
        capability: "net.echo".into(),
        scope: CapabilityScope::Service("echo".into()),
        exp: Some(Utc.timestamp_opt(1_791_291_600, 0).unwrap()),
        nbf: None,
        iat: Utc.timestamp_opt(1_791_288_000, 0).unwrap(),
        metadata: HashMap::from([("purpose".to_string(), serde_json::json!("vector"))]),
        sig: String::new(),
    };
    t.sign(iss.signing_key()).unwrap();
    t
}

pub fn vector_message() -> XipMessage {
    let from = XipIdentity::from_signing_key_bytes([2; 32]);
    XipMessage {
        xip: "1.0".into(),
        id: "00000000000000ff".into(),
        from: from.did().into(),
        to: XipIdentity::from_signing_key_bytes([1; 32]).did().into(),
        invocation: InvocationType::Invoke("net.echo".into()),
        body: serde_json::json!({"d": "aGk="}),
        capability_token: Some(vector_token()),
        mycelium_constraints: None,
        nonce: "nonce-vector".into(),
        ts: 1_791_288_060,
    }
}

fn input(p: &Object) -> String {
    let ty = p["type"].as_str().unwrap().to_string();
    let bytes = sdf::signing_input(&ty, 1, p).unwrap();
    String::from_utf8(bytes).unwrap()
}

const TOKEN_INPUT: &str = "sdf/1\x00xip.cap\x001\x00{\"aud\":\"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH\",\"cap\":\"net.echo\",\"exp\":1791291600,\"iat\":1791288000,\"iss\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"jti\":\"token_0123456789abcdef\",\"meta\":{\"purpose\":\"vector\"},\"scope\":\"service:echo\",\"type\":\"xip.cap\",\"v\":1}";
const TOKEN_SIG: &str =
    "sdf1:PiWd88eLnTczPeh3nEqTxmBWg9C4ZdiTGv60Llvutivm3PKE3dOHGMAA0IUrYqQdzSDJmfpvIIsPJnNYAYCJAg";
const ENV_INPUT: &str = "sdf/1\x00xip.envelope\x001\x00{\"body_sha256\":\"sha256:8ba2132587a870e2e5c1bffea7da23751c854bf696e62cd2c88a39ea26e432d9\",\"from\":\"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH\",\"iat\":1791288060,\"id\":\"00000000000000ff\",\"invocation\":{\"cap\":\"net.echo\",\"type\":\"Invoke\"},\"nonce\":\"nonce-vector\",\"to\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"token\":{\"aud\":\"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH\",\"cap\":\"net.echo\",\"exp\":1791291600,\"iat\":1791288000,\"iss\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"jti\":\"token_0123456789abcdef\",\"meta\":{\"purpose\":\"vector\"},\"scope\":\"service:echo\",\"sigs\":[{\"by\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"sig\":\"PiWd88eLnTczPeh3nEqTxmBWg9C4ZdiTGv60Llvutivm3PKE3dOHGMAA0IUrYqQdzSDJmfpvIIsPJnNYAYCJAg\"}],\"type\":\"xip.cap\",\"v\":1},\"type\":\"xip.envelope\",\"v\":1}";
const ENV_SIG: &str =
    "sdf1:a5vAqjVAqHdfH2qc4eLhJ4M_9y9PGd_Drm7wmtwlj6jiu8aWGpV77bZaCIiKP6mZX18gRyxlEIi6Ds8rjQzBCQ";

#[test]
fn xip_cap_v1_vector() {
    let t = vector_token();
    assert_eq!(input(&t.to_sdf().unwrap()), TOKEN_INPUT);
    assert_eq!(t.sig, TOKEN_SIG);
    let key = *XipIdentity::from_signing_key_bytes([1; 32]).verifying_key();
    assert!(t
        .verify_format(&key, Utc.timestamp_opt(1_791_288_000, 0).unwrap())
        .is_ok());
}

#[test]
fn xip_envelope_v1_vector() {
    let m = vector_message();
    let from = XipIdentity::from_signing_key_bytes([2; 32]);
    assert_eq!(input(&m.to_sdf().unwrap()), ENV_INPUT);
    let sig = m.sign(from.signing_key()).unwrap();
    assert_eq!(sig, ENV_SIG);
    let now = Utc.timestamp_opt(1_791_288_060, 0).unwrap();
    assert!(m.verify_format(from.verifying_key(), &sig, now).is_ok());
}
