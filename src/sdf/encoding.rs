//! SIGNING-SPEC §6 value encodings: `did:key` identities, base64url signatures,
//! `sha256:` digests.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::fmt;

/// Longest DID string accepted **before** any decoding (ed25519 did:keys are 56
/// characters). Adversary: resource exhaustion on untrusted input (XIP-2 item 3,
/// a 200 KB DID took 8.2 s to reject).
pub const MAX_DID_LEN: usize = 60;

/// Length of a canonical base64url Ed25519 signature (64 bytes, no padding).
pub const SIG_B64_LEN: usize = 86;

/// Why a DID or signature string was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodingError {
    /// Not `did:key:z…`, too long, bad base58, wrong multicodec or length.
    MalformedDid,
    /// The 32 bytes are not a canonically encoded curve point.
    NotAPoint,
    /// The key is of small order (SIGNING-SPEC §6, vector N1).
    WeakKey,
    /// The DID does not re-encode to itself (aliasing).
    NonCanonicalDid,
    /// Not exactly 86 characters of base64url, or non-zero unused bits (N7).
    MalformedSignature,
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedDid => write!(f, "malformed did:key"),
            Self::NotAPoint => write!(f, "did:key is not a valid ed25519 point"),
            Self::WeakKey => write!(f, "weak (small-order) key"),
            Self::NonCanonicalDid => write!(f, "did:key does not re-encode to itself"),
            Self::MalformedSignature => write!(f, "malformed signature"),
        }
    }
}

impl std::error::Error for EncodingError {}

/// `did:key:z` + base58btc(`0xed 0x01` ‖ 32-byte key).
pub fn did_from_key(key: &VerifyingKey) -> String {
    let mut bytes = Vec::with_capacity(34);
    bytes.extend_from_slice(&[0xed, 0x01]);
    bytes.extend_from_slice(key.as_bytes());
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

/// Parse an SDF DID (§6). Only `did:key` ed25519; `did:exo:` is not an SDF DID.
///
/// Rejects: anything over [`MAX_DID_LEN`] before decoding, a wrong multicodec,
/// wrong length or trailing bytes, a non-canonical or invalid point, a weak
/// (small-order) key, and a string that does not re-encode to itself.
pub fn parse_did(did: &str) -> Result<VerifyingKey, EncodingError> {
    if did.len() > MAX_DID_LEN {
        return Err(EncodingError::MalformedDid);
    }
    let z = did
        .strip_prefix("did:key:z")
        .ok_or(EncodingError::MalformedDid)?;
    let raw = bs58::decode(z)
        .into_vec()
        .map_err(|_| EncodingError::MalformedDid)?;
    let key: [u8; 32] = raw
        .strip_prefix(&[0xed, 0x01])
        .and_then(|k| k.try_into().ok())
        .ok_or(EncodingError::MalformedDid)?;
    // ed25519-dalek's `from_bytes` reduces a y-coordinate ≥ p silently, so a
    // non-canonical encoding would alias a canonical key. Refuse it here.
    if !is_canonical_y(&key) {
        return Err(EncodingError::NotAPoint);
    }
    let vk = VerifyingKey::from_bytes(&key).map_err(|_| EncodingError::NotAPoint)?;
    if vk.is_weak() {
        return Err(EncodingError::WeakKey);
    }
    if did_from_key(&vk) != did {
        return Err(EncodingError::NonCanonicalDid);
    }
    Ok(vk)
}

/// The low 255 bits, little-endian, are `< p = 2^255 − 19`.
fn is_canonical_y(b: &[u8; 32]) -> bool {
    let top = b[31] & 0x7f == 0x7f && b[1..31].iter().all(|&x| x == 0xff);
    !(top && b[0] >= 0xed)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (k, &b)| acc | (b as u32) << (16 - 8 * k));
        let chars = chunk.len() + 1;
        for k in 0..chars {
            out.push(B64[((n >> (18 - 6 * k)) & 63) as usize] as char);
        }
    }
    out
}

fn b64_digit(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    } as u32)
}

/// Decode a signature string: exactly 86 base64url characters, the 4 unused
/// low bits of the last character zero (vector N7), and the result re-encodes
/// to the input.
pub fn decode_signature(s: &str) -> Result<[u8; 64], EncodingError> {
    let bad = EncodingError::MalformedSignature;
    let b = s.as_bytes();
    if b.len() != SIG_B64_LEN {
        return Err(bad);
    }
    let mut out = [0u8; 64];
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut n = 0;
    for &c in b {
        acc = (acc << 6) | b64_digit(c).ok_or(bad.clone())?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out[n] = (acc >> bits) as u8;
            n += 1;
            acc &= (1 << bits) - 1;
        }
    }
    // 86 × 6 = 516 bits = 64 bytes + 4 leftover bits, which must be zero.
    if n != 64 || acc != 0 {
        return Err(bad);
    }
    // Belt and braces: a decoder that tolerated something above is caught here.
    if b64url_encode(&out) != s {
        return Err(bad);
    }
    Ok(out)
}

/// `"sha256:" ‖ lowercase hex(SHA-256(bytes))`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Key commitment (§6): `sha256:` of the 32 raw public-key bytes.
pub fn key_commitment(key: &VerifyingKey) -> String {
    sha256_digest(key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip_and_canonicality() {
        let bytes: Vec<u8> = (0u8..64).collect();
        let s = b64url_encode(&bytes);
        assert_eq!(s.len(), 86);
        assert_eq!(decode_signature(&s).unwrap().to_vec(), bytes);
        // Flip an unused low bit of the last character.
        let mut t = s.into_bytes();
        let last = t.len() - 1;
        let d = b64_digit(t[last]).unwrap() | 1;
        t[last] = B64[d as usize];
        assert_eq!(
            decode_signature(std::str::from_utf8(&t).unwrap()),
            Err(EncodingError::MalformedSignature)
        );
        assert!(decode_signature(&"A".repeat(85)).is_err());
        assert!(decode_signature(&format!("{}==", "A".repeat(84))).is_err());
        assert!(decode_signature(&format!("{}+A", "A".repeat(84))).is_err());
        assert_eq!(
            b64url_encode(b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"),
            "AAECAwQFBgcICQoLDA0ODw"
        );
    }

    #[test]
    fn did_rules() {
        let a = "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw";
        let vk = parse_did(a).unwrap();
        assert_eq!(did_from_key(&vk), a);
        assert_eq!(
            parse_did("did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj"),
            Err(EncodingError::WeakKey)
        );
        assert_eq!(
            parse_did(&format!("{a}{}", "1".repeat(10))),
            Err(EncodingError::MalformedDid)
        );
        assert_eq!(parse_did("did:exo:abc"), Err(EncodingError::MalformedDid));
        // Trailing byte after the key.
        let mut raw = vec![0xed, 0x01];
        raw.extend_from_slice(vk.as_bytes());
        raw.push(0);
        let long = format!("did:key:z{}", bs58::encode(&raw).into_string());
        assert_eq!(parse_did(&long), Err(EncodingError::MalformedDid));
        // Leading-zero aliasing: base58 '1' prefix decodes to a leading 0x00.
        let alias = format!("did:key:z1{}", &a["did:key:z".len()..]);
        assert!(parse_did(&alias).is_err());
        // Non-canonical y (≥ p).
        let mut y = [0xffu8; 32];
        y[0] = 0xee;
        y[31] = 0x7f;
        assert!(!is_canonical_y(&y));
        let mut raw = vec![0xed, 0x01];
        raw.extend_from_slice(&y);
        let nc = format!("did:key:z{}", bs58::encode(&raw).into_string());
        assert_eq!(parse_did(&nc), Err(EncodingError::NotAPoint));
    }
}
