//! Key custody — the layer the wire types deliberately do not have.
//!
//! Everything in [`crate::envelope`] takes a `SigningKey` as a *parameter*: it
//! signs and verifies but never decides where a key lives. That is the right
//! split, and it leaves exactly one question unanswered — **who holds the
//! private key, and what protects it**. This module answers it, and is
//! therefore the only place in this crate where the threat model has teeth.
//!
//! # What a signature here does and does not prove
//!
//! Read `THREAT_MODEL.md` before relying on any of this. The short version:
//! on a single box every agent typically runs as the **same uid with no
//! isolation**, so a co-resident process can read this key file and sign as
//! you. Local signatures buy **integrity** and **future federation**; they do
//! **not** buy authenticity against a co-resident agent. File permissions are
//! a boundary only once a second uid exists — which is why they are enforced
//! here rather than left to the caller.

use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;

use crate::error::{ProtoError, ProtoResult};
use crate::types::Did;

/// The mode a private key file is created with, and the widest mode
/// [`XipIdentity::load`] will accept.
#[cfg(unix)]
pub const KEY_FILE_MODE: u32 = 0o600;

/// A DID-based identity: Ed25519 key material plus its derived `did:key`.
#[derive(Clone)]
pub struct XipIdentity {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    did: Did,
}

impl XipIdentity {
    /// Generate a fresh identity. Nothing is written to disk.
    pub fn generate() -> Self {
        Self::from_signing_key(SigningKey::generate(&mut OsRng))
    }

    /// Rebuild an identity from raw private key bytes.
    pub fn from_signing_key_bytes(bytes: [u8; 32]) -> Self {
        Self::from_signing_key(SigningKey::from_bytes(&bytes))
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        let did = Self::derive_did(&verifying_key);
        Self {
            signing_key,
            verifying_key,
            did,
        }
    }

    /// Load an identity from `path`, or generate and persist one if absent.
    ///
    /// The key is created `0600` and a key file **wider than `0600` is
    /// refused**, mirroring `ssh`. See [`Self::load`] for why refusing is the
    /// right default even though it can be inconvenient.
    pub fn load_or_generate(path: &std::path::Path) -> ProtoResult<Self> {
        match Self::load(path) {
            Ok(identity) => Ok(identity),
            Err(ProtoError::KeyNotFound(_)) => {
                let identity = Self::generate();
                identity.save(path)?;
                Ok(identity)
            }
            Err(e) => Err(e),
        }
    }

    /// Load an identity from an existing key file.
    ///
    /// Returns [`ProtoError::KeyNotFound`] if the file is absent, and
    /// [`ProtoError::InsecureKeyPermissions`] if its mode is wider than
    /// `0600`. The permission check is a *refusal*, not a warning: a private
    /// key that other accounts can read has already lost the only property
    /// that made it a private key, and silently using it converts a
    /// recoverable mistake into signed messages nobody can trust.
    pub fn load(path: &std::path::Path) -> ProtoResult<Self> {
        if !path.exists() {
            return Err(ProtoError::KeyNotFound(path.display().to_string()));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|e| ProtoError::Io(e.to_string()))?
                .permissions()
                .mode()
                & 0o777;
            if mode & !KEY_FILE_MODE != 0 {
                return Err(ProtoError::InsecureKeyPermissions {
                    path: path.display().to_string(),
                    mode,
                });
            }
        }

        let bytes = std::fs::read(path).map_err(|e| ProtoError::Io(e.to_string()))?;
        let key_bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            ProtoError::InvalidIdentity(format!(
                "key file is {} bytes, expected exactly 32",
                bytes.len()
            ))
        })?;
        Ok(Self::from_signing_key_bytes(key_bytes))
    }

    /// Write the private key to `path` with mode `0600`.
    ///
    /// The mode is applied **at creation** rather than after the write, so the
    /// key is never briefly world-readable on disk — a `write`-then-`chmod`
    /// leaves a window a co-resident process can lose a race in.
    pub fn save(&self, path: &std::path::Path) -> ProtoResult<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| ProtoError::Io(e.to_string()))?;
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(KEY_FILE_MODE);
        }
        let mut file = opts.open(path).map_err(|e| ProtoError::Io(e.to_string()))?;

        use std::io::Write;
        file.write_all(&self.signing_key.to_bytes())
            .map_err(|e| ProtoError::Io(e.to_string()))?;

        // An existing file keeps its old mode through OpenOptions::mode, which
        // only applies on creation -- so narrow it explicitly too.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(KEY_FILE_MODE))
                .map_err(|e| ProtoError::Io(e.to_string()))?;
        }
        Ok(())
    }

    /// Derive a `did:key:z…` DID from an Ed25519 public key (multicodec `0xed01`).
    fn derive_did(verifying_key: &VerifyingKey) -> Did {
        let mut bytes = vec![0xed, 0x01];
        bytes.extend_from_slice(verifying_key.as_bytes());
        format!("did:key:z{}", bs58::encode(&bytes).into_string())
    }

    /// Extract the public key from a DID.
    ///
    /// Accepts `did:key:z…` and legacy `did:exo:…`; both carry
    /// `bs58(0xed01 || pubkey32)`.
    pub fn did_to_public_key(did: &str) -> Option<[u8; 32]> {
        let bytes = crate::did_key_bytes(did, true).ok()?;
        // a weak (small-order) key verifies forged signatures: not an identity
        VerifyingKey::from_bytes(&bytes)
            .ok()
            .filter(|k| !k.is_weak())
            .map(|_| bytes)
    }

    /// This identity's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The raw public key bytes.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// A short, human-comparable fingerprint of the public key.
    ///
    /// For display only — it is a truncation, so never compare identities by it.
    pub fn fingerprint(&self) -> String {
        bs58::encode(&self.verifying_key.as_bytes()[..8]).into_string()
    }

    /// Sign a message with this identity's private key.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing_key.sign(message).to_bytes().to_vec()
    }

    /// Verify a detached signature against a raw public key.
    pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
        let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        if verifying_key.is_weak() {
            return false;
        }
        let Ok(sig_bytes) = TryInto::<[u8; 64]>::try_into(signature) else {
            return false;
        };
        verifying_key
            .verify_strict(message, &Ed25519Signature::from_bytes(&sig_bytes))
            .is_ok()
    }

    /// The private key bytes. Handle with the same care as the key file.
    pub fn to_signing_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// The signing key, for the `envelope`/`capability` constructors.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// The verifying key, for signature checks.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

/// Deliberately omits the key material, so an accidental `{:?}` in a log
/// cannot leak it.
impl std::fmt::Debug for XipIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XipIdentity")
            .field("did", &self.did)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "xip-core-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn did_roundtrips_through_the_public_key() {
        let id = XipIdentity::generate();
        assert!(id.did().starts_with("did:key:z"), "got {}", id.did());
        assert_eq!(
            XipIdentity::did_to_public_key(id.did()),
            Some(id.public_key_bytes())
        );
    }

    #[test]
    fn sign_verify_roundtrip_and_rejects_a_foreign_key() {
        let id = XipIdentity::generate();
        let msg = b"attested payload";
        let sig = id.sign(msg);
        assert!(XipIdentity::verify(&id.public_key_bytes(), msg, &sig));

        let other = XipIdentity::generate();
        assert!(
            !XipIdentity::verify(&other.public_key_bytes(), msg, &sig),
            "a signature verified against the wrong key"
        );
        assert!(
            !XipIdentity::verify(&id.public_key_bytes(), b"tampered", &sig),
            "a signature verified over tampered bytes"
        );
    }

    #[test]
    fn verify_rejects_a_malformed_signature_without_panicking() {
        let id = XipIdentity::generate();
        assert!(!XipIdentity::verify(&id.public_key_bytes(), b"m", b"short"));
        assert!(!XipIdentity::verify(
            &id.public_key_bytes(),
            b"m",
            &[0u8; 64]
        ));
    }

    #[test]
    fn round_trips_through_disk_preserving_the_did() {
        let d = scratch("roundtrip");
        let p = d.join("identity.key");
        let first = XipIdentity::load_or_generate(&p).unwrap();
        let second = XipIdentity::load_or_generate(&p).unwrap();
        assert_eq!(first.did(), second.did(), "reload produced a different DID");
        assert_eq!(first.to_signing_key_bytes(), second.to_signing_key_bytes());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn debug_never_prints_key_material() {
        let id = XipIdentity::generate();
        let rendered = format!("{id:?}");
        let secret = bs58::encode(id.to_signing_key_bytes()).into_string();
        assert!(!rendered.contains(&secret), "Debug leaked the private key");
        assert!(rendered.contains(id.did()));
    }

    #[test]
    fn rejects_a_key_file_of_the_wrong_length() {
        let d = scratch("badlen");
        let p = d.join("identity.key");
        std::fs::write(&p, b"too short").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            XipIdentity::load(&p),
            Err(ProtoError::InvalidIdentity(_))
        ));
        let _ = std::fs::remove_dir_all(&d);
    }
}
