//! # xip-core
//!
//! The identity and wire-format core of the Exosphere Invocation Protocol:
//! DIDs, signed envelopes, capability tokens, and the key custody around them.
//! Transport-free and runtime-free by design — no HTTP, no tokio, no routing,
//! no compression. Those belong to whatever carries these bytes.
//!
//! ## Why this crate exists
//!
//! XIP's wire types were already dependency-light and already free of
//! Exosphere-internal coupling; what they lacked was a home of their own and
//! a stated adversary. This crate is that home. **Read `THREAT_MODEL.md`
//! before building on it** — it is short, and it is the document that says
//! which guarantees here are real and which are decorative.
//!
//! The one-line version, because it changes how every signature below should
//! be read: on a single box agents commonly run as the **same uid with no
//! isolation**, so local signatures buy **integrity** and **future
//! federation**, not **authenticity against a co-resident agent**.
//!
//! ## Layout
//!
//! - [`identity`] — key custody: generation, `0600` persistence, DID derivation.
//!   The only module where the threat model has teeth.
//! - [`envelope`] — signed `XipEnvelope` / `XipMessage`.
//! - [`capability`] — capability tokens, scopes, delegation.
//! - [`invocation`] — invocation and response shapes.
//! - [`name_claim`] — RFC-0012 alias-key derivation and chain verification.
//! - [`sdf`] — SDF/1, the one signed-document format (strict SDF-JSON, JCS,
//!   registry, `verify` with no key parameter). See `docs/SDF.md`.
//! - [`constraints`] — the Mycelium constraint claim. Named for its consumer but
//!   genuinely wire: it travels *inside* [`XipEnvelope`] as a field, so it
//!   cannot live outside the crate that defines the envelope.
//! - [`types`], [`error`] — supporting aliases and the error enum.
//!
//! ## What was deliberately left behind
//!
//! Carved from `exosphere/crates/mesh-proto`, minus everything that is
//! transport rather than identity: `MeshRequest`/`MeshResponse` (point-to-point
//! mesh payloads) and the libp2p / Kademlia / gossipsub protocol identifiers
//! (`MESH_PROTOCOL_ID`, `KAD_PROTOCOL_ID`, `KAD_FEDERATION_PREFIX`, `CAP_TOPIC`,
//! `HEALTH_TOPIC`). Those stay with the mesh, which is their only consumer.
//! See `README.md` for the migration path.
//!
//! ## Scope discipline
//!
//! Every cryptographic mechanism here names, in its own documentation, the
//! adversary it defeats. A mechanism that cannot name one does not belong in
//! this crate — that rule is what keeps an identity core from growing
//! revocation, delegation chains and freshness windows simply because those
//! are what identity layers tend to have.

pub mod capability;
pub mod constraints;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod invocation;
pub mod name_claim;
pub mod sdf;
pub mod types;

pub use capability::{
    mint_capability_token, CapabilityScope, CapabilityToken, CapabilityTokenBuilder, NetworkScope,
    TokenDelegation,
};
// Re-export only the top wire type at the crate root; the sub-constraint types
// (`InferenceConstraints`/`StorageConstraints`) share names with the richer
// `mycelium::capabilities` structs, so reach them via `constraints::*` to keep
// glob-imports collision-free.
pub use constraints::MyceliumCapabilityConstraints;
pub use envelope::{XipEnvelope, XipMessage};
pub use error::{ProtoError, ProtoResult};
pub use identity::XipIdentity;
pub use invocation::{
    InvocationType, ResponseType, SignalMessage, StreamChunk, SubscriptionEvent, XipErrorResponse,
    XipResponse,
};
pub use name_claim::{name_alias_key, verify_chain, NameClaim};
pub use types::{CapabilityId, Did, MessageId, Nonce, ServiceId, Signature, Timestamp};

/// The XIP envelope's protocol version, written into every [`XipEnvelope`].
pub const XIP_PROTOCOL_VERSION: &str = "1.0";

/// Derive an Ed25519 verifying key from a `did:key:z<multibase-bs58>` DID.
///
/// The DID encodes the public key as `bs58(0xed01 || 32-byte-pubkey)`, where
/// `0xed01` is the ed25519-pub multicodec prefix. This matches the scheme used
/// by exosphere's identity layer and by mycelium-light.
///
/// The inverse of [`XipIdentity::did_to_public_key`], differing only in that it
/// returns a typed key and a reason for failure rather than an `Option`.
pub fn verifying_key_from_did(did: &str) -> ProtoResult<ed25519_dalek::VerifyingKey> {
    let z_str = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| ProtoError::InvalidSignature(format!("not a did:key DID: {did}")))?;
    let decoded = bs58::decode(z_str)
        .into_vec()
        .map_err(|e| ProtoError::InvalidSignature(format!("invalid did:key encoding: {e}")))?;
    let raw = decoded.strip_prefix(&[0xed_u8, 0x01]).ok_or_else(|| {
        ProtoError::InvalidSignature("not an ed25519 did:key (missing 0xed01 prefix)".to_string())
    })?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        ProtoError::InvalidSignature("ed25519 public key must be 32 bytes".to_string())
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|e| ProtoError::InvalidSignature(format!("invalid ed25519 public key: {e}")))
}
