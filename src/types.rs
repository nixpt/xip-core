/// A decentralized identifier string; in practice an ed25519 `did:key:z...` (see [`crate::verifying_key_from_did`]).
pub type Did = String;
/// A capability identifier string.
pub type CapabilityId = String;
/// A service identifier string.
pub type ServiceId = String;
/// A message identifier string (a generated envelope `id` is 16 lowercase hex characters).
pub type MessageId = String;
/// A per-message nonce string (a generated one is bs58 of 16 random bytes).
pub type Nonce = String;
/// Unix time in whole seconds.
pub type Timestamp = i64;
/// A signature string: `sdf1:` followed by base64url for SDF/1, or bs58 for the legacy form.
pub type Signature = String;
