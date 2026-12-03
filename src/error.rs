use std::fmt;

/// Errors returned by xip-core.
///
/// Non-exhaustive: variants may be added in a minor release, so match with a `_` arm.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ProtoError {
    /// A signature is malformed or does not verify, or a key is unusable (weak, wrong length).
    InvalidSignature(String),
    /// A token or message is past its `exp`, or outside the freshness window.
    ExpiredToken(String),
    /// A token or message is not valid yet: `nbf` or `iat` is in the future.
    NotYetValid(String),
    /// A capability, token or envelope is malformed or refused (not a signature or time problem).
    InvalidCapability(String),
    /// A DID is not a well-formed ed25519 `did:key`.
    InvalidDid(String),
    /// A name breaks the name grammar or its chain rules.
    InvalidName(String),
    /// A peer sent an error code this version does not know. The code and message are kept.
    UnknownErrorCode {
        /// The numeric code as received.
        code: i32,
        /// The message as received.
        message: String,
    },
    /// JSON (de)serialization failed.
    Serialization(String),
    /// The key file named does not exist.
    KeyNotFound(String),
    /// A key file exists but is not a valid identity (wrong length, etc.).
    InvalidIdentity(String),
    /// A private key file is readable beyond its owner. Refused rather than
    /// warned about -- see `identity::XipIdentity::load`.
    InsecureKeyPermissions {
        /// The key file's path.
        path: String,
        /// The file's permission bits.
        mode: u32,
    },
    /// Filesystem failure while reading or writing key material.
    Io(String),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature(m) => write!(f, "invalid signature: {m}"),
            Self::ExpiredToken(m) => write!(f, "expired token: {m}"),
            Self::NotYetValid(m) => write!(f, "not yet valid: {m}"),
            Self::InvalidDid(m) => write!(f, "invalid did: {m}"),
            Self::InvalidName(m) => write!(f, "invalid name: {m}"),
            Self::UnknownErrorCode { code, message } => {
                write!(f, "unknown error code {code}: {message}")
            }
            Self::InvalidCapability(m) => write!(f, "invalid capability: {m}"),
            Self::Serialization(m) => write!(f, "serialization error: {m}"),
            Self::KeyNotFound(p) => write!(f, "no key file at {p}"),
            Self::InvalidIdentity(m) => write!(f, "invalid identity: {m}"),
            Self::InsecureKeyPermissions { path, mode } => write!(
                f,
                "private key {path} has mode {mode:04o}; refusing to use a key \
                 readable beyond its owner (expected 0600)"
            ),
            Self::Io(m) => write!(f, "io error: {m}"),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<serde_json::Error> for ProtoError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e.to_string())
    }
}

/// Result alias with [`ProtoError`] as the error.
pub type ProtoResult<T> = Result<T, ProtoError>;
