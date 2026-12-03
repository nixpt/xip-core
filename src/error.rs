use std::fmt;

#[derive(Debug, Clone)]
pub enum ProtoError {
    InvalidSignature(String),
    ExpiredToken(String),
    InvalidCapability(String),
    Serialization(String),
    /// The key file named does not exist.
    KeyNotFound(String),
    /// A key file exists but is not a valid identity (wrong length, etc.).
    InvalidIdentity(String),
    /// A private key file is readable beyond its owner. Refused rather than
    /// warned about -- see `identity::XipIdentity::load`.
    InsecureKeyPermissions {
        path: String,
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

pub type ProtoResult<T> = Result<T, ProtoError>;
