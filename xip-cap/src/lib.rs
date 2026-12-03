//! # xip-cap: one capability model
//!
//! A capability is a name, a grant of it, and a check in front of a host action.
//! This crate is the name and the check, with no dependencies and no crypto, so a
//! kernel or a VM can use it. The signed grant (`xip.grant`) lives in `xip-core`.
//!
//! * [`Capability`]: the grammar `namespace.action[:scope]`, validated against the
//!   [`registry`]. Unregistered names fail closed (`x-<owner>.*` excepted).
//! * [`ScopeKind`]: eight scope kinds, each with one `covers` rule.
//! * [`GrantSet`]: a normalized set plus integer limits. [`GrantSet::narrows`] is
//!   the delegation rule (a child may only narrow); [`GrantSet::decide`] is the
//!   per-call answer. Both deny by default.
//! * [`Authority`] and [`Confiner`]: the two enforcer seams. Backends are separate
//!   crates.
//!
//! ```
//! use xip_cap::{Capability, GrantSet};
//! let grants = GrantSet::from_parts(["fs.write:/data", "net.connect:example.org:443"], []).unwrap();
//! let read = Capability::parse("fs.read:/data/x").unwrap(); // write implies read
//! assert!(grants.decide(&read, &[]).is_allow());
//! let other = Capability::parse("fs.read:/database").unwrap(); // not a path prefix match
//! assert!(!grants.decide(&other, &[]).is_allow());
//! ```
//!
//! ## Where it comes from
//!
//! Seeded from exo-light's `capsule-contract` (read-only copy of its invariants):
//! write implies read, scopes are validated at construction, and `io.file.read` /
//! `io.file.write` are read as `fs.read` / `fs.write`. It is not a drop-in: that
//! crate's `PathBuf` API is replaced by validated scope strings so the crate can be
//! `no_std`. The `capsule-contract` re-export shim is for its owner.
//!
//! `#![no_std]` with `alloc`. The default `std` feature only adds `std::error::Error`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cap;
pub mod registry;
pub mod scope;
pub mod set;

pub use cap::{CapError, Capability, MAX_CAP_LEN};
pub use scope::ScopeKind;
pub use set::{
    Authority, Confiner, Decision, GrantSet, Reason, SetError, Unsupported, MAX_CAPS, MAX_LIMIT,
};
