//! Grant sets, the per-call decision, and narrowing.
//!
//! This is the unsigned half. `xip-core` wraps a `GrantSet` in a signed
//! `xip.grant` and calls [`GrantSet::narrows`] for delegation.

use crate::cap::Capability;
use crate::registry;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Most caps one set may hold. A bound, so a hostile document cannot make the
/// quadratic `narrows` expensive (each pair is a bounded O(pattern x text) match).
pub const MAX_CAPS: usize = 64;
/// Largest limit value. Limits are integers that fit an SDF-JSON number (2^53 - 1).
pub const MAX_LIMIT: u64 = (1 << 53) - 1;

/// Why a set could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetError {
    /// A capability string failed to parse (the index is its position).
    BadCap(usize, crate::cap::CapError),
    /// More than [`MAX_CAPS`] capabilities.
    TooManyCaps,
    /// A limit key that is not in the registry. Unknown limits deny.
    UnknownLimit(String),
    /// A limit above [`MAX_LIMIT`].
    LimitTooLarge(String),
}

impl fmt::Display for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetError::BadCap(i, e) => write!(f, "capability {i}: {e}"),
            SetError::TooManyCaps => write!(f, "more than {MAX_CAPS} capabilities"),
            SetError::UnknownLimit(k) => write!(f, "unknown limit {k:?}"),
            SetError::LimitTooLarge(k) => write!(f, "limit {k:?} above {MAX_LIMIT}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SetError {}

/// A normalized set of capabilities plus numeric limits that apply to the set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantSet {
    caps: Vec<Capability>,
    limits: BTreeMap<String, u64>,
}

impl GrantSet {
    /// An empty set: no capabilities, no limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from capability strings and limits. Fails on an unregistered
    /// capability or limit key (an unknown limit means the whole grant is refused).
    /// Duplicates collapse, and a cap already covered by another in the set is kept
    /// out, so equal authority gives an equal set.
    pub fn from_parts<'a>(
        caps: impl IntoIterator<Item = &'a str>,
        limits: impl IntoIterator<Item = (&'a str, u64)>,
    ) -> Result<Self, SetError> {
        let mut set = GrantSet::new();
        for (i, c) in caps.into_iter().enumerate() {
            let cap = Capability::parse(c).map_err(|e| SetError::BadCap(i, e))?;
            set.add(cap)?;
        }
        for (k, v) in limits {
            set.set_limit(k, v)?;
        }
        Ok(set)
    }

    /// Add a capability (idempotent; absorbs what it covers, skipped if covered).
    pub fn add(&mut self, cap: Capability) -> Result<(), SetError> {
        if self.caps.iter().any(|c| c.covers(&cap)) {
            return Ok(());
        }
        self.caps.retain(|c| !cap.covers(c));
        if self.caps.len() >= MAX_CAPS {
            return Err(SetError::TooManyCaps);
        }
        self.caps.push(cap);
        self.caps.sort();
        Ok(())
    }

    /// Set a limit, e.g. `("dev.max_bytes", 1 << 30)`. The key must be registered.
    pub fn set_limit(&mut self, key: &str, value: u64) -> Result<(), SetError> {
        if !registry::limit_known(key) {
            return Err(SetError::UnknownLimit(key.to_string()));
        }
        if value > MAX_LIMIT {
            return Err(SetError::LimitTooLarge(key.to_string()));
        }
        self.limits.insert(key.to_string(), value);
        Ok(())
    }

    /// The capabilities in the set.
    pub fn caps(&self) -> &[Capability] {
        &self.caps
    }
    /// The limits, by key.
    pub fn limits(&self) -> &BTreeMap<String, u64> {
        &self.limits
    }

    /// Is `req` covered by some capability in the set (limits not consulted)?
    pub fn covers(&self, req: &Capability) -> bool {
        self.caps.iter().any(|c| c.covers(req))
    }

    /// Delegation rule: is `child` no broader than `self`?
    ///
    /// Every child capability is covered by a parent capability. For limits, a
    /// limit the parent has must be present in the child with a value no larger;
    /// a limit the parent lacks may be added (adding a limit narrows).
    pub fn narrows(&self, child: &GrantSet) -> bool {
        child.caps.iter().all(|c| self.covers(c))
            && self
                .limits
                .iter()
                .all(|(k, pv)| child.limits.get(k).is_some_and(|cv| cv <= pv))
    }

    /// Decide one call: may the holder of this set do `req`, using `usage` (the
    /// amounts this call would consume, by limit key)? Deny by default.
    pub fn decide(&self, req: &Capability, usage: &[(&str, u64)]) -> Decision {
        if !req.is_concrete() || (req.scope().is_none() && scoped(req)) {
            return Decision::Deny(Reason::BadRequest);
        }
        if !self.covers(req) {
            return Decision::Deny(Reason::NotCovered);
        }
        // Usage is per request namespace, and each key is summed if repeated.
        let mut used: BTreeMap<&str, u64> = BTreeMap::new();
        for (key, amount) in usage {
            if !registry::limit_known(key) {
                return Decision::Deny(Reason::UnknownLimit((*key).to_string()));
            }
            if key.split_once('.').map(|(ns, _)| ns) != Some(req.namespace()) {
                return Decision::Deny(Reason::BadRequest);
            }
            let e = used.entry(key).or_insert(0);
            *e = e.saturating_add(*amount);
        }
        // A limit the set carries for this namespace must be reported on: a caller
        // that leaves usage out does not get past it.
        for (key, max) in &self.limits {
            if key.split_once('.').map(|(ns, _)| ns) != Some(req.namespace()) {
                continue;
            }
            match used.get(key.as_str()) {
                None => return Decision::Deny(Reason::UsageMissing(key.clone())),
                Some(u) if u > max => return Decision::Deny(Reason::LimitExceeded(key.clone())),
                Some(_) => {}
            }
        }
        Decision::Allow
    }
}

/// Does this request's action take a scope (so a request without one is malformed)?
fn scoped(req: &Capability) -> bool {
    if registry::is_experimental(req.namespace()) {
        return true;
    }
    registry::action(req.namespace(), req.action())
        .is_some_and(|d| d.kind != crate::scope::ScopeKind::None)
}

/// The answer to "may this happen now".
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// The call may proceed.
    Allow,
    /// The call is denied, for the given reason.
    Deny(Reason),
}

impl Decision {
    /// True for [`Decision::Allow`].
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

/// Why a call was denied.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The request holds a wildcard, or lacks the scope its action needs.
    BadRequest,
    /// No capability in the set covers it.
    NotCovered,
    /// The call reports usage under a limit key the registry does not know.
    UnknownLimit(String),
    /// The call would exceed this limit.
    LimitExceeded(String),
    /// The set limits this key for the request's namespace and the call did not
    /// report its usage. An enforcer must always report usage for the keys it has.
    UsageMissing(String),
}

/// Per-call check. Backends implement this in front of a
/// host action: the osmosis authority, crush-vm's `dispatch_cap`, the yantra lease.
/// `subject` is a did:key, as text.
pub trait Authority {
    /// Decide whether `subject` (a did:key, as text) may perform `cap`, given the `usage` the call reports as `(limit key, amount)` pairs.
    fn authorize(&self, subject: &str, cap: &Capability, usage: &[(&str, u64)]) -> Decision;
}

impl Authority for GrantSet {
    /// A bare set has no per-subject table: it answers for whoever holds it.
    fn authorize(&self, _subject: &str, cap: &Capability, usage: &[(&str, u64)]) -> Decision {
        self.decide(cap, usage)
    }
}

/// A capability the confiner cannot express. Returned instead of silently allowing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported(pub String);

/// Ahead-of-time confinement: turn a grant set into an OS/runtime sandbox plan
/// (Landlock rules, WASI preopens). A confiner that cannot express a capability
/// returns [`Unsupported`] rather than ignoring it. Backends are separate crates.
pub trait Confiner {
    /// The sandbox plan this confiner produces.
    type Plan;
    /// Turn `grants` into a plan, or return [`Unsupported`] for a capability the confiner cannot express.
    fn confine(&self, grants: &GrantSet) -> Result<Self::Plan, Unsupported>;
}
