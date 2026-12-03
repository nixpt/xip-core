//! The capability name grammar:
//!
//! ```text
//! capability = namespace "." action [ ":" scope ]
//! namespace  = label            ; registered, or x-<owner>
//! action     = label | "*"
//! label      = [a-z][a-z0-9-]{0,31}
//! scope      = 1*VCHAR | "*"    ; interpreted by the action's scope kind
//! ```
//!
//! Two levels only. An omitted scope means the action's default scope, which is
//! **nothing**; `*` must be written to mean everything.

use crate::registry::{self, ActionDef};
use crate::scope::ScopeKind;
use alloc::string::{String, ToString};
use core::fmt;

/// Longest capability string accepted.
pub const MAX_CAP_LEN: usize = 256;

/// Why a capability string was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapError {
    /// Longer than [`MAX_CAP_LEN`].
    TooLong,
    /// Not `namespace.action`: no dot, an empty part, or more than one dot.
    Shape,
    /// A label outside `[a-z][a-z0-9-]{0,31}`.
    BadLabel(String),
    /// The namespace is not registered (and is not `x-<owner>`).
    UnknownNamespace(String),
    /// The action is not registered under its namespace.
    UnknownAction(String),
    /// The scope is not valid for the action's kind.
    BadScope,
    /// A scope on an action that takes none.
    ScopeNotAllowed,
    /// `ns.*` on a namespace whose actions take different scope kinds, with a
    /// scope other than `*`.
    AmbiguousWildcard,
}

impl fmt::Display for CapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CapError::TooLong => write!(f, "capability longer than {MAX_CAP_LEN} bytes"),
            CapError::Shape => write!(f, "capability must be namespace.action[:scope]"),
            CapError::BadLabel(l) => write!(f, "bad label {l:?}"),
            CapError::UnknownNamespace(n) => write!(f, "unregistered namespace {n:?}"),
            CapError::UnknownAction(n) => write!(f, "unregistered action {n:?}"),
            CapError::BadScope => write!(f, "scope is not valid for this action"),
            CapError::ScopeNotAllowed => write!(f, "this action takes no scope"),
            CapError::AmbiguousWildcard => {
                write!(f, "ns.* with mixed scope kinds takes only the scope `*`")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CapError {}

/// A parsed, validated capability. Construct through [`Capability::parse`]; the
/// fields are not public, so a value is always well-formed and registered.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability {
    ns: String,
    action: String,
    scope: Option<String>,
}

fn label_ok(l: &str) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `io.file.read` / `io.file.write` (capsule-contract, exosphere) are read as
/// `fs.read` / `fs.write`. Kept for callers still on the old names; it is to be
/// deprecated once they have moved, and removing it is a separate decision.
fn alias(s: &str) -> String {
    for (old, new) in [("io.file.read", "fs.read"), ("io.file.write", "fs.write")] {
        if let Some(rest) = s.strip_prefix(old) {
            if rest.is_empty() || rest.starts_with(':') {
                return alloc::format!("{new}{rest}");
            }
        }
    }
    s.to_string()
}

impl Capability {
    /// Parse `namespace.action[:scope]`. Fails closed on anything unregistered.
    pub fn parse(s: &str) -> Result<Self, CapError> {
        if s.len() > MAX_CAP_LEN {
            return Err(CapError::TooLong);
        }
        let s = alias(s);
        let (head, scope) = match s.split_once(':') {
            Some((h, sc)) => (h, Some(sc)),
            None => (s.as_str(), None),
        };
        let (ns, action) = head.split_once('.').ok_or(CapError::Shape)?;
        if action.contains('.') {
            return Err(CapError::Shape);
        }
        if !label_ok(ns) {
            return Err(CapError::BadLabel(ns.to_string()));
        }
        if action != "*" && !label_ok(action) {
            return Err(CapError::BadLabel(action.to_string()));
        }
        if !registry::namespace_known(ns) && !registry::is_experimental(ns) {
            return Err(CapError::UnknownNamespace(ns.to_string()));
        }
        let kind = if action == "*" {
            registry::uniform_kind(ns)
        } else if registry::is_experimental(ns) {
            Some(ScopeKind::Exact)
        } else {
            Some(
                registry::action(ns, action)
                    .ok_or_else(|| CapError::UnknownAction(alloc::format!("{ns}.{action}")))?
                    .kind,
            )
        };
        if let Some(sc) = scope {
            match kind {
                Some(ScopeKind::None) => return Err(CapError::ScopeNotAllowed),
                _ if sc == "*" => {}
                None => return Err(CapError::AmbiguousWildcard),
                Some(k) if !k.validate(sc) => return Err(CapError::BadScope),
                Some(_) => {}
            }
        }
        Ok(Capability {
            ns: ns.to_string(),
            action: action.to_string(),
            scope: scope.map(ToString::to_string),
        })
    }

    /// The namespace, before the dot.
    pub fn namespace(&self) -> &str {
        &self.ns
    }
    /// The action, after the dot; may be `*`.
    pub fn action(&self) -> &str {
        &self.action
    }
    /// The scope after `:`, if any.
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// No wildcard action, no `*` scope, no pattern or wildcard host: what a
    /// request must look like.
    pub fn is_concrete(&self) -> bool {
        if self.action == "*" {
            return false;
        }
        match (self.scope.as_deref(), self.kind()) {
            (Some("*"), _) => false,
            (Some(s), Some(k)) => k.concrete(s),
            _ => true,
        }
    }

    fn def(&self) -> Option<&'static ActionDef> {
        registry::action(&self.ns, &self.action)
    }

    /// The scope kind that applies to this capability, if one does.
    fn kind(&self) -> Option<ScopeKind> {
        if registry::is_experimental(&self.ns) {
            return Some(ScopeKind::Exact);
        }
        if self.action == "*" {
            registry::uniform_kind(&self.ns)
        } else {
            self.def().map(|d| d.kind)
        }
    }

    /// Does `self` (a grant) cover `req`?
    ///
    /// Same namespace; `self.action` is `*`, equal, or implies `req.action`
    /// (`fs.write` implies `fs.read`); and `self`'s scope covers `req`'s under the
    /// action's scope kind. A grant with no scope covers nothing scoped; a request
    /// with no scope asks for nothing and is covered by anything that names the action.
    pub fn covers(&self, req: &Capability) -> bool {
        if self.ns != req.ns {
            return false;
        }
        let action_ok = self.action == "*"
            || self.action == req.action
            || self
                .def()
                .is_some_and(|d| d.implies.contains(&req.action.as_str()));
        if !action_ok {
            return false;
        }
        // Mixed-kind `ns.*` on both sides can only be compared as `*` or equal.
        let Some(kind) = req.kind().or_else(|| self.kind()) else {
            return self.scope.as_deref() == Some("*") || self.scope == req.scope;
        };
        if kind == ScopeKind::None {
            return true;
        }
        match (self.scope.as_deref(), req.scope.as_deref()) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some("*"), Some(_)) => true,
            (Some(_), Some("*")) => false,
            (Some(g), Some(r)) => kind.covers(g, r),
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scope {
            Some(s) => write!(f, "{}.{}:{}", self.ns, self.action, s),
            None => write!(f, "{}.{}", self.ns, self.action),
        }
    }
}
