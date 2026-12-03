//! The one table of capability names.
//!
//! Adding a capability is a PR that adds one entry here plus a test. Granting or
//! checking a name that is not in the table fails closed. `x-<owner>.<action>`
//! namespaces are accepted without registration for prototyping; their scopes are
//! opaque ids and they never cross a federation boundary.

use crate::scope::ScopeKind;

/// One registered action.
#[derive(Clone, Copy, Debug)]
pub struct ActionDef {
    /// The namespace.
    pub ns: &'static str,
    /// The action name.
    pub action: &'static str,
    /// How the action's scope is interpreted.
    pub kind: ScopeKind,
    /// Actions this one also covers at the same scope. `fs.write` implies
    /// `fs.read`: a write-only directory grant cannot be expressed by every
    /// backend, so write is defined as read+write (capsule-contract invariant 2).
    pub implies: &'static [&'static str],
    /// A short description of what the action allows.
    pub meaning: &'static str,
}

const fn a(
    ns: &'static str,
    action: &'static str,
    kind: ScopeKind,
    meaning: &'static str,
) -> ActionDef {
    ActionDef {
        ns,
        action,
        kind,
        implies: &[],
        meaning,
    }
}

use ScopeKind::{Did, Exact, Glob, HostPort, Path, Sha256, Topic};

/// Registered actions. `store`, `chan`, `clock`, `sys`, `audio`, `mem` and `sync`
/// (antarikshya's `CallClass` table) are not registered yet: they join with the
/// antarikshya migration. Until then they are refused.
pub static ACTIONS: &[ActionDef] = &[
    a("fs", "read", Path, "read files below a directory"),
    ActionDef {
        ns: "fs",
        action: "write",
        kind: Path,
        implies: &["read"],
        meaning: "write files below a directory (implies fs.read at the same scope)",
    },
    a("fs", "list", Path, "list directory entries"),
    a("fs", "meta", Path, "read file metadata"),
    a("fs", "remove", Path, "remove files"),
    a("net", "connect", HostPort, "open an outbound connection"),
    a("net", "bind", HostPort, "listen on an address"),
    a("net", "resolve", HostPort, "resolve a name"),
    a("net", "send", HostPort, "send datagrams"),
    a("net", "recv", HostPort, "receive datagrams"),
    a("net", "subscribe", Topic, "subscribe to a gossip topic"),
    a(
        "exec",
        "run",
        Exact,
        "run a named program or polyglot runtime",
    ),
    a("exec", "spawn", Exact, "spawn a named capsule"),
    a("dev", "vector-add", Did, "vector-add on a device"),
    a("dev", "gemv", Did, "gemv on a device"),
    a("dev", "matmul", Did, "matmul on a device"),
    a("dev", "matmul-i32", Did, "integer matmul on a device"),
    a("dev", "qgemv", Did, "quantized gemv on a device"),
    a("dev", "resident", Did, "keep data resident on a device"),
    a("dev", "gpu", Did, "use a device's GPU"),
    a(
        "infer",
        "run",
        Sha256,
        "run inference with the model of this hash",
    ),
    a(
        "infer",
        "session",
        Sha256,
        "hold an inference session on the model of this hash",
    ),
    a("task", "submit", Exact, "submit a task against an offer id"),
    a("repo", "read", Glob, "read repositories matching a pattern"),
    a(
        "repo",
        "push",
        Glob,
        "push to repositories matching a pattern",
    ),
    a("mail", "send", Exact, "send mail as a mailbox"),
    a("svc", "call", Exact, "call a named service"),
    a("agent", "tool", Exact, "use a named agent tool"),
    a(
        "agent",
        "write",
        Path,
        "write below a path through an agent tool",
    ),
    a("agent", "shell", Exact, "run a shell command class"),
    a(
        "capsule",
        "publish",
        Exact,
        "publish a capsule under a package name",
    ),
];

/// A registered limit. The unit is in the key name; values are integers.
#[derive(Clone, Copy, Debug)]
pub struct LimitDef {
    /// The namespace.
    pub ns: &'static str,
    /// The limit key, with its unit in the name.
    pub key: &'static str,
    /// A short description of the limit.
    pub meaning: &'static str,
}

const fn l(ns: &'static str, key: &'static str, meaning: &'static str) -> LimitDef {
    LimitDef { ns, key, meaning }
}

/// Registered limits (`<ns>.<key>`). An unknown limit key means deny (fail closed).
/// Typed limits come later as `xip.grant` v2.
pub static LIMITS: &[LimitDef] = &[
    l("fs", "max_bytes", "bytes read or written"),
    l("net", "max_bytes", "bytes sent and received"),
    l("dev", "max_bytes", "device memory in bytes"),
    l("dev", "max_calls", "device calls"),
    l("infer", "max_tokens", "tokens of context or output"),
    l("infer", "max_calls", "inference calls"),
    l("task", "max_calls", "task submissions"),
    l("capsule", "max_calls", "publish operations"),
];

/// The registered action `ns.action`, if any.
pub fn action(ns: &str, action: &str) -> Option<&'static ActionDef> {
    ACTIONS.iter().find(|d| d.ns == ns && d.action == action)
}

/// Is `ns` a registered namespace?
pub fn namespace_known(ns: &str) -> bool {
    ACTIONS.iter().any(|d| d.ns == ns)
}

/// `x-<owner>`: accepted without registration.
pub fn is_experimental(ns: &str) -> bool {
    ns.len() > 2 && ns.starts_with("x-")
}

/// The one scope kind every action of `ns` shares, or `None` if they differ
/// (`net` mixes host:port and topics) or the namespace is unknown.
pub fn uniform_kind(ns: &str) -> Option<ScopeKind> {
    if is_experimental(ns) {
        return Some(Exact);
    }
    let mut it = ACTIONS.iter().filter(|d| d.ns == ns).map(|d| d.kind);
    let first = it.next()?;
    it.all(|k| k == first).then_some(first)
}

/// Is `key` (`<ns>.<limit>`) a registered limit?
pub fn limit_known(key: &str) -> bool {
    match key.split_once('.') {
        Some((ns, k)) => LIMITS.iter().any(|d| d.ns == ns && d.key == k),
        None => false,
    }
}
