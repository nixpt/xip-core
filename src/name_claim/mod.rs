//! Names: `xip.name` v1 on SDF/1, owner first.
//!
//! The identity is a did:key; a name only points to it. A name reads left to right
//! like a path: `nixpt.vega` is `vega` under `nixpt`. `@` is a display prefix and
//! never part of the wire name ([`display`] adds it, [`parse_display`] strips it).
//!
//! A **name certificate** is an SDF/1 document: `iss` signs, `name` is bound to
//! `sub` (a did:key) with a `kind`, inside federation `fed`, until `exp`.
//!
//! * a **sub-name** (`nixpt.vega`) is signed by its parent's current key, so the
//!   chain is checkable offline by walking up to the top-level name;
//! * a **top-level name** (`nixpt`) is issued by the federation's notary (a
//!   registrar DID the verifier pins) and is first come, first served per federation;
//! * `exp` is the certificate's `not_after` and is **enforced**: renewal is a new
//!   certificate. A relayed certificate cannot have its expiry changed, because
//!   `exp` is signed (SDF/1 signs the whole document).
//! * kinds: a top-level name is a `human` or an `org`; a sub-name is an `agent`,
//!   a `machine` or a `cluster`. An agent is owned by its owner, not by a box.
//!
//! Revocation follows SDF/1 `revoke{since}`: a verifier lists the keys it knows to
//! be revoked and from when; a certificate in the chain issued by such a key at or
//! after `since` is refused, and one issued before it is refused too unless the
//! verifier can anchor it (not supported here, so it fails closed).
//!
//! Limits, stated plainly: a revoked issuer key refuses every certificate it signed,
//! including ones issued before `since` (the verifier has no way to anchor them
//! yet: availability, not safety). A sub-name may itself be issued by an agent or
//! machine key (`acme.builder.ci`); the owner decides whether to let it. Top-level
//! "first come, first served" is the notary's promise and cannot be checked offline:
//! a notary that signs two `acme` certificates produces two that both verify.
//!
//! A sub-name may not be issued before its parent name (`iat`), so re-issuing a parent
//! with a later `iat` means re-signing its children.
//!
//! The old okd encoding is in [`legacy`]: read-only, removed in 0.2.0.

use crate::identity::XipIdentity;
use crate::sdf::{self, encoding, Context, Object, Registry, SdfError, TypeSchema, Value};
use std::fmt;

pub mod legacy;

/// Most labels in a name, and its longest form.
pub const MAX_LABELS: usize = 4;
/// Longest name, in bytes.
pub const MAX_NAME_LEN: usize = 128;
/// Longest single label, in bytes.
pub const MAX_LABEL_LEN: usize = 32;

/// Schema for `xip.name` v1: requires `name`, `sub`, `kind`, `fed` and `exp`; at most 2 KiB.
pub const NAME_V1: TypeSchema = TypeSchema::new("xip.name", 1)
    .required(&["name", "sub", "kind", "fed", "exp"])
    .max_size(2 * 1024);

/// SDF/1 plus `xip.name` v1.
pub fn registry() -> Registry {
    let mut r = Registry::sdf_v1();
    r.register(NAME_V1).expect("built-in schema is valid");
    r
}

/// What a name stands for. Carried in the certificate, never in the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// A person. May be a top-level name.
    Human,
    /// An organisation. May be a top-level name.
    Org,
    /// An agent. Only below a top-level name.
    Agent,
    /// A machine. Only below a top-level name.
    Machine,
    /// A cluster. Only below a top-level name.
    Cluster,
}

impl Kind {
    /// The wire string: `human`, `org`, `agent`, `machine` or `cluster`.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Human => "human",
            Kind::Org => "org",
            Kind::Agent => "agent",
            Kind::Machine => "machine",
            Kind::Cluster => "cluster",
        }
    }
    /// The inverse of [`Kind::as_str`]; `None` for any other string.
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "human" => Kind::Human,
            "org" => Kind::Org,
            "agent" => Kind::Agent,
            "machine" => Kind::Machine,
            "cluster" => Kind::Cluster,
            _ => return None,
        })
    }
    /// Top-level names are people and organisations; everything else lives under one.
    fn allowed_at(self, top_level: bool) -> bool {
        matches!(self, Kind::Human | Kind::Org) == top_level
    }
}

/// Why a name or certificate was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameError {
    /// The name breaks the grammar (named).
    Grammar(&'static str),
    /// SDF/1 refused the certificate (signature, schema, time, revoked key).
    Sdf(SdfError),
    /// A member has the wrong shape (named).
    Shape(&'static str),
    /// The chain is wrong: order, parent/child link, issuer, kind, federation.
    Chain(&'static str),
    /// The top-level issuer is not a registrar the verifier pins.
    UntrustedRegistrar(String),
}

impl From<SdfError> for NameError {
    fn from(e: SdfError) -> Self {
        NameError::Sdf(e)
    }
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grammar(m) => write!(f, "bad name: {m}"),
            Self::Sdf(e) => write!(f, "{e}"),
            Self::Shape(m) => write!(f, "malformed member: {m}"),
            Self::Chain(m) => write!(f, "name chain: {m}"),
            Self::UntrustedRegistrar(d) => {
                write!(f, "top-level issuer {d} is not a pinned registrar")
            }
        }
    }
}

impl std::error::Error for NameError {}

// ---- grammar -------------------------------------------------------------------

/// Validate a wire name: 1 to 4 labels joined by `.`, each `[a-z0-9][a-z0-9-]*` and
/// 1 to 32 characters, 128 characters in all. No `@`, no `_`, no empty label.
pub fn validate_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(NameError::Grammar("name must be 1 to 128 characters"));
    }
    let mut n = 0;
    for label in name.split('.') {
        n += 1;
        let b = label.as_bytes();
        if b.is_empty() || b.len() > MAX_LABEL_LEN {
            return Err(NameError::Grammar("labels are 1 to 32 characters"));
        }
        if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
            return Err(NameError::Grammar("a label starts with a-z or 0-9"));
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return Err(NameError::Grammar("labels use only a-z, 0-9 and -"));
        }
    }
    if n > MAX_LABELS {
        return Err(NameError::Grammar("at most 4 labels"));
    }
    Ok(())
}

/// The display form: `@` plus the name. Display only; never put it on the wire.
pub fn display(name: &str) -> String {
    format!("@{name}")
}

/// Read a name a person typed: one optional leading `@`, then the grammar.
pub fn parse_display(s: &str) -> Result<String, NameError> {
    let n = s.strip_prefix('@').unwrap_or(s);
    validate_name(n)?;
    Ok(n.to_string())
}

/// Owner first: the parent of `a.b.c` is `a.b`; a top-level name has none.
pub fn parent_of(name: &str) -> Option<&str> {
    name.rfind('.').map(|i| &name[..i])
}

/// The DHT key for a name in a federation: domain-separated
/// SHA-256 over length-prefixed fields, so no `federation`/`name` pair can collide
/// with another by shifting a separator.
pub fn name_dht_key(federation: &str, name: &str) -> Result<[u8; 32], NameError> {
    use sha2::{Digest, Sha256};
    check_fed(federation)?;
    validate_name(name)?;
    let mut h = Sha256::new();
    h.update(b"xip-name-key:v1\0");
    h.update((federation.len() as u32).to_be_bytes());
    h.update(federation.as_bytes());
    h.update((name.len() as u32).to_be_bytes());
    h.update(name.as_bytes());
    Ok(h.finalize().into())
}

// ---- building ------------------------------------------------------------------------

/// What an issuer fills in; [`sign_name`] adds `type`, `v` and `iss`.
#[derive(Clone, Debug)]
pub struct NameSpec {
    /// The full dotted name.
    pub name: String,
    /// The did:key the name points to.
    pub sub: String,
    /// What the name stands for.
    pub kind: Kind,
    /// The federation this name lives in.
    pub fed: String,
    /// Issue time, unix seconds.
    pub iat: i64,
    /// `not_after`: the certificate stops being valid here. Required.
    pub exp: i64,
}

fn check_fed(fed: &str) -> Result<(), NameError> {
    if fed.is_empty() || fed.len() > 64 || !fed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(NameError::Shape("fed"));
    }
    Ok(())
}

/// Sign a name certificate as `issuer`: the federation notary for a top-level name,
/// the parent's key for a sub-name. Checks the grammar, the kind for the level, and
/// that `exp` follows `iat`; whether the issuer is the right one is the verifier's
/// to decide ([`verify_name_chain`]).
pub fn sign_name(spec: &NameSpec, issuer: &XipIdentity) -> Result<Vec<u8>, NameError> {
    validate_name(&spec.name)?;
    check_fed(&spec.fed)?;
    encoding::parse_did(&spec.sub).map_err(|_| NameError::Shape("sub is not a did:key"))?;
    if !spec.kind.allowed_at(parent_of(&spec.name).is_none()) {
        return Err(NameError::Chain(
            "top-level names are human or org; sub-names are agent, machine or cluster",
        ));
    }
    if spec.exp <= spec.iat {
        return Err(NameError::Shape("exp must be after iat"));
    }
    let mut o = Object::new();
    let s = |v: &str| Value::String(v.to_string());
    o.insert("type".into(), s("xip.name"));
    o.insert("v".into(), Value::Int(1));
    o.insert("iss".into(), s(issuer.did()));
    o.insert(
        "iat".into(),
        Value::int(spec.iat).ok_or(NameError::Shape("iat"))?,
    );
    o.insert(
        "exp".into(),
        Value::int(spec.exp).ok_or(NameError::Shape("exp"))?,
    );
    o.insert("name".into(), s(&spec.name));
    o.insert("sub".into(), s(&spec.sub));
    o.insert("kind".into(), s(spec.kind.as_str()));
    o.insert("fed".into(), s(&spec.fed));
    let doc = sdf::sign(&registry(), &o, issuer)?;
    Ok(sdf::to_jcs(&doc)?)
}

// ---- verifying -----------------------------------------------------------------------

/// What the verifier brings.
#[derive(Clone, Debug)]
pub struct NamePolicy<'a> {
    /// The federation being resolved in. Every certificate must carry it.
    pub federation: &'a str,
    /// The federation notary DIDs the verifier pins; a top-level name must be
    /// issued by one of them.
    pub registrars: &'a [&'a str],
    /// Keys known to be revoked, `(did, since)` in unix seconds.
    pub revoked: &'a [(&'a str, i64)],
}

/// A verified name.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolvedName {
    /// The full dotted name.
    pub name: String,
    /// The did:key the name points to.
    pub sub: String,
    /// What the name stands for.
    pub kind: Kind,
    /// The federation the name lives in.
    pub fed: String,
    /// The earliest `exp` along the chain: when this resolution stops being good.
    pub valid_until: i64,
    /// `(name, iss, sub)` from the top-level name down to the leaf.
    pub chain: Vec<(String, String, String)>,
}

struct Cert {
    name: String,
    iss: String,
    sub: String,
    kind: Kind,
    fed: String,
    iat: i64,
    exp: i64,
}

fn read_cert(
    bytes: &[u8],
    policy: &NamePolicy<'_>,
    reg: &Registry,
    now: i64,
) -> Result<Cert, NameError> {
    let o = sdf::parse(bytes).map_err(|e| SdfError::Malformed(sdf::Malformed::Json(e)))?;
    let iss = o
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(NameError::Shape("iss"))?;
    // Self-anchored: the chain rules below decide whether `iss` is the right key.
    let mut ctx = Context::new().anchor(iss);
    for (did, since) in policy.revoked {
        ctx = ctx.revoked(*did, *since);
    }
    let ok = sdf::verify(bytes, "xip.name", reg, &ctx, now)?;
    let p = &ok.payload;
    let st = |k: &'static str| {
        p.get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(NameError::Shape(k))
    };
    let name = st("name")?;
    validate_name(&name)?;
    let sub = st("sub")?;
    encoding::parse_did(&sub).map_err(|_| NameError::Shape("sub is not a did:key"))?;
    let iat = p
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(NameError::Shape("iat"))?;
    let exp = p
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(NameError::Shape("exp"))?;
    if exp <= iat {
        return Err(NameError::Shape("exp must be after iat"));
    }
    let kind = Kind::parse(&st("kind")?).ok_or(NameError::Shape("kind"))?;
    let fed = st("fed")?;
    check_fed(&fed)?;
    Ok(Cert {
        name,
        iss: st("iss")?,
        sub,
        kind,
        fed,
        iat,
        exp,
    })
}

/// Verify a name chain, **leaf first**: `chain[0]` is the name being resolved,
/// `chain[i + 1]` is the certificate of its parent, and the last is a top-level
/// certificate issued by a pinned registrar.
///
/// Every certificate is checked (signature, schema, time at `now`, revoked keys);
/// each name's parent is the next certificate's name; each sub-name's `iss` is its
/// parent's `sub`; every certificate is in `policy.federation`; kinds fit the level.
/// Nothing is looked up: the presenter supplies the chain.
pub fn verify_name_chain(
    chain: &[&[u8]],
    policy: &NamePolicy<'_>,
    now: i64,
) -> Result<ResolvedName, NameError> {
    if chain.is_empty() {
        return Err(NameError::Chain("empty chain"));
    }
    if chain.len() > MAX_LABELS {
        return Err(NameError::Chain("longer than 4 certificates"));
    }
    let reg = registry();
    let mut certs = Vec::with_capacity(chain.len());
    for b in chain {
        certs.push(read_cert(b, policy, &reg, now)?);
    }
    for (i, c) in certs.iter().enumerate() {
        if c.fed != policy.federation {
            return Err(NameError::Chain("certificate is for another federation"));
        }
        match parent_of(&c.name) {
            None => {
                if i + 1 != certs.len() {
                    return Err(NameError::Chain("chain continues past the top-level name"));
                }
                if !policy.registrars.contains(&c.iss.as_str()) {
                    return Err(NameError::UntrustedRegistrar(c.iss.clone()));
                }
            }
            Some(parent) => {
                let up = certs.get(i + 1).ok_or(NameError::Chain(
                    "truncated: the chain ends below the top-level name",
                ))?;
                if up.name != parent {
                    return Err(NameError::Chain("next certificate is not the parent"));
                }
                if c.iat < up.iat {
                    return Err(NameError::Chain("a sub-name predates its parent name"));
                }
                if c.iss != up.sub {
                    return Err(NameError::Chain(
                        "a sub-name must be signed by its parent's key",
                    ));
                }
            }
        }
        if !c.kind.allowed_at(parent_of(&c.name).is_none()) {
            return Err(NameError::Chain(
                "top-level names are human or org; sub-names are agent, machine or cluster",
            ));
        }
    }
    // The subject key too: a revoked key must not be handed out as the answer.
    // (Intermediate subjects are covered above: they sign the next certificate.)
    for (did, since) in policy.revoked {
        if certs.iter().any(|c| c.sub == *did) && *since <= now {
            return Err(SdfError::Revoked((*did).to_string()).into());
        }
    }
    let leaf = &certs[0];
    Ok(ResolvedName {
        name: leaf.name.clone(),
        sub: leaf.sub.clone(),
        kind: leaf.kind,
        fed: leaf.fed.clone(),
        valid_until: certs.iter().map(|c| c.exp).min().expect("non-empty"),
        chain: certs
            .iter()
            .rev()
            .map(|c| (c.name.clone(), c.iss.clone(), c.sub.clone()))
            .collect(),
    })
}
