//! `xip.grant`, `xip.revoke`, `xip.revoke-snapshot` and `xip.request`: the signed
//! half of the one capability model. The unsigned half (names, scopes, `covers`, `narrows`,
//! `decide`) is the `xip-cap` crate.
//!
//! A **grant** is an SDF/1 document: `iss` (the grantor, signs) gives `sub` (the
//! grantee DID) a set of registered capabilities, optional integer `limits`, a
//! **required** `exp`, and optionally the right to delegate further (`delegate`)
//! with the parent grant embedded (`parent`). A delegated grant verifies only if,
//! at every link:
//!
//! * `iss` is the parent's `sub`;
//! * the parent's `delegate` is at least 1 and the child's is smaller;
//! * the child's capabilities and limits only narrow ([`xip_cap::GrantSet::narrows`]);
//! * `exp` is no later, `nbf` is present and no earlier, `iat` is no earlier, and
//!   `uses` (if the parent has it) is present and no larger;
//! * the whole chain is at most [`MAX_CHAIN`] grants.
//!
//! The root's `iss` must be a trust anchor the verifier passes in. Names
//! never appear in a grant: `iss` and `sub` are DIDs.
//!
//! **Revocation.** `exp` first. An early revocation is a signed `xip.revoke`
//! (`target` = a grant's `doc_id`), distributed as a signed `xip.revoke-snapshot`.
//! A verifier accepts a grant offline only if it is unexpired **and** it holds a
//! snapshot younger than `Policy::snapshot_max_age_secs`; with none, or an older
//! one, it fails closed. The maximum age is a verifier parameter, not a wire field.
//! A revoke counts only if its signer is the `iss` of the target grant or of any
//! ancestor in its chain; revoking a grant revokes everything delegated from it.
//!
//! **Presenting a grant** is not bearer: [`verify_request`] checks a signed
//! `xip.request` from the grant's `sub`, naming the enforcer, the grant and the
//! operation (`op`, e.g. `sha256:<hash of the request body>`), so a request cannot
//! be re-attached to another action. The nonce (random, at least 16 characters)
//! replay is the enforcer's to track inside the window. **Run [`verify_grant`] on
//! every request**: `verify_request` re-checks only the grant's own `exp`/`nbf`,
//! not revocation.
//!
//! **Limits of offline counting.** `uses` and `limits` narrow per link, but an
//! enforcer sees only the leaf: a parent with `uses = 1` can delegate that one use
//! to several children, each of which holds `uses = 1`. A shared count needs an
//! enforcer that tracks the root. **Key revocation** (SDF/1 `Context::revoked`) is
//! not consulted here; revocation of a grant is by `xip.revoke` snapshot only.

use crate::identity::XipIdentity;
use crate::sdf::{
    self, encoding, Context, Object, Registry, SdfError, TypeSchema, Value, Verified,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use xip_cap::{GrantSet, SetError};

/// At most this many grants in one chain (the leaf plus its ancestors).
pub const MAX_CHAIN: usize = 4;
/// The largest `delegate` a grant may carry (`MAX_CHAIN - 1`).
pub const MAX_DELEGATE: i64 = (MAX_CHAIN as i64) - 1;
/// Most revokes in one snapshot.
pub const MAX_REVOKES: usize = 1024;

/// Schema for `xip.grant` v1: requires `sub`, `caps` and `exp`; optional `limits`, `uses`, `delegate` and `parent`; at most 128 KiB.
pub const GRANT_V1: TypeSchema = TypeSchema::new("xip.grant", 1)
    .required(&["sub", "caps", "exp"])
    .optional(&["limits", "uses", "delegate", "parent"])
    .max_size(128 * 1024);

/// Schema for `xip.revoke` v1: requires `target`; at most 4 KiB.
pub const REVOKE_V1: TypeSchema = TypeSchema::new("xip.revoke", 1)
    .required(&["target"])
    .max_size(4 * 1024);

/// Schema for `xip.revoke-snapshot` v1: requires `revokes`; at most 256 KiB.
pub const REVOKE_SNAPSHOT_V1: TypeSchema = TypeSchema::new("xip.revoke-snapshot", 1)
    .required(&["revokes"])
    .max_size(256 * 1024);

/// Schema for `xip.request` v1: requires `grant`, `aud`, `nonce` and `op`; at most 4 KiB.
pub const REQUEST_V1: TypeSchema = TypeSchema::new("xip.request", 1)
    .required(&["grant", "aud", "nonce", "op"])
    .max_size(4 * 1024);

/// SDF/1 plus the four types in this module.
pub fn registry() -> Registry {
    let mut r = Registry::sdf_v1();
    for s in [GRANT_V1, REVOKE_V1, REVOKE_SNAPSHOT_V1, REQUEST_V1] {
        r.register(s).expect("built-in schema is valid");
    }
    r
}

/// Why a grant, revoke, snapshot or request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrantError {
    /// The SDF/1 layer refused it (signature, schema, time, trust anchor).
    Sdf(SdfError),
    /// A member has the wrong shape (named).
    Shape(&'static str),
    /// `caps` or `limits` do not parse against the xip-cap registry. An unknown
    /// capability or limit key refuses the whole grant (fail closed).
    Caps(SetError),
    /// A delegation rule failed (named).
    Chain(&'static str),
    /// More than [`MAX_CHAIN`] grants.
    TooDeep,
    /// No revocation snapshot was supplied. Fails closed.
    SnapshotRequired,
    /// The snapshot is older than the verifier's maximum age.
    SnapshotStale {
        /// The snapshot's age, in seconds.
        age_secs: i64,
    },
    /// The snapshot is dated in the future beyond clock skew.
    SnapshotFromFuture,
    /// The grant, or one it was delegated from, was revoked by an authorised signer.
    Revoked(String),
    /// A `xip.request` check failed (named).
    Request(&'static str),
}

impl From<SdfError> for GrantError {
    fn from(e: SdfError) -> Self {
        GrantError::Sdf(e)
    }
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sdf(e) => write!(f, "{e}"),
            Self::Shape(m) => write!(f, "malformed member: {m}"),
            Self::Caps(e) => write!(f, "{e}"),
            Self::Chain(m) => write!(f, "delegation: {m}"),
            Self::TooDeep => write!(f, "delegation chain longer than {MAX_CHAIN}"),
            Self::SnapshotRequired => write!(f, "no revocation snapshot (fails closed)"),
            Self::SnapshotStale { age_secs } => {
                write!(
                    f,
                    "revocation snapshot is {age_secs}s old, older than the verifier allows"
                )
            }
            Self::SnapshotFromFuture => write!(f, "revocation snapshot is dated in the future"),
            Self::Revoked(d) => write!(f, "revoked: {d}"),
            Self::Request(m) => write!(f, "request: {m}"),
        }
    }
}

impl std::error::Error for GrantError {}

// ---- building ---------------------------------------------------------------

/// What a grantor fills in; [`sign_grant`] adds `type`, `v` and `iss`.
#[derive(Clone, Debug, Default)]
pub struct GrantSpec {
    /// DID of the holder of the grant.
    pub sub: String,
    /// Capability strings in the `xip-cap` grammar.
    pub caps: Vec<String>,
    /// Integer limits, by registered limit key.
    pub limits: BTreeMap<String, u64>,
    /// Issue time, unix seconds.
    pub iat: i64,
    /// Expiry, unix seconds.
    pub exp: i64,
    /// Optional not-before time, unix seconds.
    pub nbf: Option<i64>,
    /// Optional use count, tracked by the enforcer.
    pub uses: Option<u64>,
    /// How many further levels `sub` may delegate (0 = none).
    pub delegate: u8,
    /// The parent grant's signed bytes (a delegation), as returned by [`sign_grant`].
    pub parent: Option<Vec<u8>>,
}

fn int(n: i64) -> Result<Value, GrantError> {
    Value::int(n).ok_or(GrantError::Shape("integer out of range"))
}

fn uint(n: u64) -> Result<Value, GrantError> {
    i64::try_from(n)
        .ok()
        .and_then(Value::int)
        .ok_or(GrantError::Shape("integer out of range"))
}

/// Sign a grant as `grantor`. Returns the JCS bytes of the signed document.
///
/// This checks that the grant is well-formed (caps and limits parse, `exp` after
/// `iat`), not that it is a valid delegation: [`verify_grant`] does that.
pub fn sign_grant(spec: &GrantSpec, grantor: &XipIdentity) -> Result<Vec<u8>, GrantError> {
    GrantSet::from_parts(
        spec.caps.iter().map(String::as_str),
        spec.limits.iter().map(|(k, v)| (k.as_str(), *v)),
    )
    .map_err(GrantError::Caps)?;
    if spec.caps.is_empty() {
        return Err(GrantError::Shape("caps is empty"));
    }
    if spec.exp <= spec.iat {
        return Err(GrantError::Shape("exp must be after iat"));
    }
    if i64::from(spec.delegate) > MAX_DELEGATE {
        return Err(GrantError::Shape("delegate above the chain limit"));
    }
    let mut o = Object::new();
    o.insert("type".into(), Value::String("xip.grant".into()));
    o.insert("v".into(), Value::Int(1));
    o.insert("iss".into(), Value::String(grantor.did().to_string()));
    o.insert("iat".into(), int(spec.iat)?);
    o.insert("exp".into(), int(spec.exp)?);
    o.insert("sub".into(), Value::String(spec.sub.clone()));
    o.insert(
        "caps".into(),
        Value::Array(spec.caps.iter().map(|c| Value::String(c.clone())).collect()),
    );
    if !spec.limits.is_empty() {
        let mut l = Object::new();
        for (k, v) in &spec.limits {
            l.insert(k.clone(), uint(*v)?);
        }
        o.insert("limits".into(), Value::Object(l));
    }
    if let Some(n) = spec.nbf {
        o.insert("nbf".into(), int(n)?);
    }
    if let Some(u) = spec.uses {
        o.insert("uses".into(), uint(u)?);
    }
    if spec.delegate > 0 {
        o.insert("delegate".into(), Value::Int(i64::from(spec.delegate)));
    }
    if let Some(p) = &spec.parent {
        o.insert(
            "parent".into(),
            Value::Object(sdf::parse(p).map_err(|_| GrantError::Shape("parent"))?),
        );
    }
    let doc = sdf::sign(&registry(), &o, grantor)?;
    Ok(sdf::to_jcs(&doc)?)
}

/// Sign `xip.revoke` for the grant whose `doc_id` is `target`.
pub fn sign_revoke(target: &str, iat: i64, revoker: &XipIdentity) -> Result<Vec<u8>, GrantError> {
    let mut o = Object::new();
    o.insert("type".into(), Value::String("xip.revoke".into()));
    o.insert("v".into(), Value::Int(1));
    o.insert("iss".into(), Value::String(revoker.did().to_string()));
    o.insert("iat".into(), int(iat)?);
    o.insert("target".into(), Value::String(target.to_string()));
    let doc = sdf::sign(&registry(), &o, revoker)?;
    Ok(sdf::to_jcs(&doc)?)
}

/// Sign a snapshot of revocations: the signed `xip.revoke` documents, distributed
/// by `distributor` (whose `iat` is the snapshot's age). Verifiers pin distributors.
pub fn sign_snapshot(
    revokes: &[Vec<u8>],
    iat: i64,
    distributor: &XipIdentity,
) -> Result<Vec<u8>, GrantError> {
    if revokes.len() > MAX_REVOKES {
        return Err(GrantError::Shape("too many revokes"));
    }
    let mut list = Vec::new();
    for r in revokes {
        list.push(Value::Object(
            sdf::parse(r).map_err(|_| GrantError::Shape("revokes"))?,
        ));
    }
    let mut o = Object::new();
    o.insert("type".into(), Value::String("xip.revoke-snapshot".into()));
    o.insert("v".into(), Value::Int(1));
    o.insert("iss".into(), Value::String(distributor.did().to_string()));
    o.insert("iat".into(), int(iat)?);
    o.insert("revokes".into(), Value::Array(list));
    let doc = sdf::sign(&registry(), &o, distributor)?;
    Ok(sdf::to_jcs(&doc)?)
}

/// Sign a `xip.request`: the grantee proves it holds `sub` to the enforcer `aud`.
pub fn sign_request(
    grant_doc_id: &str,
    aud: &str,
    nonce: &str,
    op: &str,
    iat: i64,
    grantee: &XipIdentity,
) -> Result<Vec<u8>, GrantError> {
    let mut o = Object::new();
    o.insert("type".into(), Value::String("xip.request".into()));
    o.insert("v".into(), Value::Int(1));
    o.insert("iss".into(), Value::String(grantee.did().to_string()));
    o.insert("iat".into(), int(iat)?);
    o.insert("grant".into(), Value::String(grant_doc_id.to_string()));
    o.insert("aud".into(), Value::String(aud.to_string()));
    o.insert("nonce".into(), Value::String(nonce.to_string()));
    o.insert("op".into(), Value::String(op.to_string()));
    let doc = sdf::sign(&registry(), &o, grantee)?;
    Ok(sdf::to_jcs(&doc)?)
}

// ---- revocation snapshot ----------------------------------------------------------

/// Verified revocations and how fresh they are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationSnapshot {
    /// When the distributor signed the snapshot (its `iat`).
    pub as_of: i64,
    /// `target doc_id` to the DIDs that signed a revoke for it. Whether a signer
    /// may revoke that grant is decided against the grant's chain at verify time.
    revokes: BTreeMap<String, BTreeSet<String>>,
}

impl RevocationSnapshot {
    /// **An explicit revocation opt-out.** A snapshot that lists no revocations as of
    /// `as_of`: grants verify against it as if nothing had been revoked. Use it only
    /// when the verifier genuinely has no revocation source (tests, a closed lab);
    /// a real verifier loads a signed snapshot with [`Self::verify`]. `as_of` is
    /// asserted by the caller: it ages out under `Policy::snapshot_max_age_secs` only
    /// if it is honest, and passing the current time defeats the freshness check
    /// entirely. That is the point of the name.
    pub fn no_revocations(as_of: i64) -> Self {
        Self {
            as_of,
            revokes: BTreeMap::new(),
        }
    }

    /// Verify a signed snapshot from a pinned distributor and every revoke inside it.
    pub fn verify(bytes: &[u8], distributors: &[&str], now: i64) -> Result<Self, GrantError> {
        let reg = registry();
        let mut ctx = Context::new();
        for d in distributors {
            ctx = ctx.anchor(*d);
        }
        let ok = sdf::verify(bytes, "xip.revoke-snapshot", &reg, &ctx, now)?;
        let list = ok
            .payload
            .get("revokes")
            .and_then(Value::as_array)
            .ok_or(GrantError::Shape("revokes"))?;
        if list.len() > MAX_REVOKES {
            return Err(GrantError::Shape("too many revokes"));
        }
        let mut snap = Self::no_revocations(int_member(&ok.payload, "iat")?);
        for v in list {
            let o = v.as_object().ok_or(GrantError::Shape("revokes"))?;
            snap.add_embedded(o, &reg, now)?;
        }
        Ok(snap)
    }

    /// Add one signed `xip.revoke`. Its signature is checked; whether its signer
    /// may revoke the target is decided later, against the grant's chain.
    pub fn add_revoke(&mut self, bytes: &[u8], now: i64) -> Result<(), GrantError> {
        let o = sdf::parse(bytes).map_err(|_| GrantError::Shape("revoke"))?;
        self.add_embedded(&o, &registry(), now)
    }

    fn add_embedded(&mut self, o: &Object, reg: &Registry, now: i64) -> Result<(), GrantError> {
        let ok = verify_self_anchored(o, None, "xip.revoke", reg, now)?;
        let target = str_member(&ok.payload, "target")?;
        self.revokes
            .entry(target)
            .or_default()
            .insert(ok.accountable.clone());
        Ok(())
    }
}

// ---- verifying -----------------------------------------------------------------------

/// What the verifier brings: its trust anchors and how stale revocations may be.
#[derive(Clone, Debug)]
pub struct Policy<'a> {
    /// The root grantors it trusts (device owner, cluster manifest, registry-pinned
    /// publisher, ...). A chain must start at one of these.
    pub anchors: &'a [&'a str],
    /// A snapshot older than this fails closed. Verifier-side only, not on the wire.
    pub snapshot_max_age_secs: i64,
}

/// A verified grant (leaf of the chain).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Grant {
    /// Document id of the leaf grant (a SHA-256 digest of its signing input).
    pub doc_id: String,
    /// DID of the leaf grant's issuer.
    pub iss: String,
    /// The holder of the grant. The enforcer must see proof of holding it.
    pub sub: String,
    /// The capabilities and limits granted.
    pub caps: GrantSet,
    /// Expiry, unix seconds.
    pub exp: i64,
    /// Optional not-before time, unix seconds.
    pub nbf: Option<i64>,
    /// A count the enforcer tracks.
    pub uses: Option<u64>,
    /// Further delegation levels left.
    pub delegate: u8,
    /// `(doc_id, iss, sub)` from the root down to this grant, inclusive.
    pub chain: Vec<(String, String, String)>,
}

impl Grant {
    /// The trust root of the chain: who the verifier anchored on.
    pub fn root(&self) -> &str {
        &self.chain[0].1
    }
}

struct Link {
    v: Verified,
    iss: String,
    sub: String,
    caps: GrantSet,
    exp: i64,
    nbf: Option<i64>,
    iat: i64,
    uses: Option<u64>,
    delegate: i64,
    parent: Option<Object>,
}

fn str_member(o: &Object, k: &'static str) -> Result<String, GrantError> {
    o.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or(GrantError::Shape(k))
}

fn int_member(o: &Object, k: &'static str) -> Result<i64, GrantError> {
    o.get(k).and_then(Value::as_i64).ok_or(GrantError::Shape(k))
}

/// Verify one document: schema, signature, time, with its own `iss` as the
/// anchor. Trust in `iss` is decided by the caller (chain rules, root anchor).
fn verify_self_anchored(
    o: &Object,
    given: Option<&[u8]>,
    ty: &str,
    reg: &Registry,
    now: i64,
) -> Result<Verified, GrantError> {
    let iss = o
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(GrantError::Shape("iss"))?;
    let ctx = Context::new().anchor(iss);
    // The outermost document is checked over the exact bytes the caller sent;
    // an embedded one is re-serialized (JCS), which is what `sign` produced.
    let own;
    let bytes = match given {
        Some(b) => b,
        None => {
            own = sdf::to_jcs(o)?;
            &own
        }
    };
    Ok(sdf::verify(bytes, ty, reg, &ctx, now)?)
}

fn read_link(
    o: &Object,
    given: Option<&[u8]>,
    reg: &Registry,
    now: i64,
) -> Result<Link, GrantError> {
    let v = verify_self_anchored(o, given, "xip.grant", reg, now)?;
    let p = &v.payload;
    let sub = str_member(p, "sub")?;
    encoding::parse_did(&sub).map_err(|_| GrantError::Shape("sub is not a did:key"))?;
    let caps: Vec<&str> = p
        .get("caps")
        .and_then(Value::as_array)
        .ok_or(GrantError::Shape("caps"))?
        .iter()
        .map(|c| c.as_str().ok_or(GrantError::Shape("caps")))
        .collect::<Result<_, _>>()?;
    if caps.is_empty() {
        return Err(GrantError::Shape("caps is empty"));
    }
    let mut limits = Vec::new();
    if let Some(l) = p.get("limits") {
        let l = l.as_object().ok_or(GrantError::Shape("limits"))?;
        for (k, val) in l {
            let n = val
                .as_i64()
                .filter(|n| *n >= 0)
                .ok_or(GrantError::Shape("limits"))?;
            limits.push((k.as_str(), n as u64));
        }
    }
    let caps = GrantSet::from_parts(caps, limits).map_err(GrantError::Caps)?;
    let delegate = match p.get("delegate") {
        None => 0,
        Some(d) => d
            .as_i64()
            .filter(|n| (0..=MAX_DELEGATE).contains(n))
            .ok_or(GrantError::Shape("delegate"))?,
    };
    let uses = match p.get("uses") {
        None => None,
        Some(u) => Some(
            u.as_i64()
                .filter(|n| *n >= 1)
                .ok_or(GrantError::Shape("uses"))? as u64,
        ),
    };
    let parent = match p.get("parent") {
        None => None,
        Some(Value::Object(po)) => Some(po.clone()),
        Some(_) => return Err(GrantError::Shape("parent")),
    };
    Ok(Link {
        iss: str_member(p, "iss")?,
        sub,
        caps,
        exp: int_member(p, "exp")?,
        nbf: p.get("nbf").and_then(Value::as_i64),
        iat: int_member(p, "iat")?,
        uses,
        delegate,
        parent,
        v,
    })
}

/// `child` is delegated from `parent`: every rule of the module docs.
fn check_link(parent: &Link, child: &Link) -> Result<(), GrantError> {
    if child.iss != parent.sub {
        return Err(GrantError::Chain("iss is not the parent's sub"));
    }
    if parent.delegate < 1 {
        return Err(GrantError::Chain("parent does not allow delegation"));
    }
    if child.delegate >= parent.delegate {
        return Err(GrantError::Chain(
            "delegate must be smaller than the parent's",
        ));
    }
    if !parent.caps.narrows(&child.caps) {
        return Err(GrantError::Chain(
            "capabilities or limits are broader than the parent's",
        ));
    }
    if child.exp > parent.exp {
        return Err(GrantError::Chain("exp is later than the parent's"));
    }
    if child.iat < parent.iat {
        return Err(GrantError::Chain("iat is earlier than the parent's"));
    }
    if let Some(pn) = parent.nbf {
        match child.nbf {
            Some(cn) if cn >= pn => {}
            _ => {
                return Err(GrantError::Chain(
                    "nbf is missing or earlier than the parent's",
                ))
            }
        }
    }
    if let Some(pu) = parent.uses {
        match child.uses {
            Some(cu) if cu <= pu => {}
            _ => {
                return Err(GrantError::Chain(
                    "uses is missing or larger than the parent's",
                ))
            }
        }
    }
    Ok(())
}

/// Verify a grant offline: signatures and shapes at every link, the delegation
/// rules, the root against `policy.anchors`, time at `now`, and revocation against
/// `snapshot`. **Fails closed** with no snapshot or a stale one.
///
/// This proves who granted what to whom. It does not prove the presenter holds
/// `sub`: pair it with [`verify_request`] (or an authenticated channel).
pub fn verify_grant(
    bytes: &[u8],
    policy: &Policy<'_>,
    snapshot: Option<&RevocationSnapshot>,
    now: i64,
) -> Result<Grant, GrantError> {
    let reg = registry();
    let top = sdf::parse(bytes).map_err(|e| SdfError::Malformed(sdf::Malformed::Json(e)))?;
    // leaf first
    let mut links = vec![read_link(&top, Some(bytes), &reg, now)?];
    while let Some(po) = links.last().and_then(|l| l.parent.clone()) {
        if links.len() >= MAX_CHAIN {
            return Err(GrantError::TooDeep);
        }
        links.push(read_link(&po, None, &reg, now)?);
    }
    links.reverse(); // root first
    for w in links.windows(2) {
        check_link(&w[0], &w[1])?;
    }
    let root = &links[0];
    if !policy.anchors.contains(&root.iss.as_str()) {
        return Err(GrantError::Sdf(SdfError::UntrustedSigner(root.iss.clone())));
    }
    // revocation, fail closed
    let snap = snapshot.ok_or(GrantError::SnapshotRequired)?;
    let age = now.saturating_sub(snap.as_of);
    if age < -sdf::verify::CLOCK_SKEW_SECS {
        return Err(GrantError::SnapshotFromFuture);
    }
    if age > policy.snapshot_max_age_secs {
        return Err(GrantError::SnapshotStale { age_secs: age });
    }
    for (k, link) in links.iter().enumerate() {
        if let Some(revokers) = snap.revokes.get(&link.v.doc_id) {
            // authorised: the grantor of this link or of any ancestor
            if links[..=k].iter().any(|a| revokers.contains(&a.iss)) {
                return Err(GrantError::Revoked(link.v.doc_id.clone()));
            }
        }
    }
    let leaf = links.last().expect("one link at least");
    Ok(Grant {
        doc_id: leaf.v.doc_id.clone(),
        iss: leaf.iss.clone(),
        sub: leaf.sub.clone(),
        caps: leaf.caps.clone(),
        exp: leaf.exp,
        nbf: leaf.nbf,
        uses: leaf.uses,
        delegate: leaf.delegate as u8,
        chain: links
            .iter()
            .map(|l| (l.v.doc_id.clone(), l.iss.clone(), l.sub.clone()))
            .collect(),
    })
}

/// A verified `xip.request`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request {
    /// The presenter's nonce. The caller must refuse one it has already seen within the window.
    pub nonce: String,
    /// The request's issue time, unix seconds.
    pub iat: i64,
}

/// Check a presenter's proof for `grant` at the enforcer `aud`: signed by
/// `grant.sub`, naming this grant and this enforcer, with `iat` within
/// `window_secs` of `now`. The caller must refuse a `nonce` it has already seen
/// inside that window.
pub fn verify_request(
    bytes: &[u8],
    grant: &Grant,
    aud: &str,
    op: &str,
    now: i64,
    window_secs: i64,
) -> Result<Request, GrantError> {
    // The grant was verified earlier; do not trust a cached one past its own
    // window. (Revocation is not re-checked here: re-run `verify_grant` per request.)
    if now >= grant.exp {
        return Err(GrantError::Request("the grant has expired"));
    }
    if grant.nbf.is_some_and(|n| now < n) {
        return Err(GrantError::Request("the grant is not yet valid"));
    }
    let reg = registry();
    let ctx = Context::new().anchor(grant.sub.as_str());
    let ok = sdf::verify(bytes, "xip.request", &reg, &ctx, now)?;
    let p = &ok.payload;
    if str_member(p, "iss")? != grant.sub {
        return Err(GrantError::Request("not signed by the grant's sub"));
    }
    if str_member(p, "grant")? != grant.doc_id {
        return Err(GrantError::Request("names a different grant"));
    }
    if str_member(p, "aud")? != aud {
        return Err(GrantError::Request("names a different enforcer"));
    }
    if str_member(p, "op")? != op {
        return Err(GrantError::Request("names a different operation"));
    }
    let iat = int_member(p, "iat")?;
    if now.abs_diff(iat) > window_secs.max(0) as u64 {
        return Err(GrantError::Request("iat outside the window"));
    }
    let nonce = str_member(p, "nonce")?;
    if nonce.len() < 16 || nonce.len() > 64 {
        return Err(GrantError::Request("nonce must be 16 to 64 characters"));
    }
    Ok(Request { nonce, iat })
}
