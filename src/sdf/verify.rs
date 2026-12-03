//! The verification algorithm (SIGNING-SPEC §9) and its context.
//!
//! The API is `verify(bytes, expected_type, registry, context, now)`. There is
//! **no parameter through which a caller can supply a key** (adversary:
//! key/identity confusion, vector N8, XIP-2 item 5): every verifying key is
//! derived from a `sigs[].by` inside the document, and `by` must be the signer
//! the type's mode authorises. There is no default anchor set either: an empty
//! [`Context`] verifies nothing (adversary: self-certified documents).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ed25519_dalek::Signature;

use super::encoding::{self, EncodingError};
use super::json::{self, JsonError, Object, Value};
use super::registry::{Anchoring, ExtraRule, ForChain, Registry, SignerMode, TypeSchema};

/// Allowed clock skew for `iat` (§7.3).
pub const CLOCK_SKEW_SECS: i64 = 300;
/// `sigs` holds 1–16 entries (§5.5).
pub const MAX_SIGS: usize = 16;
/// A `chain` has at most 2 links (§7.2).
pub const MAX_CHAIN: usize = 2;

const CERT: &str = "deck12.cert";
const ROOT_ONLY_CAPS: &[&str] = &["entity.node", "entity.human", "entity.admin"];
const AGENT_CAP: &str = "entity.agent";

/// Why a document was rejected. [`SdfError::code`] is the spec's error name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdfError {
    /// Step 1: over the expected type's size cap.
    TooLarge,
    /// Step 2/3: not SDF-JSON, or `sigs` is not 1–16 `{by, sig}` objects.
    Malformed(Malformed),
    /// Step 4: `type` is not the type the caller expected.
    WrongType {
        /// The type the caller expected.
        expected: String,
        /// The type the document declares.
        found: String,
    },
    /// Step 4: `(type, v)` is not in the registry.
    UnknownVersion,
    /// Step 5: the payload does not match its closed schema.
    Schema(String),
    /// Step 7: a `by` or `sig` that does not decode, a weak key, or a signature
    /// that fails `verify_strict`.
    BadSignature(SigFailure),
    /// Step 8: the signer set does not satisfy the type's mode, `for`/`chain`,
    /// or issuer rules.
    UnauthorisedSigner(String),
    /// Step 8 (threshold): `authority` is not the newest set the context holds.
    StaleAuthority,
    /// Step 9: the accountable identity is not a trust anchor.
    UntrustedSigner(String),
    /// Step 9: a key on the path is revoked, and the document was issued at or
    /// after `since`.
    Revoked(String),
    /// Step 9: a key on the path is revoked and the document is not anchored
    /// before `since`.
    Unanchored(String),
    /// Step 10.
    Expired,
    /// Step 10.
    NotYetValid,
    /// Step 10: `iat` more than [`CLOCK_SKEW_SECS`] in the future.
    FutureIat,
}

/// Detail for [`SdfError::Malformed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// The bytes are not valid SDF-JSON.
    Json(JsonError),
    /// The `sigs` member is malformed; the string says how.
    Sigs(&'static str),
}

/// Detail for [`SdfError::BadSignature`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigFailure {
    /// `by` is not an acceptable DID (includes [`EncodingError::WeakKey`]).
    Did(EncodingError),
    /// `sig` is not canonical base64url of 64 bytes.
    Signature(EncodingError),
    /// `verify_strict` failed.
    Invalid,
}

impl SdfError {
    /// The spec's error name (§9).
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::Malformed(_) => "malformed",
            Self::WrongType { .. } => "wrong-type",
            Self::UnknownVersion => "unknown-version",
            Self::Schema(_) => "schema",
            Self::BadSignature(_) => "bad-signature",
            Self::UnauthorisedSigner(_) => "unauthorised-signer",
            Self::StaleAuthority => "stale-authority",
            Self::UntrustedSigner(_) => "untrusted-signer",
            Self::Revoked(_) => "revoked",
            Self::Unanchored(_) => "unanchored",
            Self::Expired => "expired",
            Self::NotYetValid => "not-yet-valid",
            Self::FutureIat => "future-iat",
        }
    }
}

impl fmt::Display for SdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            Self::Malformed(Malformed::Json(e)) => write!(f, "{code}: {e}"),
            Self::Malformed(Malformed::Sigs(m)) => write!(f, "{code}: sigs: {m}"),
            Self::WrongType { expected, found } => {
                write!(f, "{code}: expected {expected:?}, found {found:?}")
            }
            Self::Schema(m) | Self::UnauthorisedSigner(m) | Self::UntrustedSigner(m) => {
                write!(f, "{code}: {m}")
            }
            Self::Revoked(d) | Self::Unanchored(d) => write!(f, "{code}: {d}"),
            Self::BadSignature(SigFailure::Did(e) | SigFailure::Signature(e)) => {
                write!(f, "{code}: {e}")
            }
            Self::BadSignature(SigFailure::Invalid) => write!(f, "{code}: verify_strict failed"),
            _ => write!(f, "{code}"),
        }
    }
}

impl std::error::Error for SdfError {}

/// A threshold authority: the newest admin/maintainer/witness set the verifier
/// holds for a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySet {
    /// The set document's `doc_id`; a payload's `authority` must equal it.
    pub doc_id: String,
    /// DIDs of the set's members.
    pub members: BTreeSet<String>,
    /// *k*: the minimum number of distinct member signatures.
    pub threshold: usize,
}

/// What the verifier already trusts and knows (§9). Never contains a key.
#[derive(Clone, Debug, Default)]
pub struct Context {
    anchors: BTreeSet<String>,
    authorities: BTreeMap<String, AuthoritySet>,
    revocations: BTreeMap<String, i64>,
    anchored: BTreeMap<String, i64>,
    next_root_hash: BTreeMap<String, String>,
}

impl Context {
    /// An empty context. It verifies nothing.
    pub fn new() -> Self {
        Self::default()
    }
    /// Pin a trust anchor (a root DID, or a deck's own node DID for its tokens).
    ///
    /// A context that pins a node DID must not be used to verify
    /// `deck12.cert`: the node would anchor its own `entity.node` certs, a node
    /// minting a node (§7.2). Keep token contexts and cert contexts separate.
    pub fn anchor(mut self, did: impl Into<String>) -> Self {
        self.anchors.insert(did.into());
        self
    }
    /// The newest authority set held for `root` (threshold types).
    pub fn authority(mut self, root: impl Into<String>, set: AuthoritySet) -> Self {
        self.authorities.insert(root.into(), set);
        self
    }
    /// `subject` is revoked from `since` (unix seconds).
    pub fn revoked(mut self, subject: impl Into<String>, since: i64) -> Self {
        self.revocations.insert(subject.into(), since);
        self
    }
    /// The document `doc_id` is named in a checkpoint or witness the verifier
    /// already holds, signed by a *different* key, whose own `iat` is
    /// `anchor_iat` (§7.3). Computing this, including the `prev` closure, is
    /// the caller's job.
    pub fn anchored(mut self, doc_id: impl Into<String>, anchor_iat: i64) -> Self {
        self.anchored.insert(doc_id.into(), anchor_iat);
        self
    }
    /// The current `next_root_hash` stored for a pinned root (key transitions).
    pub fn next_root_hash(
        mut self,
        root: impl Into<String>,
        commitment: impl Into<String>,
    ) -> Self {
        self.next_root_hash.insert(root.into(), commitment.into());
        self
    }
}

/// A verified document (§9 step 11). Type-specific checks run on `payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The document id: a SHA-256 digest of the signing input; see [`doc_id`].
    pub doc_id: String,
    /// The document's `type`.
    pub type_name: String,
    /// The document's version `v`.
    pub v: u32,
    /// The document without `sigs`.
    pub payload: Object,
    /// `for` if present, else `iss`. **Not** a trust decision: for
    /// `deck12.introduce` / `deck12.recover` this is the new, unpinned root.
    /// Trust [`Verified::anchor`].
    pub accountable: String,
    /// The pinned identity step 9 anchored through (equals `accountable`
    /// except for key-transition types).
    pub anchor: String,
    /// Every `sigs[].by`, in document order.
    pub signers: Vec<String>,
}

/// One `sigs` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigEntry {
    /// DID of the signer.
    pub by: String,
    /// The signature, base64url.
    pub sig: String,
}

/// `"sdf/1" 0x00 type 0x00 decimal(v) 0x00 JCS(payload)` (§4). `payload` must
/// not contain `sigs`.
pub fn signing_input(type_name: &str, v: u32, payload: &Object) -> Result<Vec<u8>, SdfError> {
    if payload.contains_key("sigs") {
        return Err(SdfError::Schema("payload contains sigs".into()));
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"sdf/1\0");
    out.extend_from_slice(type_name.as_bytes());
    out.push(0);
    out.extend_from_slice(v.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(
        &json::object_to_jcs(payload).map_err(|e| SdfError::Malformed(Malformed::Json(e)))?,
    );
    Ok(out)
}

/// `"sha256:" ‖ hex(SHA-256(signing_input))`.
pub fn doc_id(signing_input: &[u8]) -> String {
    encoding::sha256_digest(signing_input)
}

/// Verify wire bytes as a document of type `expected` (§9).
pub fn verify(
    bytes: &[u8],
    expected: &str,
    registry: &Registry,
    ctx: &Context,
    now: i64,
) -> Result<Verified, SdfError> {
    // 1. Size cap (the largest over the type's versions; the per-version cap is
    //    applied once `v` is known).
    let cap = registry
        .max_size(expected)
        .ok_or(SdfError::UnknownVersion)?;
    if bytes.len() > cap {
        return Err(SdfError::TooLarge);
    }
    // 2. Strict parse.
    let mut doc = json::parse(bytes).map_err(|e| SdfError::Malformed(Malformed::Json(e)))?;
    // 3. Take `sigs` out.
    let sigs = take_sigs(&mut doc)?;
    // 4–8.
    let checked = check(doc, &sigs, expected, registry, ctx)?;
    if bytes.len() > checked.schema.max_size {
        return Err(SdfError::TooLarge);
    }
    // 9. Anchor.
    let anchor = anchor(&checked, ctx)?;
    revocation(&checked, ctx)?;
    // 10. Time.
    time(&checked.payload, now)?;
    if checked.embedded_nbf.is_some_and(|n| n > now) {
        return Err(SdfError::NotYetValid);
    }
    // 11.
    Ok(Verified {
        doc_id: checked.doc_id,
        type_name: expected.to_string(),
        v: checked.schema.v,
        payload: checked.payload,
        accountable: checked.accountable,
        anchor,
        signers: sigs.into_iter().map(|s| s.by).collect(),
    })
}

/// Step 3: `sigs` must be an array of 1–16 objects with exactly `by` and `sig`,
/// both strings.
pub(crate) fn take_sigs(doc: &mut Object) -> Result<Vec<SigEntry>, SdfError> {
    let bad = |m| SdfError::Malformed(Malformed::Sigs(m));
    let arr = match doc.remove("sigs") {
        Some(Value::Array(a)) => a,
        Some(_) => return Err(bad("not an array")),
        None => return Err(bad("missing")),
    };
    if arr.is_empty() || arr.len() > MAX_SIGS {
        return Err(bad("must hold 1-16 entries"));
    }
    arr.into_iter()
        .map(|e| {
            let o = match e {
                Value::Object(o) => o,
                _ => return Err(bad("entry is not an object")),
            };
            if o.len() != 2 {
                return Err(bad("entry must have exactly by and sig"));
            }
            match (o.get("by"), o.get("sig")) {
                (Some(Value::String(by)), Some(Value::String(sig))) => Ok(SigEntry {
                    by: by.clone(),
                    sig: sig.clone(),
                }),
                _ => Err(bad("entry must have exactly by and sig, as strings")),
            }
        })
        .collect()
}

/// The result of steps 4–8.
struct Checked<'r> {
    schema: &'r TypeSchema,
    payload: Object,
    doc_id: String,
    iss: String,
    iat: i64,
    accountable: String,
    signers: Vec<String>,
    /// Every DID on the authorisation path (chain issuers and audiences,
    /// cosigner-cert issuers), for the revocation check.
    path: Vec<String>,
    /// The latest `nbf` among embedded certs (chain links, cosigner certs),
    /// checked against `now` in step 10 like the outer `nbf`.
    embedded_nbf: Option<i64>,
}

fn s<'a>(o: &'a Object, k: &str) -> Option<&'a str> {
    o.get(k).and_then(Value::as_str)
}
fn i(o: &Object, k: &str) -> Option<i64> {
    o.get(k).and_then(Value::as_i64)
}
fn schema_err(m: impl Into<String>) -> SdfError {
    SdfError::Schema(m.into())
}
fn unauth(m: impl Into<String>) -> SdfError {
    SdfError::UnauthorisedSigner(m.into())
}

/// Steps 4–8 on an already-parsed payload. Used for top-level documents and,
/// recursively, for embedded certificates (chain links, cosigner certs).
fn check<'r>(
    payload: Object,
    sigs: &[SigEntry],
    expected: &str,
    registry: &'r Registry,
    ctx: &Context,
) -> Result<Checked<'r>, SdfError> {
    // 4. Expected type, then registry.
    let found = s(&payload, "type").unwrap_or_default();
    if found != expected {
        return Err(SdfError::WrongType {
            expected: expected.to_string(),
            found: found.to_string(),
        });
    }
    let v = match payload.get("v") {
        Some(Value::Int(n)) if *n >= 1 => {
            u32::try_from(*n).map_err(|_| SdfError::UnknownVersion)?
        }
        _ => return Err(schema_err("v must be an integer >= 1")),
    };
    let schema = registry.get(expected, v).ok_or(SdfError::UnknownVersion)?;

    // 5. Closed schema.
    validate_schema(schema, &payload)?;

    // 6. Signing input.
    let input = signing_input(expected, v, &payload)?;

    // 7. Every signature: parse `by` (weak keys rejected), decode `sig`
    //    canonically, `verify_strict`. One failure fails the document.
    for e in sigs {
        let key =
            encoding::parse_did(&e.by).map_err(|x| SdfError::BadSignature(SigFailure::Did(x)))?;
        let raw = encoding::decode_signature(&e.sig)
            .map_err(|x| SdfError::BadSignature(SigFailure::Signature(x)))?;
        key.verify_strict(&input, &Signature::from_bytes(&raw))
            .map_err(|_| SdfError::BadSignature(SigFailure::Invalid))?;
    }

    // 8. Signer mode, `for`/`chain`, issuer rules.
    // the issuer member: `iss`, or the type's own (`from` for xip.envelope)
    let iss = s(&payload, schema.issuer)
        .expect("schema checked")
        .to_string();
    let iat = i(&payload, "iat").expect("schema checked");
    let signers: Vec<String> = sigs.iter().map(|e| e.by.clone()).collect();
    let distinct: BTreeSet<&str> = signers.iter().map(String::as_str).collect();
    if distinct.len() != signers.len() {
        return Err(unauth("the same signer appears twice"));
    }
    let mut path = Vec::new();
    let mut embedded_nbf = None;
    match schema.mode {
        SignerMode::Single => {
            if signers.len() != 1 || signers[0] != iss {
                return Err(unauth("single-signer type must be signed by iss alone"));
            }
        }
        SignerMode::Cosigned { cosigners_member } => {
            let cos = cosigners(&payload, cosigners_member)?;
            if cos.contains(&iss.as_str()) {
                return Err(unauth("iss is listed as a cosigner"));
            }
            let mut want: BTreeSet<&str> = cos.into_iter().collect();
            want.insert(&iss);
            if want != distinct {
                return Err(unauth("signers must be exactly iss and every cosigner"));
            }
        }
        SignerMode::Threshold => {
            let set = ctx.authorities.get(&iss).ok_or_else(|| {
                SdfError::UntrustedSigner(format!("no authority set held for {iss}"))
            })?;
            if s(&payload, "authority") != Some(set.doc_id.as_str()) {
                return Err(SdfError::StaleAuthority);
            }
            if distinct.contains(iss.as_str()) {
                return Err(unauth("a threshold root does not sign"));
            }
            if let Some(x) = distinct.iter().find(|d| !set.members.contains(**d)) {
                return Err(unauth(format!("{x} is not in the authority set")));
            }
            if set.threshold == 0 || distinct.len() < set.threshold {
                return Err(unauth("fewer signatures than the threshold"));
            }
        }
    }

    let accountable = match s(&payload, "for") {
        Some(root) => {
            let leaf_caps = match schema.for_chain {
                ForChain::Optional { leaf_caps } | ForChain::Required { leaf_caps } => leaf_caps,
                ForChain::Forbidden => unreachable!("schema rejects for on this type"),
            };
            check_chain(
                &payload,
                root,
                &iss,
                iat,
                leaf_caps,
                registry,
                ctx,
                &mut path,
                &mut embedded_nbf,
            )?;
            path.push(root.to_string());
            root.to_string()
        }
        None => iss.clone(),
    };

    match schema.extra {
        ExtraRule::None => {}
        ExtraRule::CertIssuerTable => {
            let cap = s(&payload, "cap").unwrap_or_default();
            if ROOT_ONLY_CAPS.contains(&cap) && payload.contains_key("for") {
                return Err(unauth(format!("{cap} certs are issued by the root itself")));
            }
        }
        ExtraRule::HumanCosignerCerts => {
            check_cosigner_certs(
                &payload,
                &accountable,
                iat,
                registry,
                ctx,
                &mut path,
                &mut embedded_nbf,
            )?;
        }
    }

    Ok(Checked {
        schema,
        doc_id: doc_id(&input),
        payload,
        iss,
        iat,
        accountable,
        signers,
        path,
        embedded_nbf,
    })
}

fn note_nbf(cert: &Checked, latest: &mut Option<i64>) {
    if let Some(n) = i(&cert.payload, "nbf") {
        *latest = Some(latest.map_or(n, |l| l.max(n)));
    }
}

pub(crate) fn cosigners<'a>(payload: &'a Object, member: &str) -> Result<Vec<&'a str>, SdfError> {
    let list: Vec<&str> = match payload.get(member) {
        Some(Value::String(d)) => vec![d],
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .ok_or_else(|| schema_err(format!("{member} must hold DIDs")))
            })
            .collect::<Result<_, _>>()?,
        _ => {
            return Err(schema_err(format!(
                "{member} must be a DID or an array of DIDs"
            )))
        }
    };
    if list.is_empty() || list.iter().collect::<BTreeSet<_>>().len() != list.len() {
        return Err(unauth(format!("{member} must be non-empty and distinct")));
    }
    Ok(list)
}

/// Verify an embedded `deck12.cert` (steps 4–8 only; its anchoring is the
/// enclosing document's job). Embedded certs may not themselves carry `for` or
/// `chain`: chains are flat.
fn check_embedded_cert<'r>(
    v: &Value,
    registry: &'r Registry,
    ctx: &Context,
) -> Result<Checked<'r>, SdfError> {
    let mut o = v
        .as_object()
        .ok_or_else(|| schema_err("embedded cert is not an object"))?
        .clone();
    let sigs = take_sigs(&mut o)?;
    if o.contains_key("for") || o.contains_key("chain") {
        return Err(unauth("embedded certs may not carry for/chain"));
    }
    check(o, &sigs, CERT, registry, ctx)
}

/// `chain[k].iat ≤ outer_iat < chain[k].exp`.
fn covers(cert: &Checked, outer_iat: i64) -> bool {
    let exp = i(&cert.payload, "exp").unwrap_or(i64::MIN);
    cert.iat <= outer_iat && outer_iat < exp
}

/// §7.2: `chain[0].iss == for`, `chain[k+1].iss == chain[k].aud`, last
/// `aud == iss`, at most 2 links, issuer table per position, validity window,
/// leaf cap.
#[allow(clippy::too_many_arguments)]
fn check_chain(
    payload: &Object,
    root: &str,
    iss: &str,
    iat: i64,
    leaf_caps: &[&str],
    registry: &Registry,
    ctx: &Context,
    path: &mut Vec<String>,
    embedded_nbf: &mut Option<i64>,
) -> Result<(), SdfError> {
    let links = payload
        .get("chain")
        .and_then(Value::as_array)
        .ok_or_else(|| unauth("for requires a chain"))?;
    if links.is_empty() || links.len() > MAX_CHAIN {
        return Err(unauth("chain must have 1-2 links"));
    }
    let mut expect_iss = root.to_string();
    let mut prev_cap: Option<String> = None;
    for link in links {
        let c = check_embedded_cert(link, registry, ctx)?;
        let cap = s(&c.payload, "cap").unwrap_or_default().to_string();
        let aud = s(&c.payload, "aud").unwrap_or_default().to_string();
        if c.iss != expect_iss {
            return Err(unauth("chain link issuer does not follow the chain"));
        }
        // Issuer table by position: only the root issues node/human/admin
        // certs; a non-root link must be an agent cert issued by a node.
        if let Some(pc) = &prev_cap {
            if pc != "entity.node" || cap != AGENT_CAP {
                return Err(unauth(format!("{cap} certs are issued by the root itself")));
            }
        }
        if !covers(&c, iat) {
            return Err(unauth("chain link is not valid at the document's iat"));
        }
        note_nbf(&c, embedded_nbf);
        path.push(c.iss.clone());
        path.push(aud.clone());
        expect_iss = aud;
        prev_cap = Some(cap);
    }
    if expect_iss != iss {
        return Err(unauth("chain does not end at iss"));
    }
    let leaf = prev_cap.unwrap_or_default();
    if !leaf_caps.contains(&leaf.as_str()) {
        return Err(unauth(format!("leaf cap {leaf} may not sign this type")));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_cosigner_certs(
    payload: &Object,
    root: &str,
    iat: i64,
    registry: &Registry,
    ctx: &Context,
    path: &mut Vec<String>,
    embedded_nbf: &mut Option<i64>,
) -> Result<(), SdfError> {
    let cos = cosigners(payload, "cosigners")?;
    let certs = payload
        .get("cosigner_certs")
        .and_then(Value::as_array)
        .ok_or_else(|| schema_err("cosigner_certs must be an array"))?;
    if certs.len() != cos.len() {
        return Err(unauth("one cosigner cert per cosigner"));
    }
    let mut covered = BTreeSet::new();
    for cert in certs {
        let c = check_embedded_cert(cert, registry, ctx)?;
        let aud = s(&c.payload, "aud").unwrap_or_default();
        if c.iss != root || s(&c.payload, "cap") != Some("entity.human") || !cos.contains(&aud) {
            return Err(unauth(
                "cosigner cert must be an entity.human cert from the root",
            ));
        }
        if !covers(&c, iat) {
            return Err(unauth("cosigner cert is not valid at the document's iat"));
        }
        note_nbf(&c, embedded_nbf);
        covered.insert(aud.to_string());
    }
    if covered.len() != cos.len() {
        return Err(unauth("a cosigner has no cert"));
    }
    path.extend(covered);
    Ok(())
}

/// Step 5: closed schema plus the types of the members the framing relies on.
pub(crate) fn validate_schema(schema: &TypeSchema, p: &Object) -> Result<(), SdfError> {
    if let Some(m) = p.keys().find(|m| !schema.allows(m)) {
        return Err(schema_err(format!("member {m:?} is not in the schema")));
    }
    for m in schema
        .common_required()
        .chain(schema.required.iter().copied())
    {
        if !p.contains_key(m) {
            return Err(schema_err(format!("missing member {m:?}")));
        }
    }
    if s(p, schema.issuer).is_none() {
        return Err(schema_err(format!("{} must be a string", schema.issuer)));
    }
    for m in ["iat", "exp", "nbf"] {
        if p.contains_key(m) && i(p, m).is_none() {
            return Err(schema_err(format!("{m} must be an integer")));
        }
    }
    let has_for = p.contains_key("for");
    if has_for != p.contains_key("chain") {
        return Err(schema_err("for and chain go together"));
    }
    if matches!(schema.for_chain, ForChain::Required { .. }) && !has_for {
        return Err(schema_err("this type requires for and chain"));
    }
    if has_for && (s(p, "for").is_none() || p.get("chain").and_then(Value::as_array).is_none()) {
        return Err(schema_err("for must be a string and chain an array"));
    }
    if matches!(schema.mode, SignerMode::Threshold) && s(p, "authority").is_none() {
        return Err(schema_err("authority must be a string"));
    }
    if schema.extra == ExtraRule::CertIssuerTable {
        let cap = s(p, "cap").unwrap_or_default();
        if !(ROOT_ONLY_CAPS.contains(&cap) || cap == AGENT_CAP) {
            return Err(schema_err(format!("unknown cert cap {cap:?}")));
        }
        if s(p, "aud").is_none() {
            return Err(schema_err("aud must be a string"));
        }
    }
    Ok(())
}

/// Step 9 (anchor). Returns the pinned identity it anchored through.
fn anchor(c: &Checked, ctx: &Context) -> Result<String, SdfError> {
    let pinned = |d: &str| -> Result<String, SdfError> {
        if ctx.anchors.contains(d) {
            Ok(d.to_string())
        } else {
            Err(SdfError::UntrustedSigner(format!(
                "{d} is not a trust anchor"
            )))
        }
    };
    let reveals = |root: &str, revealer: &str| -> Result<(), SdfError> {
        let want = ctx.next_root_hash.get(root).ok_or_else(|| {
            SdfError::UntrustedSigner(format!("no next_root_hash held for {root}"))
        })?;
        let key = encoding::parse_did(revealer)
            .map_err(|e| SdfError::BadSignature(SigFailure::Did(e)))?;
        if &encoding::key_commitment(&key) != want {
            return Err(unauth("key does not reveal the pinned next_root_hash"));
        }
        Ok(())
    };
    match c.schema.anchoring {
        Anchoring::Accountable => pinned(&c.accountable),
        Anchoring::Rotate => {
            old_is_iss(c)?;
            let a = pinned(&c.iss)?;
            reveals(&c.iss, s(&c.payload, "new").unwrap_or_default())?;
            Ok(a)
        }
        Anchoring::Recover => {
            let old = s(&c.payload, "old").ok_or_else(|| schema_err("old must be a DID"))?;
            let a = pinned(old)?;
            reveals(old, &c.iss)?;
            Ok(a)
        }
        Anchoring::Introduce => pinned(s(&c.payload, "node").unwrap_or_default()),
        Anchoring::ThresholdRotate => {
            old_is_iss(c)?;
            pinned(&c.iss)
        }
    }
}

/// `rotate` / `threshold-rotate`: the transition moves `iss`'s own pin. Without
/// this, a caller acting on `payload.old` would let one root's signers re-point
/// another pinned root.
fn old_is_iss(c: &Checked) -> Result<(), SdfError> {
    if s(&c.payload, "old") != Some(c.iss.as_str()) {
        return Err(schema_err(format!(
            "{}: old must equal iss",
            c.schema.type_name
        )));
    }
    Ok(())
}

/// Step 9 (revocation, §7.3).
fn revocation(c: &Checked, ctx: &Context) -> Result<(), SdfError> {
    let keys = c
        .signers
        .iter()
        .chain(&c.path)
        .chain(std::iter::once(&c.accountable));
    for k in keys {
        if let Some(&since) = ctx.revocations.get(k) {
            match ctx.anchored.get(&c.doc_id) {
                Some(&a) if a < since => continue,
                _ if c.iat >= since => return Err(SdfError::Revoked(k.clone())),
                _ => return Err(SdfError::Unanchored(k.clone())),
            }
        }
    }
    Ok(())
}

/// Step 10 (§7.3), with saturating arithmetic.
fn time(p: &Object, now: i64) -> Result<(), SdfError> {
    let iat = i(p, "iat").expect("schema checked");
    if iat > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SdfError::FutureIat);
    }
    if let Some(exp) = i(p, "exp") {
        if now >= exp {
            return Err(SdfError::Expired);
        }
    }
    if let Some(nbf) = i(p, "nbf") {
        if nbf > now {
            return Err(SdfError::NotYetValid);
        }
    }
    Ok(())
}
