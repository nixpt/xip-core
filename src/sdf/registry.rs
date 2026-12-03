//! The `(type, v)` registry (SIGNING-SPEC §8, §12).
//!
//! **Adversary:** downgrade and "ignore what you don't understand" (vector N6).
//! A v2 member that *restricts* (a new `nbf`, say) is silently dropped by a v1
//! verifier that verifies "as far as it understands". Here an unknown type or
//! version is `unknown-version`, and every schema is closed: a member the schema
//! does not list is a `schema` error.
//!
//! Downstream crates build their own [`Registry`] — usually
//! [`Registry::sdf_v1`] plus their own [`TypeSchema`]s — and pass it to
//! [`crate::sdf::verify()`]. Nothing global, nothing to edit in xip-core.

use std::collections::BTreeMap;
use std::fmt;

/// Default document size cap (§5.5): 256 KiB.
pub const DEFAULT_MAX_SIZE: usize = 256 * 1024;
/// Token size cap (§5.5).
pub const TOKEN_MAX_SIZE: usize = 4 * 1024;
/// Request-proof size cap (§5.5).
pub const REQ_MAX_SIZE: usize = 2 * 1024;

/// Members every document has (§3). Schemas never list these.
pub const COMMON_REQUIRED: &[&str] = &["type", "v", "iss", "iat"];
/// Optional common members allowed on every type (§3). A schema may make
/// `exp` required by listing it in [`TypeSchema::required`].
pub const COMMON_OPTIONAL: &[&str] = &["exp", "nbf"];

/// Who must sign (§7.1). A type has exactly one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerMode {
    /// Exactly one signature, by `iss`.
    Single,
    /// `iss` plus every DID named by the payload member `cosigners_member`
    /// (a DID string or an array of distinct DID strings), once each, nobody
    /// else.
    Cosigned {
        /// The payload member naming the cosigner DID or DIDs.
        cosigners_member: &'static str,
    },
    /// `iss` is an entity root that does not sign; at least *k* distinct members
    /// of the authority set the verifier's context holds for `iss` sign, and the
    /// payload's `authority` names that (newest) set.
    Threshold,
}

/// Whether a type may act `for` an entity root through an embedded `chain`
/// (§7.2), and which cap the chain's last link must carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForChain {
    /// The type may not act `for` another entity.
    Forbidden,
    /// `for` and `chain` may be present; when they are, the chain's last link must
    /// carry one of `leaf_caps`.
    Optional {
        /// Caps of which the chain's last link must carry one.
        leaf_caps: &'static [&'static str],
    },
    /// `for` and `chain` must be present, and the chain's last link must carry one
    /// of `leaf_caps`.
    Required {
        /// Caps of which the chain's last link must carry one.
        leaf_caps: &'static [&'static str],
    },
}

/// How step 9 (anchor) finds the pinned identity (§9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchoring {
    /// `for` if present, else `iss`, is a trust anchor.
    Accountable,
    /// `deck12.rotate`: `iss` (old root) is the anchor and the cosigner `new`
    /// reveals the anchor's current `next_root_hash`.
    Rotate,
    /// `deck12.recover`: `old` is the anchor and `iss` reveals `old`'s current
    /// `next_root_hash`.
    Recover,
    /// `deck12.introduce`: the cosigning `node` is a pinned anchor.
    Introduce,
    /// `deck12.threshold-rotate`: `iss` is the anchor (its newest authority set
    /// signed, §7.1), and, as for [`Anchoring::Rotate`], `old` must equal
    /// `iss`, so a root's maintainers can only move that root's own pin.
    ThresholdRotate,
}

/// Rules beyond the generic signer modes, named rather than open-coded so a
/// downstream type can opt into them too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtraRule {
    /// No extra rule.
    None,
    /// `deck12.cert`: the §7.2 issuer table. `entity.node` / `entity.human` /
    /// `entity.admin` are issued by the root itself (no `for`, no `chain`);
    /// `entity.agent` by the root, or a node acting `for` it.
    CertIssuerTable,
    /// `deck12.tombstone` / `deck12.publish`: `for` is required and every
    /// cosigner has an embedded `entity.human` cert in `cosigner_certs`, issued
    /// by `for`, valid at `iat`.
    HumanCosignerCerts,
}

/// One closed schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeSchema {
    /// The type name, such as `xip.grant`.
    pub type_name: &'static str,
    /// The schema version.
    pub v: u32,
    /// Who must sign.
    pub mode: SignerMode,
    /// Required members beyond [`COMMON_REQUIRED`].
    pub required: &'static [&'static str],
    /// Optional members beyond [`COMMON_OPTIONAL`].
    pub optional: &'static [&'static str],
    /// Whether the type may act `for` an entity root.
    pub for_chain: ForChain,
    /// Size cap in bytes for a document of this type.
    pub max_size: usize,
    /// How verification finds the pinned identity.
    pub anchoring: Anchoring,
    /// Extra rule applied beyond the generic ones.
    pub extra: ExtraRule,
    /// The member that names the issuer: `iss` unless the type says otherwise.
    /// `xip.envelope` carries `from` **instead of** `iss` (SIGNING-SPEC §13,
    /// captain 2026-11-03); everything the spec says of `iss` then applies to it.
    pub issuer: &'static str,
}

impl TypeSchema {
    /// A single-signer type with no `for`, the default size cap, and no members
    /// beyond the common ones. Adjust with the builder methods.
    pub const fn new(type_name: &'static str, v: u32) -> Self {
        Self {
            type_name,
            v,
            mode: SignerMode::Single,
            required: &[],
            optional: &[],
            for_chain: ForChain::Forbidden,
            max_size: DEFAULT_MAX_SIZE,
            anchoring: Anchoring::Accountable,
            extra: ExtraRule::None,
            issuer: "iss",
        }
    }
    /// Name the issuer member (default `iss`). Only for single-signer types
    /// without `for`/`chain`; `register` refuses anything else.
    pub const fn issuer_member(mut self, m: &'static str) -> Self {
        self.issuer = m;
        self
    }
    /// [`COMMON_REQUIRED`] for this type: `iss` replaced by its issuer member.
    pub fn common_required(&self) -> impl Iterator<Item = &'static str> + '_ {
        COMMON_REQUIRED
            .iter()
            .map(move |m| if *m == "iss" { self.issuer } else { *m })
    }
    /// Set the signer mode.
    pub const fn mode(mut self, mode: SignerMode) -> Self {
        self.mode = mode;
        self
    }
    /// Set the required members beyond the common ones.
    pub const fn required(mut self, m: &'static [&'static str]) -> Self {
        self.required = m;
        self
    }
    /// Set the optional members beyond the common ones.
    pub const fn optional(mut self, m: &'static [&'static str]) -> Self {
        self.optional = m;
        self
    }
    /// Set the `for`/`chain` rule.
    pub const fn for_chain(mut self, f: ForChain) -> Self {
        self.for_chain = f;
        self
    }
    /// Set the size cap in bytes. [`Registry::register`] refuses a value outside `1..=DEFAULT_MAX_SIZE`.
    pub const fn max_size(mut self, n: usize) -> Self {
        self.max_size = n;
        self
    }
    /// Set how verification anchors trust.
    pub const fn anchoring(mut self, a: Anchoring) -> Self {
        self.anchoring = a;
        self
    }
    /// Set the extra rule.
    pub const fn extra(mut self, e: ExtraRule) -> Self {
        self.extra = e;
        self
    }

    /// Is `name` a member this schema allows?
    pub fn allows(&self, name: &str) -> bool {
        self.common_required().any(|m| m == name)
            || COMMON_OPTIONAL.contains(&name)
            || self.required.contains(&name)
            || self.optional.contains(&name)
            || (!matches!(self.for_chain, ForChain::Forbidden)
                && (name == "for" || name == "chain"))
    }
}

/// Why a schema could not be registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The type name is not a valid one.
    BadTypeName(String),
    /// The version is not a valid one.
    BadVersion,
    /// This `(type, version)` is already registered.
    Duplicate(String, u32),
    /// A listed member collides with a common or reserved member (`sigs`,
    /// `for`, `chain`, …) or is listed twice.
    BadMember(String),
    /// The signer mode needs a member the schema does not require.
    ModeNeedsMember(&'static str),
    /// A `for`/`chain` type must name at least one leaf cap.
    NoLeafCaps,
    /// `max_size` must be in `1..=DEFAULT_MAX_SIZE`.
    BadMaxSize,
    /// An issuer member other than `iss` that is a common or reserved name, or
    /// on a type that is not single-signer without `for`/`chain`.
    BadIssuerMember(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RegistryError {}

/// `^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+$`, at most 64 bytes (§3).
pub fn valid_type_name(t: &str) -> bool {
    if t.is_empty() || t.len() > 64 {
        return false;
    }
    let mut parts = t.split('.');
    let first = parts.next().unwrap_or("");
    let ok_first = first.starts_with(|c: char| c.is_ascii_lowercase())
        && first
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let mut rest = 0;
    for p in parts {
        rest += 1;
        let ok = p.starts_with(|c: char| c.is_ascii_lowercase())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return false;
        }
    }
    ok_first && rest >= 1
}

/// A set of closed schemas keyed by `(type, v)`.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    types: BTreeMap<(&'static str, u32), TypeSchema>,
}

impl Registry {
    /// An empty registry: verifies nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// The SIGNING-SPEC §12 v1 entries (see `docs/SDF.md` for what is and is
    /// not shipped, and why).
    pub fn sdf_v1() -> Self {
        let mut r = Self::new();
        for s in SDF_V1 {
            r.register(s.clone()).expect("built-in schema is valid");
        }
        r
    }

    /// Add a schema. Refuses invalid names, duplicates, and schemas that list a
    /// common/reserved member or omit a member their signer mode needs.
    pub fn register(&mut self, s: TypeSchema) -> Result<(), RegistryError> {
        if !valid_type_name(s.type_name) {
            return Err(RegistryError::BadTypeName(s.type_name.to_string()));
        }
        if s.v == 0 {
            return Err(RegistryError::BadVersion);
        }
        if s.max_size == 0 || s.max_size > DEFAULT_MAX_SIZE {
            return Err(RegistryError::BadMaxSize);
        }
        let reserved = ["type", "v", "iss", "iat", "nbf", "sigs", "for", "chain"];
        if s.issuer != "iss"
            && (reserved.contains(&s.issuer)
                || COMMON_OPTIONAL.contains(&s.issuer)
                || s.mode != SignerMode::Single
                || s.for_chain != ForChain::Forbidden)
        {
            return Err(RegistryError::BadIssuerMember(s.issuer.to_string()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in s.required.iter().chain(s.optional) {
            // `exp` may be promoted to required, but not listed as optional.
            let bad = reserved.contains(m)
                || *m == s.issuer
                || (*m == "exp" && s.optional.contains(m))
                || !seen.insert(*m);
            if bad {
                return Err(RegistryError::BadMember(m.to_string()));
            }
        }
        match s.mode {
            SignerMode::Cosigned { cosigners_member }
                if !s.required.contains(&cosigners_member) =>
            {
                return Err(RegistryError::ModeNeedsMember(cosigners_member))
            }
            SignerMode::Threshold if !s.required.contains(&"authority") => {
                return Err(RegistryError::ModeNeedsMember("authority"))
            }
            _ => {}
        }
        if let ForChain::Optional { leaf_caps } | ForChain::Required { leaf_caps } = s.for_chain {
            if leaf_caps.is_empty() {
                return Err(RegistryError::NoLeafCaps);
            }
        }
        let key = (s.type_name, s.v);
        if self.types.contains_key(&key) {
            return Err(RegistryError::Duplicate(s.type_name.to_string(), s.v));
        }
        self.types.insert(key, s);
        Ok(())
    }

    /// The schema for `(type, v)`, if registered.
    pub fn get(&self, type_name: &str, v: u32) -> Option<&TypeSchema> {
        self.types
            .iter()
            .find(|((t, ver), _)| *t == type_name && *ver == v)
            .map(|(_, s)| s)
    }

    /// Is any version of `type_name` registered?
    pub fn knows_type(&self, type_name: &str) -> bool {
        self.types.keys().any(|(t, _)| *t == type_name)
    }

    /// The largest `max_size` over every version of `type_name` (the step-1 cap
    /// is applied before `v` is known).
    pub fn max_size(&self, type_name: &str) -> Option<usize> {
        self.types
            .iter()
            .filter(|((t, _), _)| *t == type_name)
            .map(|(_, s)| s.max_size)
            .max()
    }

    /// Iterate the registered schemas, ordered by `(type name, version)`.
    pub fn iter(&self) -> impl Iterator<Item = &TypeSchema> {
        self.types.values()
    }
}

const NODE: &[&str] = &["entity.node"];
const FOR_NODE: ForChain = ForChain::Optional { leaf_caps: NODE };

/// SIGNING-SPEC §12, v1. "Members" are the closed schemas beyond the common
/// members; `*` (required) and `?` (optional) follow the table, and an unmarked
/// member is required (every golden vector carries all of its type's unmarked
/// members).
pub const SDF_V1: &[TypeSchema] = &[
    TypeSchema::new("deck12.cert", 1)
        .required(&["aud", "cap", "name", "role", "exp"])
        .for_chain(FOR_NODE)
        .extra(ExtraRule::CertIssuerTable),
    TypeSchema::new("deck12.rotate", 1)
        .mode(SignerMode::Cosigned {
            cosigners_member: "new",
        })
        .required(&["old", "new", "next_root_hash", "reason"])
        .anchoring(Anchoring::Rotate),
    TypeSchema::new("deck12.recover", 1)
        .required(&["old", "next_root_hash", "reason"])
        .anchoring(Anchoring::Recover),
    TypeSchema::new("deck12.introduce", 1)
        .mode(SignerMode::Cosigned {
            cosigners_member: "node",
        })
        .required(&["node", "name"])
        .anchoring(Anchoring::Introduce),
    TypeSchema::new("deck12.threshold-rotate", 1)
        .mode(SignerMode::Threshold)
        .required(&["old", "new", "next_root_hash", "authority"])
        .anchoring(Anchoring::ThresholdRotate),
    TypeSchema::new("deck12.revoke", 1).required(&["subject", "since"]),
    TypeSchema::new("deck12.deck-card", 1)
        .required(&[
            "name",
            "endpoints",
            "roles",
            "repos",
            "policies",
            "seq",
            "exp",
        ])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.repo-genesis", 1)
        .required(&["lineage", "name", "home"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.repo-card", 1)
        .required(&[
            "repo_id",
            "epoch",
            "succession",
            "mirrors",
            "promotion",
            "attest",
            "seq",
            "exp",
        ])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.ref-state", 1)
        .required(&[
            "repo_id",
            "epoch",
            "seq",
            "prev",
            "refs",
            "refs_sha256",
            "graveyard",
            "notes",
            "tombstones",
            "cause",
            "exp",
        ])
        .optional(&["bundles"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.checkpoint", 1)
        .required(&["log", "head", "count", "repos", "prev", "exp"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.deploy", 1)
        .required(&[
            "repo_id",
            "commit",
            "bundle_sha256",
            "wasm_sha256",
            "deployer",
        ])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.tombstone", 1)
        .mode(SignerMode::Cosigned {
            cosigners_member: "cosigners",
        })
        .required(&[
            "repo_id",
            "objects",
            "refs",
            "bundles",
            "reason_class",
            "cosigners",
            "cosigner_certs",
        ])
        .for_chain(ForChain::Required { leaf_caps: NODE })
        .extra(ExtraRule::HumanCosignerCerts),
    TypeSchema::new("deck12.publish", 1)
        .mode(SignerMode::Cosigned {
            cosigners_member: "cosigners",
        })
        .required(&["repo_id", "visibility", "cosigners", "cosigner_certs"])
        .for_chain(ForChain::Required { leaf_caps: NODE })
        .extra(ExtraRule::HumanCosignerCerts),
    TypeSchema::new("deck12.pin", 1).required(&["target", "until", "reason"]),
    TypeSchema::new("deck12.member-cert", 1)
        .mode(SignerMode::Threshold)
        .required(&[
            "org",
            "member",
            "handle",
            "roles",
            "scope",
            "seq",
            "prev",
            "authority",
            "exp",
        ]),
    TypeSchema::new("deck12.vouch", 1)
        .required(&["sub", "rel", "exp"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.witness", 1)
        .required(&["repo_id", "epoch", "seq", "head"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.promotion", 1).required(&[
        "repo_id",
        "from",
        "to",
        "epoch",
        "last_seen",
    ]),
    TypeSchema::new("deck12.quorum-promotion", 1)
        .mode(SignerMode::Threshold)
        .required(&[
            "repo_id",
            "from",
            "to",
            "epoch",
            "last_seen",
            "unreachable_since",
            "authority",
        ]),
    TypeSchema::new("deck12.grant", 1)
        .required(&["aud", "grants", "exp", "delegable", "depth", "parent"])
        .optional(&["binds"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.grant-policy", 1)
        .mode(SignerMode::Threshold)
        .required(&["rules", "authority"]),
    TypeSchema::new("deck12.token", 1)
        .required(&[
            "aud",
            "name",
            "role",
            "grants",
            "exp",
            "jti",
            "grant",
            "depth",
            "delegable",
            "pop",
        ])
        .optional(&["parent"])
        .max_size(TOKEN_MAX_SIZE),
    TypeSchema::new("deck12.req", 1)
        .required(&["aud", "tok", "m", "u", "b", "nonce"])
        .for_chain(FOR_NODE)
        .max_size(REQ_MAX_SIZE),
    TypeSchema::new("deck12.redeem", 1).required(&["aud", "inv"]),
    TypeSchema::new("deck12.msg", 1)
        .required(&["from", "to", "id", "body"])
        .for_chain(FOR_NODE),
    TypeSchema::new("deck12.issue-event", 1)
        .required(&["repo_id", "issue", "kind", "body_sha256", "prev"])
        .for_chain(ForChain::Optional {
            leaf_caps: &["entity.agent", "entity.human"],
        }),
    TypeSchema::new("xip.cap", 1)
        .required(&["aud", "cap", "scope", "exp", "jti", "meta"])
        .max_size(TOKEN_MAX_SIZE),
    // §13 + the 2026-11-03 erratum (`from` instead of `iss`). XIP-1 captain
    // decisions 2026-11-09: `iat` is the envelope's `ts` (D3), and the optional
    // `constraints` carries mycelium's signed capability constraints (D4).
    TypeSchema::new("xip.envelope", 1)
        .issuer_member("from")
        .required(&["to", "id", "invocation", "body_sha256", "nonce"])
        .optional(&["token", "constraints"]),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_names() {
        for ok in ["deck12.ref-state", "xip.cap", "a.b.c-d", "a1.b2"] {
            assert!(valid_type_name(ok), "{ok}");
        }
        for bad in ["deck12", "Deck.x", "a..b", "a.-b", "a.b_", ".a", "1a.b", ""] {
            assert!(!valid_type_name(bad), "{bad}");
        }
        assert!(!valid_type_name(&format!("a.{}", "b".repeat(63))));
    }

    #[test]
    fn sdf_v1_registers_and_rejects_duplicates() {
        let mut r = Registry::sdf_v1();
        assert!(r.get("deck12.token", 1).is_some());
        assert!(r.get("deck12.token", 2).is_none());
        assert_eq!(
            r.register(TypeSchema::new("deck12.token", 1)),
            Err(RegistryError::Duplicate("deck12.token".into(), 1))
        );
        assert_eq!(
            r.register(TypeSchema::new("tantra.x", 1).required(&["sigs"])),
            Err(RegistryError::BadMember("sigs".into()))
        );
        assert_eq!(
            r.register(TypeSchema::new("tantra.x", 1).mode(SignerMode::Threshold)),
            Err(RegistryError::ModeNeedsMember("authority"))
        );
        assert!(r.register(TypeSchema::new("tantra.x", 1)).is_ok());
    }
}
