# SDF/1 in xip-core (`xip_core::sdf`)

SDF/1 is the fleet's one signed-document format. The normative spec is deck12's
`docs/SIGNING-SPEC.md` (nixpt/deck12 @ `a8290d6`); this crate is the **single
implementation** of it. xip-core's own types, tantra and deck12 all sign and verify
through this module rather than through copies of it. Three
copies of signing code is the XIP-1 bug class SDF/1 exists to end.

```text
signing_input = "sdf/1" 0x00 <type> 0x00 <decimal v> 0x00 JCS(<object without "sigs">)
signature     = Ed25519.sign(key of sigs[i].by, signing_input)       (base64url, 86 chars)
doc_id        = "sha256:" ‖ lowercase-hex(SHA-256(signing_input))
```

## Verify

```rust
use xip_core::sdf::{self, Context, Registry};

let registry = Registry::sdf_v1();                 // + your own types, see below
let ctx = Context::new().anchor(pinned_root_did); // what *you* trust; empty = nothing
let ok = sdf::verify(&wire_bytes, "deck12.ref-state", &registry, &ctx, now_unix_secs)?;
// ok.doc_id, ok.payload (sigs removed), ok.accountable (`for` or `iss`),
// ok.anchor (the pinned DID step 9 used), ok.signers
// Type-specific checks (scopes, seq monotonicity, …) run on ok.payload, after this.
```

There is **no parameter that takes a key**. Every verifying key comes from a
`sigs[].by` inside the document, and `by` must be the signer the type's mode
authorises. There is no default trust anchor either. A perfectly valid signature by
a key you didn't pin returns `untrusted-signer`.

`Context` holds only what the caller already trusts and knows:

| builder | what it is |
|---|---|
| `.anchor(did)` | a pinned root (or, for a deck's own tokens, its node DID) |
| `.authority(root, AuthoritySet { doc_id, members, threshold })` | the **newest** admin / maintainer / witness set for a threshold root; an older `authority` is `stale-authority` |
| `.revoked(did, since)` | revocation state (propagation is K4's job, not this crate's) |
| `.anchored(doc_id, anchor_iat)` | this document (or a later one that chains to it by `prev`) is named in a checkpoint/witness you hold, signed by a **different** key, with that anchor's `iat` |
| `.next_root_hash(root, commitment)` | the current key commitment for `deck12.rotate` / `deck12.recover` |

Historical records (`ref-state` in a chain, `checkpoint`, `deploy`) are audited at
their own `iat`: pass `now = iat` (§7.3).

**Trust `ok.anchor`, not `ok.accountable`.** For most types the two are equal. For
the key-transition types they are not: in `deck12.introduce` and `deck12.recover`,
`accountable` is the *new*, not-yet-pinned root, and `anchor` is the pinned identity
(the node, or `old`) that step 9 actually checked. Decide what to trust, and which pin
to move, from `ok.anchor`. A transition moves the pin of `ok.anchor` only:
`rotate` and `threshold-rotate` both require `old == iss`, so one root's signers
can never re-point another pinned root.

**Keep token contexts and cert contexts apart.** §9 lets a deck pin its own node DID
to verify the tokens it issued. Don't reuse that `Context` to verify certs: with a
node DID pinned as an anchor, a cert issued by that node with cap `entity.node` (no
`for`) anchors on the node itself and is accepted. That is a node minting a node,
which §7.2 forbids. A `Context` that verifies certs pins entity roots only.

**`nbf` on embedded certs.** §7.3's `nbf ≤ now` applies to every chain link and
every cosigner cert as well as to the outer document; any embedded cert not yet
valid at `now` fails with `not-yet-valid`. (Their `iat`/`exp` window is checked
against the outer `iat`, as §7.2 says.)

Errors are `SdfError`; `err.code()` is the spec's name: `too-large`, `malformed`,
`wrong-type`, `unknown-version`, `schema`, `bad-signature`, `unauthorised-signer`,
`stale-authority`, `untrusted-signer`, `revoked`, `unanchored`, `expired`,
`not-yet-valid`, `future-iat`. The variants carry detail. For example, N1 is
`BadSignature(Did(WeakKey))`, displayed as `bad-signature: weak (small-order) key`,
and N7 is `BadSignature(Signature(MalformedSignature))`.

## Sign

```rust
use xip_core::sdf::{self, Registry, Value};

let payload = match Value::from_serde(&serde_json::json!({
    "type": "deck12.pin", "v": 1, "iss": identity.did(), "iat": 1791288000,
    "target": {"cid": "…"}, "until": null, "reason": "keep",
}))? { Value::Object(o) => o, _ => unreachable!() };

let doc = sdf::sign(&Registry::sdf_v1(), &payload, &identity)?;   // appends to `sigs`
let stored = sdf::to_jcs(&doc)?;   // store/serve JCS(full document) so file hashes are stable
```

`sign` refuses whatever the verifier would refuse for reasons the signer can know:
an unregistered `(type, v)`, a payload outside its closed schema, a signer the mode
doesn't authorise (`single`: must be `iss`; `cosigned`: `iss` or a listed
cosigner, where the cosigner list is non-empty, has no duplicates and doesn't
name `iss`; `threshold`: never the root itself), a second signature by the same
key, and a result over the size cap. A cosigned document is signed by calling `sign`
once per signer on the growing document.

`Value::from_serde` is for **your own** data. It rejects floats and out-of-range
integers. Untrusted bytes always go through `sdf::verify` (or `sdf::parse`), never
through `serde_json`. Its `Value` keeps the last of two duplicate members, silently.

## Register your own types (downstream crates)

A registry is a plain value that you build and pass to `verify` / `sign`. There is no
global, and nothing in xip-core to edit:

```rust
use xip_core::sdf::{ForChain, Registry, SignerMode, TypeSchema};

pub const LOG_ENTRY_V1: TypeSchema = TypeSchema::new("tantra.log-entry", 1)
    .required(&["seq", "prev", "body_sha256"])   // closed: anything else is `schema`
    .optional(&["note"])
    .for_chain(ForChain::Optional { leaf_caps: &["entity.node"] });

pub fn registry() -> Registry {
    let mut r = Registry::sdf_v1();
    r.register(LOG_ENTRY_V1).expect("valid schema");
    r
}
```

A registry names the members of a type; it does not type them. A document with
`"rev": 5` passes `sdf::verify` if `rev` is a listed member, so check member shapes
(string, array of strings, a 40-hex revision) after `verify` returns. Trust
`Verified::anchor` as the publisher: it is the pinned key the signature matched.

### Worked example: `crush.capsule.release` v1

A publisher signs one release record (name, version, repo, tag, rev, declared
capabilities) with its did:key. A consumer pins the publishers it trusts as anchors.
`tests/downstream_release.rs` is an integration test, so it uses only the public
API a downstream crate has; its `crush_capsule` module is the whole recipe:
`RELEASE_V1` (the schema), `registry()`, `sign_release()` and `verify_release()`
(signature, then shapes). The same file checks that a tampered member, an untrusted
publisher, an unregistered `v`, an extra member and a verifier that forgot to
register the type are all refused.

`RELEASE_V1` has no `exp`, so a release signature never expires, and nothing here
revokes or orders releases (rollback to an older signed release is not detected).
A downstream type that needs either adds `exp` to `.required(...)` (it may be made
required, not optional) or a revocation/sequence member of its own.

Rules `register` enforces: the type name matches
`^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+$` (≤ 64 bytes) and uses your own namespace
(`tantra.*`, …); `v ≥ 1`; `(type, v)` is not already registered; schemas don't list
common or reserved members (`type v iss iat nbf sigs for chain`; `exp` may be made
required); a `cosigned` type requires its cosigner member, and a `threshold` type
requires `authority`. Builder knobs: `.mode(SignerMode::{Single, Cosigned {
cosigners_member }, Threshold})`, `.max_size(bytes)` (≤ 256 KiB), `.anchoring(…)`
(key-transition types) and `.extra(ExtraRule::…)` (the issuer table / human
cosigner certs).
`.issuer_member("from")` names a type's issuer member when it is not `iss`
(only single-signer types without `for`/`chain`; `xip.envelope` uses it).

**Changing a schema means a new `v`.** A new member, a changed meaning or a changed
signer mode gets a new version. During a migration window, register both versions.

Common members on every type: `type`, `v`, `iss`, `iat` (required); `exp`, `nbf`
(optional, required where the schema lists `exp`); `for` + `chain` only where
`for_chain` allows them.

## What `Registry::sdf_v1()` ships

The §12 v1 rows whose member lists are closed in the spec: `deck12.cert`, `rotate`,
`recover`, `introduce`, `threshold-rotate`, `revoke`, `deck-card`, `repo-genesis`,
`repo-card`, `ref-state`, `checkpoint`, `deploy`, `tombstone`, `publish`, `pin`,
`member-cert`, `vouch`, `witness`, `promotion`, `quorum-promotion`, `grant`,
`grant-policy`, `token`, `req`, `redeem`, `msg`, `issue-event`, `xip.cap`, and `xip.envelope`
(with `from` as its issuer member; see [ENCODING.md](ENCODING.md)).

How the table was read: `*` marks a required member and `?` an optional one. An
unmarked member is **required**, which matches every golden vector: each carries
all of its type's unmarked members, `until: null` included. Member names and
presence are enforced. Member *value* types beyond the ones the framing relies on
(`iss`, `iat`/`exp`/`nbf`, `for`, `chain`, `authority`, cosigners, cert
`cap`/`aud`) are the K6 build ticket's job (§15), and stay out until that lands.

**Not shipped**, deliberately:

| type | why |
|---|---|
| `deck12.entity-card` | §12's member list is open ("… per kind"). A closed schema would freeze a guess. |
| `deck12.provider`, `deck12.repo-index`, `deck12.card-pointer` | reserved for gaia (K16), with no members defined |
| `xip.name-claim` v2 | #4 (`name_claim` → SDF/1) defines and registers it |

## Guarantees and their adversaries

| mechanism | adversary | where |
|---|---|---|
| domain tag `sdf/1\0type\0v\0` | cross-type replay (N3b), cross-protocol reuse | `verify::signing_input` |
| whole-payload JCS, UTF-16 member order, exact escaping | field-boundary shifting and round-trip drift (XIP-1); V4, V5 | `json::to_jcs` |
| strict parser: duplicates, integers only (≤ 2^53−1, no `-0`/fraction/exponent), lone surrogates, BOM, invalid UTF-8, raw controls, depth ≤ 32, no trailing bytes | parser differentials (N4, N5, N9) | `json::parse` |
| key derived from `by`; `by` authorised by the mode | key/identity confusion (N8, XIP-2) | `verify` (no key parameter) |
| caller-supplied anchors, no default | self-certified documents | `verify` step 9 |
| `verify_strict` + `is_weak` + canonical point encoding + DID re-encode | small-order universal forgery (N1), identity aliasing | `encoding::parse_did`, step 7 |
| canonical base64url, exactly 86 chars | signature-string malleability (N7) | `encoding::decode_signature` |
| closed `(type, v)` registry | downgrade, "ignore what you don't understand" (N6) | `registry` |
| issuer table, flat chains ≤ 2 links, leaf caps | a node key minting a sibling node or a human key | `verify::check_chain` |
| size caps before parsing; DID ≤ 60 chars before decoding | resource exhaustion (XIP-2) | step 1, `parse_did` |
| saturating time arithmetic | freshness bypass by overflow (XIP-2) | step 10 |

## Tests

- `tests/sdf_vectors.rs`: V1–V5 byte for byte (the signing input, `doc_id`, and
  the signature re-derived from the RFC 8032 seeds), plus N1–N9, each rejected with
  the spec's error. `tests/sdf/vectors.rs` is generated from the spec text.
- `tests/sdf_rules.rs`: signer modes, chains and the issuer table, key
  transitions, threshold authority, revocation and backdating, time extremes, size
  and `sigs` shape, closed schemas, and downstream registration.
- `scripts/sdf-guard-check.py` removes each guard in turn and requires the test
  that pins it to fail: duplicates, floats, surrogates, base64 canonicality,
  `verify_strict`, the weak-key check, `by` authorisation and unknown versions;
  and, from the PR #6 review, `threshold-rotate`'s `old == iss`, embedded-cert
  `nbf`, and `sign`'s cosigner-list checks.
  Run it with `python3 -I scripts/sdf-guard-check.py` on a clean tree.
