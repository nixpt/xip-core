# Changelog

## Unreleased

### Changed (breaking): freeze hygiene (XIP-5) and strict verification (XIP-2)

- `#[non_exhaustive]` on every public enum and on the wire and result structs, so a field or
  variant can be added in a minor release. Not on `ResourceConstraints` and its three siblings
  (all `Option`, `Default`: write `..Default::default()`), nor on the input structs `GrantSpec`,
  `Policy`, `NameSpec`, `NamePolicy` (0.x: they may change in 0.2).
- `ProtoError` grew `NotYetValid`, `InvalidDid`, `InvalidName`, `UnknownErrorCode{code,message}`.
  "Not a did:key" is `InvalidDid`, a future `nbf`/`iat` is `NotYetValid`, name-syntax errors are
  `InvalidName`, and an unknown peer error code is kept instead of becoming `InvalidCapability`.
- The leaked wire name `mycelium_constraints` is now `constraints` (the SDF member already was);
  the type `MyceliumCapabilityConstraints` is now `CapabilityConstraints`. JSON that still says
  `mycelium_constraints` is read. No other part of the wire changes.
- `RevocationSnapshot::empty` is now `no_revocations`, and says in its docs that it is an explicit
  revocation opt-out.
- `XipResponse::event` stores its `event_type` in `metadata["event_type"]` (it was ignored).
- Verification is `verify_strict` everywhere, and a weak (small-order) key is refused wherever a key
  is parsed. One DID parser: `did:key:z` plus `0xed01` plus exactly 32 bytes, at most 64 characters
  (`did:exo:` is still read by `XipIdentity::did_to_public_key`, a documented compatibility rule; no trailing bytes).
- New `XipEnvelope::verify_from_did` and `CapabilityToken::verify_issuer`: the claimed sender or
  issuer is the signer.

### Changed (breaking): names are `xip.name` v1, owner first

- `name_claim` is now an SDF/1 module: `sign_name`, `verify_name_chain`, `Kind`
  (human, org, agent, machine, cluster), `NamePolicy`, `name_dht_key`, `validate_name`,
  `display`/`parse_display`. `nixpt.vega` is `vega` under `nixpt`; `@` is display only.
  Grammar: 1 to 4 labels of `[a-z0-9][a-z0-9-]{0,31}`, at most 128 characters.
- A sub-name is signed by its parent's key; a top-level name by a registrar the verifier pins.
  `exp` (not_after) is signed and enforced for every certificate on the chain; a verified
  name's `valid_until` is the earliest. Revoked issuer keys are refused (fails closed).
- The DHT key is `sha256("xip-name-key:v1\0" || be32 len || fed || be32 len || name)`; the old
  `myc-alias:` derivation is gone.
- The okd encoding moved to `name_claim::legacy`: read-only (cannot be minted), its `expires_at`
  is NOT authenticated, removed in 0.2.0. The crate-root re-exports `NameClaim`, `verify_chain`
  and `name_alias_key` are removed.

### Added: `xip.grant`, `xip.revoke`, `xip.revoke-snapshot`, `xip.request` (`xip_core::grant`)
Signed capabilities on SDF/1, on top of `xip-cap`. A grant has a required `exp`, integer limits, and
optional delegation (`delegate`, embedded `parent`) that can only narrow, up to 4 deep, rooted at a
verifier-pinned DID. `verify_grant` fails closed with no revocation snapshot or one older than the
verifier's `snapshot_max_age_secs` (a verifier parameter, not a wire field). Unknown capability or
limit keys refuse the grant. `verify_request` checks the grantee's signed proof of possession.
The old `CapabilityToken` is unchanged and still readable; it is not converted yet.

### Added: `xip-cap`, the capability model
New workspace crate `xip-cap` (`no_std`, no dependencies): the grammar
`namespace.action[:scope]`, eight scope kinds, the name registry (fs, net, exec, dev,
infer, task, repo, mail, svc, agent, capsule), `GrantSet` with `narrows` and `decide`,
and the `Authority` / `Confiner` traits. `io.file.read/write` read as `fs.read/write`.
Unregistered names and unknown limit keys fail closed. `xip.grant` (xip-core) follows.

### Changed (breaking): XIP-1, tokens and envelopes sign SDF/1
Captain decisions 2026-11-09; layout and golden vectors in `docs/ENCODING.md`.
- `CapabilityToken` signs `xip.cap` v1 and `XipEnvelope` signs `xip.envelope` v1
  through `xip_core::sdf`. The `sig` field holds `"sdf1:"` + base64url. The Rust types
  and their JSON wire form are unchanged.
- **Dual-verify for one release.** `verify` accepts SDF/1 and the legacy
  concatenated bytes. A legacy match is logged at `warn` and reported as
  `SigFormat::Legacy` by the new `verify_format`. **Legacy verification is removed
  in 0.2.0** (`capability::LEGACY_REMOVED_IN`). Re-issue legacy tokens before then.
- Verify takes the key as the only anchor. The key must be the token's `iss` or the
  envelope's `from` (this was never checked before), and verify now enforces time:
  a token's `exp`/`nbf`, and an `iat`/`ts` more than 300 s in the future. These
  checks are on the SDF/1 path. A legacy token stays time-blind and is not checked
  against `iss`; a legacy envelope is not checked against `from`, but its `xip` must
  be `1.0` and its `ts` within `envelope::LEGACY_ENVELOPE_MAX_SKEW_SECS` (300 s,
  captain 2026-11-09) of now, either way, so a legacy sender needs a clock within
  300 s. Verify a legacy envelope with the key derived from its `from`: the legacy
  bytes still let a character move between `id` and `from`.
- Token times are whole seconds: `sign` drops the sub-second part of
  `iat`/`exp`/`nbf`, and verify refuses a token that has one.
- `CapabilityToken::new` takes a required `exp`. Signing refuses a token with no
  `exp`; there is no default lifetime (D5). `CapabilityTokenBuilder` still compiles
  without `expires_at`; `build` then fails at runtime with `xip.cap v1 needs exp`.
- Token scope signs as one string (`*`, `service:<s>`, `resource:<r>`). Path,
  Network and Custom scopes, and non-string `metadata` values, are refused at sign
  (D2).
- An envelope body stays a JSON value and is signed as `body_sha256` of its JCS
  bytes. A body holding a float, or an integer beyond ±(2^53−1) (a u64 nanosecond
  timestamp, say), is refused at sign (D1); send those as strings. `iat` is `ts` (D3).
  `mycelium_constraints` signs as the optional `constraints` member (D4). An
  envelope whose `xip` is not `1.0` fails verification.
- **Upgrade a mesh in lockstep.** Dual-verify works one way: an upgraded verifier
  accepts old signers, but a peer still on the old xip-core cannot read an `sdf1:`
  signature and drops the message. Every peer must take this release before any
  peer sends.
- Downstream: deck12-auth (a560398) fails 2 of 39 tests against this release: it
  should call `verify_format(key, now)` with its own clock, and build tokens with
  an `exp`.
- `sdf`: `TypeSchema::issuer_member` (a type whose issuer is not `iss`).
  `Registry::sdf_v1()` now ships `xip.envelope` v1 with `from` as its issuer
  member (SIGNING-SPEC §13 erratum, 2026-11-03).

### Added
- `xip_core::sdf`: SDF/1, the single implementation of deck12's
  `docs/SIGNING-SPEC.md` (@ `a8290d6`), used by every signer.
  - Strict SDF-JSON parser and RFC 8785 JCS serializer (`sdf::json`): members
    ordered by UTF-16 code units; integers only, with |n| ≤ 2^53−1; duplicate
    members, lone surrogates, BOM, invalid UTF-8, raw control characters, depth
    over 32 and trailing bytes are all rejected.
  - `did:key` / base64url / digest encodings (`sdf::encoding`): weak, non-canonical
    and aliased keys are rejected, and signatures must be canonical 86-character
    base64url.
  - `(type, v)` registry with closed schemas (`sdf::registry`).
    `Registry::sdf_v1()` ships the SIGNING-SPEC §12 entries; downstream crates
    `register` their own types.
  - `sdf::verify(bytes, expected_type, registry, context, now)`: the full §9
    algorithm (`verify_strict`, signer modes, `for`/`chain` with the issuer table,
    anchors, key transitions, revocation, time). It takes no key parameter.
  - `sdf::sign(registry, doc, identity)`, which produces exactly what `verify`
    accepts.
  - `docs/SDF.md`; golden vectors V1–V5 and negatives N1–N9; a guard-removal
    check in `scripts/sdf-guard-check.py`.

### Unchanged
- `name_claim` behaves exactly as before; it moves onto SDF/1 in #4.
