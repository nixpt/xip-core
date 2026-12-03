# Changelog

## Unreleased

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
  `docs/SIGNING-SPEC.md` (@ `a8290d6`), used by every signer (#5, ADR 0001 §8).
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
