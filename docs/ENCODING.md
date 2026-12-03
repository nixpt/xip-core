# XIP signed encoding (XIP-1)

Capability tokens and envelopes are signed as **SDF/1** documents, the fleet's one
signed-document format. The normative spec is deck12 `docs/SIGNING-SPEC.md`
(§2-§9 for the format, §13 for xip-core's types); the implementation is
[`xip_core::sdf`](SDF.md). This page gives the xip-core-specific part: how a
`CapabilityToken` and an `XipEnvelope` become SDF/1 payloads, how the signature is
carried, the migration window, and golden vectors.

```text
signing_input = "sdf/1" 0x00 <type> 0x00 "1" 0x00 JCS(<payload without "sigs">)
signature     = Ed25519 (verify_strict) over signing_input
```

## `xip.cap` v1 (a `CapabilityToken`)

| member | from | notes |
|---|---|---|
| `type`, `v` | | `"xip.cap"`, `1` |
| `iss` | `iss` | must be the signing key's `did:key` |
| `iat` | `iat` | integer unix seconds; `sign` drops a sub-second part, verify refuses one (also for `exp`, `nbf`) |
| `aud` | `aud` | |
| `cap` | `capability` | |
| `scope` | `scope` | one string: `Global` → `"*"`, `Service(s)` → `"service:<s>"`, `Resource(r)` → `"resource:<r>"`. Path, Network and Custom are refused at sign (XIP-3) |
| `exp` | `exp` | integer unix seconds, **required**: there is no default lifetime |
| `nbf` | `nbf` | optional, integer unix seconds |
| `jti` | `id` | |
| `meta` | `metadata` | an object with string values only; a non-string value is refused at sign |

## `xip.envelope` v1 (an `XipEnvelope`)

`from` is the issuer member **instead of** `iss` (SIGNING-SPEC §13 erratum, captain
2026-11-03): the signer must be `from`.

| member | from | notes |
|---|---|---|
| `type`, `v` | | `"xip.envelope"`, `1` |
| `from` | `from` | must be the signing key's `did:key` |
| `iat` | `ts` | integer unix seconds; `ts` is not repeated |
| `to`, `id`, `nonce` | same | |
| `invocation` | `invocation` | its JSON, e.g. `{"cap":"net.echo","type":"Invoke"}` |
| `body_sha256` | `body` | `"sha256:"` + hex SHA-256 of `JCS(body)`. A body holding a float, or an integer beyond ±(2^53−1), is refused at sign: SDF/1 signs integers only, in that range, so send it as a string or bytes |
| `token` | `capability_token` | optional: the token's full `xip.cap` document (with `sigs`); a legacy-signed token is bound as its JSON until 0.2.0 |
| `constraints` | `constraints` | optional: its JSON. Older JSON that names it `mycelium_constraints` is still read |

`xip` is not a member (the registry's `(type, v)` replaces it), but verify refuses an
envelope whose `xip` is not `1.0`.

## Carrying the signature, and verifying

The Rust types and their JSON wire form are unchanged. The `sig` field holds
`"sdf1:"` + the 86-character base64url signature. A legacy signature is bs58 and can
never contain `:`.

For an SDF/1 signature, `verify(key)` treats the key as the only trust anchor: the
key must be `iss`'s (token) or `from`'s (envelope), and SIGNING-SPEC §9's time rules
apply (a token's `exp`/`nbf`; an `iat` more than 300 s in the future).
`verify_format(key, now)` also says which form matched. None of this holds for a
legacy signature; see below.

## Migration: dual-verify for one release

Captain decision 2026-11-09. Signing always produces SDF/1. Verify accepts SDF/1 and,
**until 0.2.0** (`LEGACY_REMOVED_IN`), the pre-SDF/1 concatenated bytes. A legacy
match is logged at `warn` and reported as `SigFormat::Legacy`. 0.2.0 removes the
legacy path. Holders of legacy tokens re-issue them. Legacy envelopes are
short-lived, but a legacy sender's clock must now be within 300 s of the
verifier's, or its envelopes are refused (mycelium drops a refused invoke silently;
mail delivery returns `Denied`).

What legacy verification does **not** check: the key against `iss`/`from`, and a
token's times. The legacy bytes do not bind field boundaries either. To keep a
captured legacy envelope from being replayed with `ts` digits moved into its nonce,
a legacy envelope must have `xip` `1.0` and a `ts` within
`LEGACY_ENVELOPE_MAX_SKEW_SECS` (300 s, captain 2026-11-09) of now, either way. Phones and other boxes without NTP must keep their clocks within that.
The window does not stop every shift: a character can still move between `id` and
`from` (or `from` and `to`) with the legacy signature intact. Such a `from` is no
longer a valid `did:key`, so **verify a legacy envelope only with the key derived
from its `from`** (as mycelium does), never with a key chosen some other way, such
as the transport peer's.

Dual-verify works one way only. An upgraded verifier accepts old signers, but a peer
still on the old xip-core cannot read an `sdf1:` signature (`:` is not bs58) and
drops the message. **Upgrade every peer of a mesh before any of them sends.**

## Golden vectors

Ed25519 keys from fixed 32-byte seeds: `[1; 32]` (token issuer, envelope `to`) and
`[2; 32]` (token audience, envelope `from`). `\0` is a NUL byte. Pinned by
`tests/xip1_vectors.rs`, which also passes with serde_json `preserve_order` and
`arbitrary_precision` enabled.

`xip.cap` v1, signing input:

```text
sdf/1\0xip.cap\01\0{"aud":"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH","cap":"net.echo","exp":1791291600,"iat":1791288000,"iss":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","jti":"token_0123456789abcdef","meta":{"purpose":"vector"},"scope":"service:echo","type":"xip.cap","v":1}
```

`sig`: `sdf1:PiWd88eLnTczPeh3nEqTxmBWg9C4ZdiTGv60Llvutivm3PKE3dOHGMAA0IUrYqQdzSDJmfpvIIsPJnNYAYCJAg`

`xip.envelope` v1 (body `{"d":"aGk="}`, the token above embedded), signing input:

```text
sdf/1\0xip.envelope\01\0{"body_sha256":"sha256:8ba2132587a870e2e5c1bffea7da23751c854bf696e62cd2c88a39ea26e432d9","from":"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH","iat":1791288060,"id":"00000000000000ff","invocation":{"cap":"net.echo","type":"Invoke"},"nonce":"nonce-vector","to":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","token":{"aud":"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH","cap":"net.echo","exp":1791291600,"iat":1791288000,"iss":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","jti":"token_0123456789abcdef","meta":{"purpose":"vector"},"scope":"service:echo","sigs":[{"by":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","sig":"PiWd88eLnTczPeh3nEqTxmBWg9C4ZdiTGv60Llvutivm3PKE3dOHGMAA0IUrYqQdzSDJmfpvIIsPJnNYAYCJAg"}],"type":"xip.cap","v":1},"type":"xip.envelope","v":1}
```

`sig`: `sdf1:a5vAqjVAqHdfH2qc4eLhJ4M_9y9PGd_Drm7wmtwlj6jiu8aWGpV77bZaCIiKP6mZX18gRyxlEIi6Ds8rjQzBCQ`
