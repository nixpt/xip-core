# xip-core

The **identity and wire-format core** of the Exosphere Invocation Protocol (XIP):
DIDs, signed envelopes, capability tokens, and the key custody around them.

Transport-free and runtime-free by design: no HTTP, no tokio, no routing, no
compression, no caching. Dependencies are `serde`, `serde_json`, `ed25519-dalek`,
`chrono`, `bs58`, `sha2`, `rand`, and nothing else.

> **Read [`THREAT_MODEL.md`](THREAT_MODEL.md) first.** It is short, and it says
> which guarantees here are real and which are decorative. The one-line version:
> where every agent runs as the **same uid with no isolation**, local signatures
> buy **integrity** and **future federation**, *not* **authenticity against a
> co-resident agent**.

## What's in it

| module | |
|---|---|
| `identity` | Key custody: generation, `0600` persistence, DID derivation. The wire types take a `SigningKey` as a *parameter* and never decide where a key lives; this module does. |
| `envelope` | `did:key` identities, signed envelopes with a canonical byte encoding, `verify_strict`. |
| `capability` | Capability tokens (scope, builder, minting, delegation wire type) that travel inside envelopes. |
| `constraints` | Capability constraints. They live here because they travel *inside* the envelope as a field. |
| `invocation`, `types`, `error` | Invocation payloads and shared wire types. |
| `name_claim` | Signed name claims (alias-key derivation). |
| `sdf` | **SDF/1**, the fleet's one signed-document format: strict SDF-JSON, RFC 8785 JCS, `(type, v)` registry, `verify(bytes, type, registry, context, now)` with no key parameter, `sign`. See [`docs/SDF.md`](docs/SDF.md). |

## Origin and scope

xip-core is an extraction, not new code. It was carved out of a larger mesh
protocol crate whose wire-protocol types were already dependency-light and free of
coupling to the rest of the system. They had no home of their own and no stated
adversary. All of that crate's tests came across and pass unmodified.

**Deliberately left out:** everything that is **transport rather than identity**,
meaning mesh request/response payloads and libp2p / Kademlia / gossipsub protocol
identifiers. The cut line is an explicit anti-scope list: no inter-process
channels, HTTP, mesh routing, compression or caching.

**Key custody was hardened in the carve.** The original persisted the raw 32-byte
Ed25519 **private** key with a plain file write and no mode, so it was
world-readable under a normal umask, and its load path accepted a key file at any
mode. Here keys are created `0600` at creation, wider files are narrowed on save,
and `load` refuses an over-readable key. See [`THREAT_MODEL.md`](THREAT_MODEL.md) §2
for what that does and doesn't buy.

## Status

`v0.1.0`. Tests: **36 lib + 4 permission gates + 34 SDF/1 integration** (golden
vectors V1–V5, negatives N1–N9, signer/chain/anchor rules). `cargo build`, `cargo test`,
`clippy -D warnings` and `fmt --check` are all clean.

The scope rule this crate is held to: **every cryptographic mechanism names, in
its own documentation, the adversary it defeats.** Revocation, freshness windows,
session-key issuance and any extension of the carried-over delegation wire types into
policy-bearing chains are out of scope for v1 under that rule. The `sdf` verifier
*consumes* caller-supplied revocation state and checks freshness, as SIGNING-SPEC
§7.3 requires, but it does not issue or propagate revocations.

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT license ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
