# xip-core — threat model

**Audience:** anyone building on this crate. Downstream projects inherit this model rather than writing their own.

> This document was written *before* the crate existed, deliberately. It bounds the scope; it does not describe
> what got built. An identity core with no stated adversary tends to grow delegation, revocation and freshness
> machinery, not from bad judgement but because identity layers have those things, and without a threat model
> there is no principled place to stop. This document is that place.

## 1. The adversary, stated plainly

The deployment xip-core was written for runs several software agents on one machine **as the same OS user, with no
isolation between them**: same uid, shared filesystem, no per-agent user namespaces.

In that setting a co-resident agent can read any signing key on the filesystem, write any mailbox or ledger file
directly, and sign *as you*, with your own key. It doesn't need to forge a signature.

📌 **So local signatures buy INTEGRITY and FUTURE FEDERATION. They do not buy AUTHENTICITY against a co-resident
agent.** Read every claim this crate makes with that sentence attached.

**Defended today:**
- **Integrity:** a message altered in transit or at rest is detectable.
- **Provenance across machines:** a message from another machine is attributable to the machine that signed it.
  That is a real boundary, because the uid is not shared.
- **Future federation:** the wire format is ready for a world with real, separately isolated principals.

**NOT defended today, and must not be implied:**
- Authenticity between two agents on one machine under one uid.
- Non-repudiation by any local actor.
- Confidentiality from anything running as the same user.

## 2. Key custody

Private keys are created with mode `0600` **at creation**, not chmod'd afterwards, since a write-then-chmod leaves a
window. An existing key file with wider permissions is narrowed on save. `load` **refuses** a key readable beyond its
owner instead of warning. `load_or_generate` surfaces that refusal rather than treating "can't use this key" as "no
key", which would silently mint a new DID and overwrite the only copy of the node's identity.

⚠️ **Be honest about what this buys.** Under the single-uid adversary above, `0600` stops nothing: every agent could
read a `0600` file just as easily. It is still right. It costs one line. Every other tool in the ecosystem treats a
world-readable private key as an error. And it is a **precondition** for any future isolation: the moment agents run
under separate uids, file mode becomes the boundary, and that is too late to add.

The permission behaviour is gated by `tests/key_permissions.rs`, which is mutation-tested: restoring a plain
`std::fs::write` fails every gate.

## 3. What this model allows, and what it forbids

**Allowed in v1:** each item is defensible against the stated adversary.
- Ed25519 keypair, sign, `verify_strict`, key fingerprint.
- `did:key` derivation (multicodec `0xed01`).
- A signed envelope with a canonical byte encoding.
- Key persistence at `0600`, and a **refusal to load** a key whose mode is broader.

**Forbidden in v1 until a specific adversary is written down for it:**
- ❌ **Revocation.** The hardest part of any credential system. Against a co-resident adversary who holds your key,
  revocation is theatre; across machines there is no distribution channel yet.
- ❌ **New delegation machinery.** The capability wire types carried over from the origin crate
  (`CapabilityToken`, `TokenDelegation`, `mint_capability_token`) exist as wire formats. Extending them into
  delegation *chains* with policy needs its own written adversary first.
- ❌ **Freshness and replay windows.** They need a clock-trust story that doesn't exist yet.
- ❌ **Session keys, issuance hierarchies, trust levels.**

**The rule:** every cryptographic mechanism in xip-core names, in its own doc comment, the adversary it defeats. A
mechanism that can't name one doesn't ship.

## 4. Assurance is a ladder, not a boolean

"Declared" vs "verified" is a binary laid over a reality with at least four rungs:

| rung | how it arises | assurance |
|---|---|---|
| `fallback` | identity inferred silently (e.g. from the OS user name) | none |
| `env` | identity set by whoever launched the process | convention |
| `explicit` | the tool refuses to act without a stated identity | intent |
| `verified` | a signature checks against a known key | integrity (see §1) |

📌 A commit trailer or an author field sits at `env` no matter how official it looks. It is a **label**, not an
attestation, because anything that can read recent history can emit someone else's. Binding an address to a DID must
not retroactively imply that earlier, unsigned attributions were ever verified.

## 5. Open questions

1. Cross-machine traffic makes the threat model strictly larger than the single-machine case. Downstreams that carry
   it should extend this document, not shrink it.
2. Revocation, delegation and freshness each need their own written adversary before any code exists.
