# SDF/1: the signed-document format

The normative spec for the format xip-core signs and verifies. It is an extract: sections 1 to 10 (the rules, the
signing input, the JSON profile, the verification algorithm and the golden vectors) and section 13 (how xip-core's
XIP-1 and XIP-2 map onto it). Sections 11, 12, 14 and 15 cover one consumer's own implementation and type registry
and are left out; section numbers are kept so references elsewhere still resolve. Labels such as D38, K6 or ADR-0004
name design records outside this repo.

**In one paragraph.** Every signed thing in the fleet's trust layer (deck tokens, certificates, deck/repo/entity
cards, ref-state attestations, landing records, audit checkpoints, deploy records, tombstones, pins, member certs,
grants, request proofs, and xip-core's tokens and envelopes) is a **JSON object**. A signature covers exactly these
bytes:

```
"sdf/1" 0x00 <type> 0x00 <decimal v> 0x00 JCS(<the object without its "sigs" member>)
```

`JCS` is RFC 8785, restricted to a profile with **no floating-point numbers**. Each signature is strict Ed25519
(`verify_strict`, weak keys rejected) by a `did:key` that is derived from the document, never passed in by the
caller. An unknown `(type, v)` pair is rejected, never verified best-effort. A document's id is
`sha256(signing input)`.

---

## 1. Every rule names its adversary

| Rule | Adversary it defeats | Where it holds |
|---|---|---|
| Domain tag `sdf/1\0<type>\0<v>\0` in front of every payload | **Cross-type replay:** a signature over one document type is presented as another, e.g. a cert relabelled as a token (vector N3b). **Cross-protocol reuse:** the same ed25519 key also signs git commits (D39, sshsig) and xip messages | BC: the tag is part of the signed bytes; sshsig inputs start `SSHSIG`, never `sdf/1` |
| The payload is one JCS value | **Field-boundary shifting** (XIP-1 item 2: bytes moved between `id`/`xip`, `ts`/`nonce`, `iss`/`capability` still verified) | BC: JSON strings are quoted and escaped, so no byte can cross a member boundary |
| JCS member ordering (UTF-16 code units) | **A verify that fails after a JSON round trip** (XIP-1 item 1: 49 of 50 Custom-scope tokens) and two implementations disagreeing about order (vector V4) | BC once canonicalised |
| Integers only, `|n| ≤ 2^53−1`; no floats, no `-0`, no exponent | **Number re-serialisation drift** (ryu vs ES6 printing, serde_json `arbitrary_precision`; XIP-1 item 3) | BC: an integer has exactly one JCS form |
| Duplicate member names rejected at every level | **Parser differentials:** a lax parser keeps the last `exp`, another keeps the first (vector N4) | EN: the strict parser |
| Lone surrogates, invalid UTF-8, BOM, raw control characters rejected | **Two strings that print the same but hash differently**; a JCS implementation that crashes or substitutes U+FFFD | EN: the strict parser |
| Signer key derived from `sigs[].by`, and `by` must be the document's authorised signer (`iss`, or the type's signer set) | **Key/identity confusion:** a valid signature by Mallory on a document that names Alice (vector N8; XIP-2 item 5: `verify(&key)` takes the key from the caller) | EN: the verifier, by construction of its API (no key parameter) |
| The signer must chain to a **trust anchor the caller supplies** (a pinned root, or for tokens the deck's own node DID) | **Self-certified documents:** a perfectly valid signature by a key nobody trusts (anyone can mint a did:key) | EN: §9 step 9; the anchor set is a required input, never defaulted |
| **Per-cap issuer rules:** `entity.node`, `entity.human` and `entity.admin` certs are signed by the entity root itself, never by a node acting `for` it | **A stolen or co-resident node key minting a sibling node key or a "human" key**, which would defeat revocation (D43) and every human-only rule (K12, K18) | EN: §7.2 issuer table |
| **Every root rotation reveals the pre-committed key:** the new root must hash to the current `next_root_hash` | **A thief holding the current root** rotating to a key of their own (D24's whole point) | EN: `deck12.rotate` / `deck12.recover` rules (§12) |
| A revoked key's documents count for history only if **anchored before `since`** by someone else's signature | **Backdating:** a revoked node key signs new documents with an old `iat` | EN: §7.3 |
| `verify_strict` and `is_weak()` rejection | **Weak-key universal forgery:** a `did:key` encoding a small-order point plus `R = identity, S = 0` verifies **any** message under non-strict verification (vector N1, demonstrated against ed25519-dalek 2.2.0 `verify`) | EN: the DID parser and the verify call |
| One DID grammar, exact length, canonical re-encoding check | **Identity aliasing:** several DID strings for one key (XIP-2 item 2: trailing bytes, `did:exo:`) | EN: the DID parser |
| Canonical base64url signatures, exactly 86 characters | **Signature-string malleability** that changes a stored file's hash without changing validity (vector N7) | EN: the signature decoder |
| `(type, v)` registry; closed schemas; unknown version rejected | **Downgrade and "ignore what you don't understand":** a v2 field that restricts (e.g. a new `nbf`) silently dropped by a v1 verifier (vector N6) | EN: the registry check |
| Size, depth and count caps | **Resource exhaustion** on untrusted input (XIP-2 item 3: a 200 KB DID took 8.2 s to reject) | EN: before parsing |
| Integer timestamps with checked arithmetic | **Freshness bypass by overflow** (XIP-2 item 4: `ts = i64::MIN`) | EN: the time checks |

"BC" = by construction; "EN" = enforced by a named check.

---

## 2. JCS, not length-prefixed fields: the choice and why

ADR-0004 allowed either; XIP-1 asked for one to be chosen and written down. **SDF/1 uses whole-payload JCS behind a
NUL-delimited tag.**

| | Whole-payload JCS (chosen) | Length-prefixed fields (`u32-be len ‖ bytes`, fixed order) |
|---|---|---|
| Ambiguity | none: one self-delimiting JSON value; the tag's segments cannot contain NUL | none, if every type's field order is written down and nobody gets it wrong |
| Nested data (ref maps, cert chains, bundles, grant lists, a Custom scope) | native | each nested structure still needs a canonical encoding, so XIP-1 itself falls back to JCS or BTreeMap for them |
| What is signed vs what is stored | the stored JSON, canonicalised: one schema, one encoder | a second, per-type binary layout next to the JSON that's actually stored and served |
| Adding a member | covered automatically (new `v`, §8) | a new layout per version per type |
| Other languages | RFC 8785 libraries exist for Go, JS/TS, Java, Python (used for the cross-check here), C#; under this profile (integers only) the only hard part of JCS, ES6 number printing, disappears | trivial to write, but every type's order is bespoke code, and that is exactly where xip-core's bug lived |
| Cost | a strict parser (duplicates, surrogates; ~150 lines) and a small canonicaliser (~50 lines, §11) | per-type encoders and decoders |

The deciding reason is **one format instead of two**: every one of these documents is JSON already (they are stored
as git blobs, served over HTTP, and read by agents), so signing the canonical form of the stored object needs one
canonicaliser for all types. Per-type binary layouts would be a second format whose only job is to be signed, and a
per-type field order is the kind of hand-written code that produced XIP-1.

**What the profile removes from JCS:** floating-point numbers (the ES6 shortest-round-trip printing is JCS's main
interop hazard), so numbers print as plain decimal integers. **What it keeps:** JCS's string escaping and its member
ordering by UTF-16 code units, exactly as RFC 8785 §3.2 specifies. Vector V4 exists because that ordering differs from
code-point order (and from Python's `sort_keys`) for characters above U+FFFF vs U+E000–U+FFFF.

---

## 3. Document model

A document is a JSON object:

```json
{
  "type": "deck12.cert", "v": 1,
  "iss": "did:key:z6Mk…", "iat": 1791288000,
  "…type-specific members…": "…",
  "sigs": [ { "by": "did:key:z6Mk…", "sig": "<86 chars base64url>" } ]
}
```

- **Payload** = the object minus its top-level `sigs` member. Nothing else is excluded.
- **Common members** (every type):

  | Member | Type | Meaning |
  |---|---|---|
  | `type` | string | registered type name: `^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+$`, at most 64 bytes (`deck12.ref-state`, `xip.cap`) |
  | `v` | integer ≥ 1 | the type's schema version |
  | `iss` | DID | the accountable signer (§7) |
  | `iat` | integer | issued-at, unix seconds UTC |

- **Optional common members:** `exp`, `nbf` (unix seconds); `for` (the entity root DID that `iss` acts for, §7.2);
  `chain` (an array of embedded `deck12.cert` documents, `for` → … → `iss`, §7.2). Embedded documents keep their own
  `sigs`, and those are inside the outer payload, so the outer signer commits to the chain it relied on.
- **Closed schemas.** Each `(type, v)` lists its members; any other member is an error. New members mean a new `v`.

---

## 4. The signing input

```
signing_input = "sdf/1" ‖ 0x00 ‖ UTF8(type) ‖ 0x00 ‖ ASCII(decimal(v)) ‖ 0x00 ‖ JCS(payload)
signature     = Ed25519.sign(signing key of sigs[i].by, signing_input)
doc_id        = "sha256:" ‖ lowercase-hex(SHA-256(signing_input))
```

- The verifier builds the tag from the type it **expects** (the caller says what it is verifying), checks that the
  payload's `type` and `v` members equal it, and only then canonicalises. A document offered as the wrong type fails
  before any signature check (vector N3a), and one relabelled fails the signature (N3b).
- `doc_id` excludes signatures: co-signers and witnesses sign the same id, and re-attaching a signature never changes
  what a `prev` link or a CID points at.
- **Stored and wire form.** Any JSON formatting verifies (the verifier re-canonicalises; the V2 pretty-print check in
  §10). Documents written to git or content-addressed **should** be stored as `JCS(full document including sigs)`, so a
  file hash is stable across writers.

---

## 5. The JSON profile (SDF-JSON)

Input is rejected unless all of these hold. They're checked by the parser, **before** canonicalisation.

1. UTF-8, no byte-order mark, no trailing bytes after the top-level value. The top level is an object.
2. **No duplicate member names** in any object, compared after unescaping.
3. **Numbers are integers** matching `-?(0|[1-9][0-9]*)`, with `|n| ≤ 2^53 − 1`. No fraction, no exponent, no `-0`.
4. Strings contain no raw control characters (U+0000–U+001F), and no `\u` escape of a lone surrogate (an escaped
   high surrogate must be followed by an escaped low surrogate).
5. Nesting depth ≤ 32; a document ≤ 256 KiB unless its type sets a lower cap (tokens: 4 KiB; request proofs: 2 KiB);
   `sigs` holds 1–16 entries.
6. `true`, `false`, `null`, arrays and objects as in RFC 8259.

Canonicalisation is RFC 8785 applied to the parsed value. Under rule 3, a number prints as its decimal integer.
Strings escape exactly `"`, `\`, and U+0000–U+001F (as `\b \t \n \f \r`, else `\u00xx` in lowercase hex). Everything
else, U+007F and U+2028 included, is emitted as raw UTF-8 (vector V5). Object members are sorted by the UTF-16 code
units of their names.

**Member names in deck12 schemas are ASCII** (`[a-z0-9_]`). The exceptions are maps keyed by data, such as `refs`
(ref names may be any valid git ref, so non-ASCII names occur), and those rely on JCS ordering.

---

## 6. Encodings of values

| Value | Encoding | Notes |
|---|---|---|
| Identity / key | `did:key:z` + base58btc(`0xed 0x01` ‖ 32-byte ed25519 public key) | only this form. 56 characters for ed25519; reject anything over 60 before decoding (XIP-2). Reject a wrong multicodec, wrong length, trailing bytes, a non-point, a **weak** (small-order) key, or a string that doesn't re-encode to itself. `did:exo:` is not an SDF DID |
| Signature | base64url, no padding, exactly 86 characters, canonical (the unused low bits of the last character are zero) | 64 raw bytes |
| Digest | `"sha256:"` + 64 lowercase hex | document ids, `repo_id`, bundle CIDs on the deck. GAIA's CIDv1/multihash form is a wire alias for exchange, converted at the boundary |
| Key commitment | `next_root_hash` = `"sha256:"` + hex(SHA-256(the **32 raw bytes** of the ed25519 public key)) | over the raw key, not the DID string, so there is one preimage per key; a key "reveals" a commitment when this digest of it equals the stored value |
| Git object id | 40 lowercase hex (SHA-1 repos), 64 (SHA-256 repos) | |
| Time | integer unix seconds UTC (`iat`, `exp`, `nbf`, `ts`) | durations are integer seconds (`max_age: 21600`), not ISO 8601 strings |
| Opaque bytes | base64url, no padding | nonces (`jti`, `nonce`: 16 random bytes) |
| Qualified names | `<agent>@<owner>.<box>`, `deck@<owner>.<box>` | the DECK-68 grammar; carried as strings, never parsed out of a DID |

---

## 7. Keys and who may sign

### 7.1 Signer modes (per type)

| Mode | Rule | Used by |
|---|---|---|
| `single` | `sigs` has exactly one entry and `sigs[0].by == iss` | most types |
| `cosigned` | the payload lists `cosigners` (distinct DIDs); `sigs` has exactly `iss` plus every cosigner, once each, and nobody else | `deck12.tombstone` and `deck12.publish` (node + human approvers), `deck12.rotate` (old root + new root), `deck12.introduce` (root + existing node) |
| `threshold` | `iss` is an entity root DID that does not sign; the payload names its `authority` (the `doc_id` of the admin or maintainer set), and `sigs` carries at least *k* distinct valid signatures from that set's members. `authority` must be **the newest such set the verifier holds** for that root (supplied through the verifier's context, freshness per D26); an older set is `stale-authority`, so removed admins can't sign against a superseded set | `deck12.member-cert`, `deck12.grant-policy`, `deck12.threshold-rotate` (D46), `deck12.quorum-promotion` (D27 opt-in) |

**A type has exactly one signer mode.** A different mode is a different type (`deck12.rotate` vs `deck12.recover` vs
`deck12.threshold-rotate`), never a flag inside one type.

Every `by` is parsed with §6's DID rules, every signature is checked with **`verify_strict`**, and an entry whose
signature fails makes the whole document fail. No "enough of the others were fine".

### 7.2 Acting for an entity: `for` and `chain`

An online node key signs for an offline root (D23, D43). A document that does carries:
- `for`: the root DID (what peers pin);
- `chain`: the certificates linking them. `chain[0].iss == for`, each `chain[k+1].iss == chain[k].aud`, the last
  `aud == iss`, at most 2 links. Each link is a `deck12.cert` that verifies on its own, obeys the **issuer table**
  below for its position, and has `chain[k].iat ≤ outer.iat < chain[k].exp`. The outer type says which leaf cap may
  sign it (deck documents: `entity.node`; issue events: `entity.agent` or `entity.human`; tombstone and publish
  cosigners: `entity.human`).

**Issuer table** (who may sign a cert with each cap):

| Cert cap | Issued by | Chain shape it allows |
|---|---|---|
| `entity.node` | **the entity root itself** (`iss == root`, no `for`, no `chain`) | root → node |
| `entity.human` | **the entity root itself** | root → human key |
| `entity.admin` | **the entity root itself** | root → admin key |
| `entity.agent` | the root, or a node acting `for` the root (with `chain = [root → node]`) | root → node → agent |

A node key can therefore never mint another node key or a "human" key: a cert with one of those caps that has a
`for`, or any `iss` other than the root, fails. Only agent certs may be issued online, because enrolment (ADR-0004,
"agent keys are certified by the deck at enrol") happens on the deck.

A verifier that already holds a valid cert for `iss` may skip an embedded duplicate, but never accepts a chain it
couldn't verify. Revocation (`deck12.revoke`, from the root) is checked against the verifier's revocation state:
SDF/1 defines the document, and K4 defines how revocations propagate.

### 7.3 Time

`iat ≤ now + 300 s` (clock skew), and `now < exp` where `exp` is present or required. `nbf ≤ now` where present.
Compute with checked or saturating arithmetic, so an extreme value means "invalid", never a wrap. Types used as
historical records (`ref-state` in a chain, `checkpoint`, `deploy`) are verified **at their own `iat`** when audited
later; their `exp` is a freshness bound for live readers (D26), not a validity bound for history.

**Revoked keys and backdating.** A `deck12.revoke {subject, since}` doesn't make the subject's earlier documents
invalid, but the subject picks its own `iat`, so a thief could backdate. A document signed by a revoked key is
accepted as history only if it is **anchored before `since`**: it (or a later document that chains to it by `prev`)
is named in a `deck12.checkpoint` or `deck12.witness` that the verifier already held, signed by a *different* key, with
that anchor's own `iat < since`. Otherwise it is `unanchored`: shown, never relied on. This is D43's "checkpoints
already held by peers bound the damage window", made a rule.

---

## 8. Versioning

- The pair `(type, v)` selects a closed schema in a **registry** that each implementation compiles in. An unknown type
  or an unknown version is `unknown-version`: rejected, never "verified as far as we understand it".
- A new member, a changed meaning or a changed signer mode means a new `v`. A verifier may accept several versions of
  a type during a migration window; the registry states the window.
- The framing has its own version, the `sdf/1` in the tag. A change to the tag layout, the JSON profile or the
  signature algorithm is `sdf/2`. An `sdf/1` verifier never accepts it.
- Namespaces: `deck12.*` (deck12, deck12-edge, gaia documents), `xip.*` (xip-core). A new namespace needs no change
  here, only registry entries.

---

## 9. The verification algorithm (normative)

Given wire bytes, the type the caller expects, a **context** and `now`. The context holds the **trust anchors** (the
root DIDs the caller has pinned; for a deck verifying its own tokens, its node DID), the newest authority set per root
(threshold types), and the revocation state. The context never contains a raw verifying key.

1. Size cap for the expected type (§5.5). Over → `too-large`.
2. Strict parse (§5). Any violation → `malformed`.
3. Take `sigs` out of the top-level object; it must be an array of 1–16 `{by, sig}` objects, nothing else. What
   remains is the payload.
4. `payload.type == expected` and `(type, payload.v)` is in the registry. Otherwise `wrong-type` / `unknown-version`.
5. Validate the payload against the closed schema for `(type, v)`. Otherwise `schema`.
6. `input = signing_input(expected, v, payload)`.
7. For each `sigs` entry: parse `by` (§6, weak keys rejected), decode `sig` (§6), `verify_strict(input, sig)`. Any
   failure → `bad-signature`.
8. Apply the type's signer mode (§7.1) and, if `for` is present, the chain and issuer rules (§7.2). →
   `unauthorised-signer`.
9. **Anchor:** the accountable identity (`for` if present, else `iss`; for threshold types, `iss`) is one of the
   context's trust anchors, and no key on the path is revoked (or the document is anchored before `since`, §7.3). →
   `untrusted-signer` / `revoked` / `unanchored`. **Key-transition types** anchor through what the verifier already
   pins, because their signer is by definition not yet pinned:
   - `deck12.rotate`: `iss` (the old root) is the anchor, and the cosigner's key reveals the anchor's current
     `next_root_hash`;
   - `deck12.recover`: `old` is the anchor, and `iss`'s key reveals `old`'s current `next_root_hash` (`old`'s
     signature isn't required: the case is a lost or stolen root);
   - `deck12.threshold-rotate`: `iss` is the anchor and `authority` is its newest maintainer set (§7.1);
   - `deck12.introduce`: the cosigning `node` is a pinned anchor (a node key pinned before its root existed, F7).

   A valid transition makes the caller **move the pin** (old → new root; node → its root) and advance the stored
   `next_root_hash`; a different root under the same name without one is an alert, never a silent replace (K4).
10. Time rules (§7.3). → `expired` / `not-yet-valid` / `future-iat`.
11. Return `(doc_id, payload, accountable identity, signer DIDs)`. Type-specific checks (scopes, attenuation, `seq`
    monotonicity, audit rules) run **after** this, on the returned payload only.

Implementations expose `verify(bytes, expected_type, context, now)`, **not** `verify(doc, key)`. There is no API through
which a caller can supply a key, and there is no default anchor set: an empty context verifies nothing.

The vector program in §10 implements steps 1–4 and 6–8 for single-signer types (no schema step, no chains, no
anchors); a full implementation adds steps 5, 9 and 10.

---

## 10. Golden test vectors

**How they were made.** A throwaway Rust program (never committed) using
**ed25519-dalek 2.2.0**, sha2 0.10.9, base64 0.22.1, bs58 0.5.1 and serde_json 1 (as a value tree only), with its own
SDF-JSON parser and JCS canonicaliser (§11). It signed and verified every vector. An **independent** check
(Python 3 + **rfc8785 0.1.4** (Trail of Bits) + **cryptography 50.0.2**) re-derived
every signing input from the documents after a round trip through Python's `json`, and compared the input and doc id
byte for byte. It then verified each signature and **re-signed** with the same seeds, and the signatures matched
(ed25519 is deterministic). The Python run also confirmed the V4 trap: Python's own `sort_keys` output differs from
JCS on that payload.

**Keys** (secret seeds are RFC 8032 §7.1 test keys, so anyone can regenerate):

| Name | RFC 8032 seed | DID |
|---|---|---|
| A (node key, `deck@nixpt.main`) | TEST 1 `9d61b19d…7f60` | `did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw` |
| B (owner root, `nixpt`) | TEST 2 `4ccd089b…a6fb` | `did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT` |
| C (agent, `krishna@nixpt.main`) | TEST 3 `c5aa8df4…58f7` | `did:key:z6MkwSD8dBdqcXQzKJZQFPy2hh2izzxskndKCjdmC2dBpfME` |

`iat` = 1791288000 (2026-10-06T12:00:00Z). `repo_id` in the examples = `sha256:` of the ASCII bytes
`example repo genesis` (a stand-in; real repo ids are genesis document ids, K10).

### V1: a deck token (`deck12.token` v1), node A → agent C

Payload (JCS):

```
{"aud":"did:key:z6MkwSD8dBdqcXQzKJZQFPy2hh2izzxskndKCjdmC2dBpfME","delegable":false,"depth":0,"exp":1791892800,"grant":"sha256:6a5c25d3a545a1bcdb960313cab6687c26f034012a0062b3be578c6676e63479","grants":[{"cap":"repo.read","scope":"rid:sha256:c2a86644f2c204d050d40d2605c898f5f4c99b571083b04c3212f93e9f48642f"},{"cap":"fork.push","scope":"rid:sha256:c2a86644f2c204d050d40d2605c898f5f4c99b571083b04c3212f93e9f48642f/fork:krishna@nixpt.main"},{"cap":"pr.open","scope":"rid:sha256:c2a86644f2c204d050d40d2605c898f5f4c99b571083b04c3212f93e9f48642f"}],"iat":1791288000,"iss":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","jti":"AAECAwQFBgcICQoLDA0ODw","name":"krishna@nixpt.main","pop":"required","role":"agent","type":"deck12.token","v":1}
```

Signing input (hex):

```
7364662f31006465636b31322e746f6b656e0031007b22617564223a226469643a6b65793a7a364d6b77534438644264716358517a4b4a5a5146507932686832697a7a78736b6e644b436a646d4332644270664d45222c2264656c656761626c65223a66616c73652c226465707468223a302c22657870223a313739313839323830302c226772616e74223a227368613235363a36613563323564336135343561316263646239363033313363616236363837633236663033343031326130303632623362653537386336363736653633343739222c226772616e7473223a5b7b22636170223a227265706f2e72656164222c2273636f7065223a227269643a7368613235363a63326138363634346632633230346430353064343064323630356338393866356634633939623537313038336230346333323132663933653966343836343266227d2c7b22636170223a22666f726b2e70757368222c2273636f7065223a227269643a7368613235363a633261383636343466326332303464303530643430643236303563383938663566346339396235373130383362303463333231326639336539663438363432662f666f726b3a6b726973686e61406e697870742e6d61696e227d2c7b22636170223a2270722e6f70656e222c2273636f7065223a227269643a7368613235363a63326138363634346632633230346430353064343064323630356338393866356634633939623537313038336230346333323132663933653966343836343266227d5d2c22696174223a313739313238383030302c22697373223a226469643a6b65793a7a364d6b74777570646d4c58565671547a43773469343672347547796f734758526e5233586a4e345a71376f4d4d7377222c226a7469223a2241414543417751464267634943516f4c4441304f4477222c226e616d65223a226b726973686e61406e697870742e6d61696e222c22706f70223a227265717569726564222c22726f6c65223a226167656e74222c2274797065223a226465636b31322e746f6b656e222c2276223a317d
```

- doc_id: `sha256:bf4dba35426b1b28776ac88083ee9c67c33a4af12c15cdc1df0e6b6116b1a43f`
- sigs: `[{"by":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","sig":"lFJh2ak9FuvN00ix97wJMXFA585eINFYB46H1vjyETxC2ekXhECSpPLCi66o754OYDieVif4hFw9QG-KxCQfCA"}]`

### V2: a ref-state attestation and landing record (`deck12.ref-state` v1), node A acting for root B, cert chain embedded

Payload (JCS):

```
{"cause":{"by":"did:key:z6MkwSD8dBdqcXQzKJZQFPy2hh2izzxskndKCjdmC2dBpfME","commits":["4b825dc642cb6eb9a060e54bf8d69288fbee4904"],"event":5521,"fork":"krishna@nixpt.main","kind":"land","new":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","old":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","pr":30,"verdict":"green"},"chain":[{"aud":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","cap":"entity.node","exp":1806840000,"iat":1791288000,"iss":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","name":"deck@nixpt.main","role":"deck","sigs":[{"by":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","sig":"ru9SOmya95Fhv4qZGvS23JejA4lP70S0dilmVT6ry40WNeksj6a-xhq8zEV1INwWloAsadabe9JuvCXC8Iq9CA"}],"type":"deck12.cert","v":1}],"epoch":1,"exp":1791309600,"for":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","graveyard":{"count":214,"digest":"sha256:fd5148a067bb11deb43d1761a6952715057a980b773c463dd180f161b28130ba","scheme":2},"iat":1791288000,"iss":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","notes":{"refs/notes/deck-checks":"c41fd6f6d2fb7b0b0b4e1c1d0a0a8d5b7a3e2f10"},"prev":"sha256:ca2c6f7ceba1f158a1357c26d3b150b11c58fa4906b01433072f72a1c741bedf","refs":{"refs/heads/main":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","refs/tags/v0.1.0":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"},"refs_sha256":{"refs/heads/main":"6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321","refs/tags/v0.1.0":"473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"},"repo_id":"sha256:c2a86644f2c204d050d40d2605c898f5f4c99b571083b04c3212f93e9f48642f","seq":1313,"tombstones":[],"type":"deck12.ref-state","v":1}
```

<details><summary>Signing input (hex), 3,362 hex chars</summary>

```
7364662f31006465636b31322e7265662d73746174650031007b226361757365223a7b226279223a226469643a6b65793a7a364d6b77534438644264716358517a4b4a5a5146507932686832697a7a78736b6e644b436a646d4332644270664d45222c22636f6d6d697473223a5b2234623832356463363432636236656239613036306535346266386436393238386662656534393034225d2c226576656e74223a353532312c22666f726b223a226b726973686e61406e697870742e6d61696e222c226b696e64223a226c616e64222c226e6577223a2234623832356463363432636236656239613036306535346266386436393238386662656534393034222c226f6c64223a2265363964653239626232643164363433346238623239616537373561643863326534386335333931222c227072223a33302c2276657264696374223a22677265656e227d2c22636861696e223a5b7b22617564223a226469643a6b65793a7a364d6b74777570646d4c58565671547a43773469343672347547796f734758526e5233586a4e345a71376f4d4d7377222c22636170223a22656e746974792e6e6f6465222c22657870223a313830363834303030302c22696174223a313739313238383030302c22697373223a226469643a6b65793a7a364d6b69614d626858484e4134654a5643436a3864627a4b7a546759444b663663724b674856486964314631574354222c226e616d65223a226465636b406e697870742e6d61696e222c22726f6c65223a226465636b222c2273696773223a5b7b226279223a226469643a6b65793a7a364d6b69614d626858484e4134654a5643436a3864627a4b7a546759444b663663724b674856486964314631574354222c22736967223a22727539534f6d7961393546687634715a47765332334a656a41346c503730533064696c6d56543672793430574e656b736a36612d786871387a455631494e77576c6f41736164616265394a7576435843384971394341227d5d2c2274797065223a226465636b31322e63657274222c2276223a317d5d2c2265706f6368223a312c22657870223a313739313330393630302c22666f72223a226469643a6b65793a7a364d6b69614d626858484e4134654a5643436a3864627a4b7a546759444b663663724b674856486964314631574354222c22677261766579617264223a7b22636f756e74223a3231342c22646967657374223a227368613235363a66643531343861303637626231316465623433643137363161363935323731353035376139383062373733633436336464313830663136316232383133306261222c22736368656d65223a327d2c22696174223a313739313238383030302c22697373223a226469643a6b65793a7a364d6b74777570646d4c58565671547a43773469343672347547796f734758526e5233586a4e345a71376f4d4d7377222c226e6f746573223a7b22726566732f6e6f7465732f6465636b2d636865636b73223a2263343166643666366432666237623062306234653163316430613061386435623761336532663130227d2c2270726576223a227368613235363a63613263366637636562613166313538613133353763323664336231353062313163353866613439303662303134333330373266373261316337343162656466222c2272656673223a7b22726566732f68656164732f6d61696e223a2234623832356463363432636236656239613036306535346266386436393238386662656534393034222c22726566732f746167732f76302e312e30223a2265363964653239626232643164363433346238623239616537373561643863326534386335333931227d2c22726566735f736861323536223a7b22726566732f68656164732f6d61696e223a2236656631396234313232356335333639663163313034643435643864383565666139623035376235336231346234623962393339646437346465636335333231222c22726566732f746167732f76302e312e30223a2234373361306634633362653861393336383161323637653362316539613764636461313138353433366665313431663737343931323061333033373231383133227d2c227265706f5f6964223a227368613235363a63326138363634346632633230346430353064343064323630356338393866356634633939623537313038336230346333323132663933653966343836343266222c22736571223a313331332c22746f6d6273746f6e6573223a5b5d2c2274797065223a226465636b31322e7265662d7374617465222c2276223a317d
```

</details>

- doc_id: `sha256:f77faed91d64d074363e15e8dc45993c70502df8135e28efdbba2be048423190`
- sigs: `[{"by":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","sig":"XardAjoOhpchL2IYesxtthcDew9QwCAdZkLBDdZUrYu0Aavfa0ZGJxeGWdKgab-7Fo-U7i8GupSX2s-w8VjtDA"}]`
- The same document pretty-printed with serde_json's member order also verified to this doc_id: the formatting isn't
  signed, the canonical form is.

### V3: a node certificate (`deck12.cert` v1), root B certifies node A as `deck@nixpt.main`

Payload (JCS):

```
{"aud":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","cap":"entity.node","exp":1806840000,"iat":1791288000,"iss":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","name":"deck@nixpt.main","role":"deck","type":"deck12.cert","v":1}
```

Signing input (hex):

```
7364662f31006465636b31322e636572740031007b22617564223a226469643a6b65793a7a364d6b74777570646d4c58565671547a43773469343672347547796f734758526e5233586a4e345a71376f4d4d7377222c22636170223a22656e746974792e6e6f6465222c22657870223a313830363834303030302c22696174223a313739313238383030302c22697373223a226469643a6b65793a7a364d6b69614d626858484e4134654a5643436a3864627a4b7a546759444b663663724b674856486964314631574354222c226e616d65223a226465636b406e697870742e6d61696e222c22726f6c65223a226465636b222c2274797065223a226465636b31322e63657274222c2276223a317d
```

- doc_id: `sha256:f9334d9c1023a30d608aaf23445d1a8733e8da946605ce4bde3ef48f97b43e42`
- sigs: `[{"by":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","sig":"ru9SOmya95Fhv4qZGvS23JejA4lP70S0dilmVT6ry40WNeksj6a-xhq8zEV1INwWloAsadabe9JuvCXC8Iq9CA"}]`

### V4: the member-ordering trap (`deck12.ref-state` v1, heartbeat)

Ref names `é`-, `ﬁ` (U+FB01) and `😀` (U+1F600, UTF-16 `D83D DE00`) make UTF-16 order (`…/😀` before `…/ﬁx`)
differ from code-point and UTF-8 byte order (`…/ﬁx` before `…/😀`).

```
{"cause":{"kind":"heartbeat"},"epoch":1,"exp":1791309600,"graveyard":{"count":0,"digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","scheme":2},"iat":1791288000,"iss":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","notes":{},"prev":null,"refs":{"refs/heads/main":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","refs/heads/été":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","refs/heads/😀":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","refs/heads/ﬁx":"4b825dc642cb6eb9a060e54bf8d69288fbee4904"},"refs_sha256":{},"repo_id":"sha256:c2a86644f2c204d050d40d2605c898f5f4c99b571083b04c3212f93e9f48642f","seq":1,"tombstones":[],"type":"deck12.ref-state","v":1}
```

Signing input (hex):

```
7364662f31006465636b31322e7265662d73746174650031007b226361757365223a7b226b696e64223a22686561727462656174227d2c2265706f6368223a312c22657870223a313739313330393630302c22677261766579617264223a7b22636f756e74223a302c22646967657374223a227368613235363a65336230633434323938666331633134396166626634633839393666623932343237616534316534363439623933346361343935393931623738353262383535222c22736368656d65223a327d2c22696174223a313739313238383030302c22697373223a226469643a6b65793a7a364d6b74777570646d4c58565671547a43773469343672347547796f734758526e5233586a4e345a71376f4d4d7377222c226e6f746573223a7b7d2c2270726576223a6e756c6c2c2272656673223a7b22726566732f68656164732f6d61696e223a2234623832356463363432636236656239613036306535346266386436393238386662656534393034222c22726566732f68656164732fc3a974c3a9223a2234623832356463363432636236656239613036306535346266386436393238386662656534393034222c22726566732f68656164732ff09f9880223a2234623832356463363432636236656239613036306535346266386436393238386662656534393034222c22726566732f68656164732fefac8178223a2234623832356463363432636236656239613036306535346266386436393238386662656534393034227d2c22726566735f736861323536223a7b7d2c227265706f5f6964223a227368613235363a63326138363634346632633230346430353064343064323630356338393866356634633939623537313038336230346333323132663933653966343836343266222c22736571223a312c22746f6d6273746f6e6573223a5b5d2c2274797065223a226465636b31322e7265662d7374617465222c2276223a317d
```

- doc_id: `sha256:d5f582c4b151cea9f937e9763b9054f7c7508795cbcde2b261991fb5d62500d9`
- sigs: `[{"by":"did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw","sig":"m1CYi7SAu-f8aWEK1pqorkyb3bEHvhKyyjPjYjJ_QpHQzEb9OYstM0iGecd3NbvvTuRX6rGy0qBkZ393BQGIBA"}]`

### V5: the escaping trap (`deck12.pin` v1), root B

`reason` holds `"`, `\`, LF, TAB, U+001F (escaped `\u001f`), and U+007F and U+2028 (both raw: hex `7f` and `e280a8`).

```
{"iat":1791288000,"iss":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","reason":"keep \"tinyparse\" \\ forever\n\t\u001f /end","target":{"repo_id":"sha256:c2a86644f2c204d050d40d2605c898f5f4c99b571083b04c3212f93e9f48642f"},"type":"deck12.pin","until":null,"v":1}
```

(The two raw characters between `\u001f` and `/end` are U+007F and U+2028, and may not render.)

Signing input (hex):

```
7364662f31006465636b31322e70696e0031007b22696174223a313739313238383030302c22697373223a226469643a6b65793a7a364d6b69614d626858484e4134654a5643436a3864627a4b7a546759444b663663724b674856486964314631574354222c22726561736f6e223a226b656570205c2274696e7970617273655c22205c5c20666f72657665725c6e5c745c75303031667fe280a82f656e64222c22746172676574223a7b227265706f5f6964223a227368613235363a63326138363634346632633230346430353064343064323630356338393866356634633939623537313038336230346333323132663933653966343836343266227d2c2274797065223a226465636b31322e70696e222c22756e74696c223a6e756c6c2c2276223a317d
```

- doc_id: `sha256:8251edf5cd13305cd21c99bef625826da9329fa4d237b603e98261af13bd2ebf`
- sigs: `[{"by":"did:key:z6MkiaMbhXHNA4eJVCCj8dbzKzTgYDKf6crKgHVHid1F1WCT","sig":"T0Ap9lgoQPb120H2ZJdjya1J76zOppTP8wdMicV_VHq-nEOx8_ORdDlhw3CN1Pg7Kkj9exnBpHzbODuzneQ2AA"}]`

### Negative vectors (each must be rejected; all were, with the error shown)

| # | Input | Adversary | Result |
|---|---|---|---|
| N1 | V1 with `iss` = the **identity-point** did:key `did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj`, grants widened to `steward.admin` on `rid:*`, and `sig` = R = identity, S = 0 (`AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`) | weak-key universal forgery | rejected: `weak (small-order) key`. **Evidence that the adversary is real:** ed25519-dalek 2.2.0 non-strict `verify` **accepted** this signature (`is_weak=true`, `verify` = Ok, `verify_strict` = Err) |
| N2 | V1 with `exp` + 1 | tampering | `bad-signature` |
| N3a | V3 offered where a `deck12.token` is expected | type confusion | `wrong-type` |
| N3b | V3 with `type` rewritten to `deck12.token` | cross-type replay | the vector program reported `bad-signature`: the tag changed, so the signature no longer covers the input. A full verifier rejects one step earlier, at step 5 (`schema`: a cert's members aren't a token's). Either way it's rejected, and the signature check alone is enough |
| N4 | V1 wire with a second `"exp"` (ten years) before the real one | parser differential | `malformed: duplicate member "exp"` |
| N5 | V1 wire with `"iat":1791288000.0` | number drift | `malformed: floats are forbidden` |
| N6 | V1 with `v` = 2 | downgrade / unknown schema | `unknown-version` |
| N7 | V1 with the last signature character's unused bits flipped | signature-string malleability | `malformed signature` (base64url decoders reject non-canonical trailing bits; the explicit re-encode check catches decoders that don't) |
| N8 | V1's payload signed by C instead of A | key/identity confusion | `unauthorised-signer` |
| N9 | V1 wire with `"name":"krishna\ud800@nixpt.main"` | lone surrogate | `malformed` |

A conforming implementation must reproduce V1–V5 byte for byte and reject N1–N9. These belong in every
implementation's test suite (deck12-auth, deck12-edge, xip-core).

---

## 13. How xip-core's XIP-1 and XIP-2 map onto SDF/1

The aim is that xip-core can adopt this spec **unchanged**: its documents become SDF types in the `xip.*` namespace,
and the same verifier and vectors serve both crates.

### XIP-1 (canonical signed encoding), item by item

| XIP-1 asks | SDF/1 answer |
|---|---|
| A domain tag `xip-cap:v1\0` / `xip-envelope:v1\0` | `sdf/1\0xip.cap\01\0` and `sdf/1\0xip.envelope\01\0`. The family tag replaces per-crate tags, so deck12's and xip-core's documents can never collide either |
| `u32-be length ‖ bytes` per field, in a fixed order | not needed: the token is one JCS value, which is self-delimiting, and the tag's segments can't contain NUL. §2 explains why this is the one format rather than a second binary layout |
| Structured sub-values (`invocation`, `body`, `metadata`, `Custom` scope) as JCS, or BTreeMap | JCS throughout. `HashMap` order stops mattering, because canonicalisation sorts at sign and at verify time. This fixes the 50/50 and 46/50 round-trip failures by construction |
| Timestamps as integers | `iat`, `exp`, `nbf`, `ts`: integer unix seconds |
| Reject an unsupported `xip` version | the registry rejects an unknown `(type, v)`. The `xip: "1.0"` string member is dropped in favour of `v` |
| `docs/ENCODING.md` with golden vectors | point at this spec and its vectors V1–V5 / N1–N9, and add `xip.cap` and `xip.envelope` vectors computed the same way |
| Survive `serde_json/preserve_order` (and `arbitrary_precision`) | canonicalisation is over parsed values with sorted members, and integers are read through `as_i64`, so neither feature can change the bytes (§11) |
| Floats in `body: Value` | **forbidden in signed payloads.** An envelope signs `body_sha256` (`sha256:` of the raw body bytes) and the body travels as bytes next to it. Arbitrary application payloads, floats and binary included, then need no canonicalisation at all |
| Migration | `deck1_` → `deck2_` deck tokens: dual-read for one maximum token lifetime, then re-issue (K1). squadmail envelopes: verify the old format **and** SDF for one release, logging legacy |

Proposed `xip.cap` v1 members: `aud`, `cap` (one capability), `scope` (a single string; Path/Network/Custom variants
are out per XIP-3), `exp`, `nbf`?, `jti`, `meta` (an object with string values only). Proposed `xip.envelope` v1
members: `from` (the issuer member for this type: an envelope carries `from` **instead of** `iss`, never both, and the single signer mode checks `by` = `from`; decided by the captain 2026-11-03, nixpt/xip-core#5/#6), `to`, `id`, `invocation`, `body_sha256`, `token` (an embedded `xip.cap` document)?,
`nonce`, `ts`. Delegation (XIP-3) isn't an `xip.cap` field. If it comes back, it is a chain of grant links, the shape
K2 proposes as `deck12.grant`.

### XIP-2 (strict verification, untrusted input), item by item

| XIP-2 asks | SDF/1 answer |
|---|---|
| `verify_strict` at every site; reject `is_weak()` keys | §7.1 and §6, normative; vector N1 is the regression test (and the proof that non-strict `verify` accepts the forgery) |
| One DID parser: exact length, no trailing bytes; decide on `did:exo:` | §6: `did:key:z` + ed25519 only, re-encode check. `did:exo:` is not an SDF DID: if xip-core keeps it, it translates at its own API edge and never inside a signed document |
| Length caps before base58 decode (DID ≤ 60, signature ≤ 90) | DID ≤ 60 characters (ed25519 did:keys are 56). Signatures are base64url, exactly 86 characters, so there's no base58 for signatures at all. Document size caps (§5.5) |
| `is_expired` overflow | integer seconds with checked/saturating comparison (§7.3) |
| Bind the claimed sender/issuer to the signing key (`verify_from_did`, `verify_issuer`) | §9: the verifier API takes trust anchors, never a key. `by` is parsed from the document and must equal `iss` (or belong to the type's signer set); minting checks the signing key against `iss`. Vector N8 |

### XIP-3 and XIP-4

- **XIP-3:** SDF doesn't need `TokenDelegation`, Path/Network scopes or the post-sign mutators. A signed SDF document
  can't be mutated without failing verification, by construction. Removing them, as XIP-3 recommends, costs deck12
  nothing: deck12 uses only `CapabilityScope::Resource` (`crates/deck12-auth/src/token.rs`).
- **XIP-4:** `xip.name-claim` **v2** signs `created_at` / `expires_at` as integers, and the newline-joined fields go
  away with JCS. That is XIP-4 option (a) expressed in SDF. okd's `openko-name-claim:v1` stays readable for its
  migration window.

---

