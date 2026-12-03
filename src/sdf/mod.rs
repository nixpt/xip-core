//! SDF/1 — the fleet's one signed-document format.
//!
//! Normative spec: deck12 `docs/SIGNING-SPEC.md` (nixpt/deck12 @ a8290d6). This
//! module is the single implementation every signer uses (xip-core itself,
//! tantra, deck12); see `docs/SDF.md` for usage and for how a downstream crate
//! registers its own types.
//!
//! ```text
//! signing_input = "sdf/1" 0x00 <type> 0x00 <decimal v> 0x00 JCS(<object without "sigs">)
//! signature     = Ed25519.sign(key of sigs[i].by, signing_input)
//! doc_id        = "sha256:" ‖ lowercase-hex(SHA-256(signing_input))
//! ```
//!
//! Adversaries, by mechanism (SIGNING-SPEC §1): the domain tag defeats
//! cross-type replay and cross-protocol reuse; whole-payload JCS defeats
//! field-boundary shifting and round-trip drift (XIP-1); the strict parser
//! ([`json`]) defeats parser differentials; deriving the key from `by`
//! ([`verify()`]) defeats key/identity confusion (XIP-2); `verify_strict` plus
//! weak-key rejection ([`encoding`]) defeats small-order universal forgery
//! (N1); the [`registry`] defeats downgrade.
//!
//! `capability` and `envelope` sign through this module (`xip.cap` v1 and
//! `xip.envelope` v1, XIP-1; see `docs/ENCODING.md`). `name_claim` moves in #4.

pub mod encoding;
pub mod json;
pub mod registry;
pub mod verify;

pub use encoding::{did_from_key, parse_did, EncodingError};
pub use json::{parse, JsonError, Object, Value};
pub use registry::{
    Anchoring, ExtraRule, ForChain, Registry, RegistryError, SignerMode, TypeSchema,
};
pub use verify::{
    doc_id, signing_input, verify, AuthoritySet, Context, Malformed, SdfError, SigEntry,
    SigFailure, Verified,
};

use crate::identity::XipIdentity;
use ed25519_dalek::Signer;

/// Sign `doc` as `identity` and return the document with the new entry
/// appended to `sigs` (created if absent).
///
/// Refuses anything [`verify()`] would refuse for reasons the signer can know:
/// an unregistered `(type, v)`, a payload outside its closed schema, a signer
/// the type's mode does not authorise (`single`: must be `iss`; `cosigned`:
/// `iss` or a listed cosigner, the list non-empty, distinct and not naming
/// `iss`; `threshold`: never the root itself), a second
/// signature by the same key, or a result over the type's size cap. What it
/// cannot know without a [`Context`] (anchors, authority-set membership,
/// revocation, the clock) is left to the verifier.
pub fn sign(registry: &Registry, doc: &Object, identity: &XipIdentity) -> Result<Object, SdfError> {
    let mut payload = doc.clone();
    let mut sigs = if payload.contains_key("sigs") {
        verify::take_sigs(&mut payload)?
    } else {
        Vec::new()
    };
    let type_name = payload
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| SdfError::Schema("type must be a string".into()))?
        .to_string();
    let v = payload
        .get("v")
        .and_then(Value::as_i64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n >= 1)
        .ok_or_else(|| SdfError::Schema("v must be an integer >= 1".into()))?;
    let schema = registry
        .get(&type_name, v)
        .ok_or(SdfError::UnknownVersion)?;
    verify::validate_schema(schema, &payload)?;

    let me = did_from_key(identity.verifying_key());
    let iss = payload
        .get(schema.issuer)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let authorised = match schema.mode {
        SignerMode::Single => me == iss && sigs.is_empty(),
        SignerMode::Cosigned { cosigners_member } => {
            // The same list checks `verify` runs: non-empty, distinct, and
            // never naming `iss`.
            let cos = verify::cosigners(&payload, cosigners_member)?;
            if cos.contains(&iss) {
                return Err(SdfError::UnauthorisedSigner(format!(
                    "iss is listed as a cosigner of this {type_name} v{v}"
                )));
            }
            me == iss || cos.contains(&me.as_str())
        }
        SignerMode::Threshold => me != iss,
    };
    if !authorised || sigs.iter().any(|e| e.by == me) {
        return Err(SdfError::UnauthorisedSigner(format!(
            "{me} may not sign this {type_name} v{v}"
        )));
    }

    let input = signing_input(&type_name, v, &payload)?;
    let sig = identity.signing_key().sign(&input);
    sigs.push(SigEntry {
        by: me,
        sig: encoding::b64url_encode(&sig.to_bytes()),
    });
    if sigs.len() > verify::MAX_SIGS {
        return Err(SdfError::Malformed(Malformed::Sigs(
            "must hold 1-16 entries",
        )));
    }

    let mut out = payload;
    out.insert(
        "sigs".into(),
        Value::Array(
            sigs.into_iter()
                .map(|e| {
                    Value::Object(Object::from([
                        ("by".to_string(), Value::String(e.by)),
                        ("sig".to_string(), Value::String(e.sig)),
                    ]))
                })
                .collect(),
        ),
    );
    if to_jcs(&out)?.len() > schema.max_size {
        return Err(SdfError::TooLarge);
    }
    Ok(out)
}

/// The canonical stored form of a full document, `sigs` included (§4: "should
/// be stored as `JCS(full document including sigs)`").
pub fn to_jcs(doc: &Object) -> Result<Vec<u8>, SdfError> {
    json::object_to_jcs(doc).map_err(|e| SdfError::Malformed(Malformed::Json(e)))
}
