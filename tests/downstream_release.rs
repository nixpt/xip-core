//! A downstream crate registers its own SDF/1 type: `crush.capsule.release` v1,
//! signed by the publisher's did:key. This file is an integration test, so it
//! sees only xip-core's public API, the same as a real downstream crate.
//! `docs/SDF.md` ("Register your own types", "Worked example") quotes the
//! `crush_capsule` module below.

use serde_json::json;
use xip_core::sdf::{self, Context, Object, Registry, SdfError, TypeSchema, Value};
use xip_core::XipIdentity;

/// What the downstream crate would ship as `crush-capsule::release`.
mod crush_capsule {
    use super::*;

    pub const RELEASE_V1: TypeSchema = TypeSchema::new("crush.capsule.release", 1)
        .required(&["name", "version", "repo", "tag", "rev", "caps"]);

    /// SDF/1 + this crate's type. Pass this to `sign` and `verify`.
    pub fn registry() -> Registry {
        let mut r = Registry::sdf_v1();
        r.register(RELEASE_V1).expect("valid schema");
        r
    }

    /// A release, after the signature AND the member shapes have been checked.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Release {
        pub publisher: String,
        pub name: String,
        pub version: String,
        pub repo: String,
        pub tag: String,
        pub rev: String,
        pub caps: Vec<String>,
        pub doc_id: String,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum ReleaseError {
        Sdf(SdfError),
        /// A member the closed schema allows but SDF/1 does not type-check.
        Shape(&'static str),
    }

    impl From<SdfError> for ReleaseError {
        fn from(e: SdfError) -> Self {
            ReleaseError::Sdf(e)
        }
    }

    fn string(o: &Object, k: &'static str) -> Result<String, ReleaseError> {
        match o.get(k).and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Ok(s.to_string()),
            _ => Err(ReleaseError::Shape(k)),
        }
    }

    /// What a publisher fills in; `sign_release` adds `type`, `v`, `iss` and `iat`.
    pub struct Draft<'a> {
        pub name: &'a str,
        pub version: &'a str,
        pub repo: &'a str,
        pub tag: &'a str,
        pub rev: &'a str,
        pub caps: &'a [&'a str],
    }

    /// Build and sign a release as `publisher`.
    pub fn sign_release(
        publisher: &XipIdentity,
        iat: i64,
        d: &Draft,
    ) -> Result<Vec<u8>, ReleaseError> {
        let payload = Value::from_serde(&json!({
            "type": "crush.capsule.release", "v": 1,
            "iss": publisher.did(), "iat": iat,
            "name": d.name, "version": d.version, "repo": d.repo, "tag": d.tag,
            "rev": d.rev, "caps": d.caps,
        }))
        .expect("integers and strings only");
        let Value::Object(payload) = payload else {
            unreachable!()
        };
        let doc = sdf::sign(&registry(), &payload, publisher)?;
        Ok(sdf::to_jcs(&doc)?)
    }

    /// Verify `bytes` against the publishers you trust (`anchors`), then check
    /// the shapes SDF/1 leaves to the type. The registry only names members; it
    /// does not type them.
    pub fn verify_release(
        bytes: &[u8],
        anchors: &[&str],
        now: i64,
    ) -> Result<Release, ReleaseError> {
        let mut ctx = Context::new();
        for a in anchors {
            ctx = ctx.anchor(*a);
        }
        let ok = sdf::verify(bytes, "crush.capsule.release", &registry(), &ctx, now)?;
        let p = &ok.payload;
        let rev = string(p, "rev")?;
        if rev.len() != 40
            || !rev
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ReleaseError::Shape("rev"));
        }
        let caps = p
            .get("caps")
            .and_then(Value::as_array)
            .ok_or(ReleaseError::Shape("caps"))?
            .iter()
            .map(|c| {
                c.as_str()
                    .map(str::to_string)
                    .ok_or(ReleaseError::Shape("caps"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Release {
            // `anchor` is the trust decision: the publisher key that step 9 matched.
            publisher: ok.anchor.clone(),
            name: string(p, "name")?,
            version: string(p, "version")?,
            repo: string(p, "repo")?,
            tag: string(p, "tag")?,
            rev,
            caps,
            doc_id: ok.doc_id,
        })
    }
}

use crush_capsule::*;

const IAT: i64 = 1_791_288_000;
const REV: &str = "0123456789abcdef0123456789abcdef01234567";

fn publisher() -> XipIdentity {
    XipIdentity::from_signing_key_bytes([7; 32])
}

fn signed() -> Vec<u8> {
    let draft = Draft {
        name: "hello",
        version: "1.2.0",
        repo: "https://example.org/crush/hello",
        tag: "v1.2.0",
        rev: REV,
        caps: &["fs.read:/data", "net.connect:example.org:443"],
    };
    sign_release(&publisher(), IAT, &draft).unwrap()
}

#[test]
fn publisher_signed_release_round_trips() {
    let p = publisher();
    let r = verify_release(&signed(), &[p.did()], IAT).unwrap();
    assert_eq!(r.publisher, p.did());
    assert_eq!(r.name, "hello");
    assert_eq!(r.version, "1.2.0");
    assert_eq!(r.tag, "v1.2.0");
    assert_eq!(r.rev, REV);
    assert_eq!(r.caps, ["fs.read:/data", "net.connect:example.org:443"]);
    assert!(!r.doc_id.is_empty());
}

#[test]
fn release_from_an_untrusted_publisher_is_refused() {
    let other = XipIdentity::from_signing_key_bytes([8; 32]);
    let e = verify_release(&signed(), &[other.did()], IAT).unwrap_err();
    assert!(
        matches!(e, ReleaseError::Sdf(SdfError::UntrustedSigner(_))),
        "{e:?}"
    );
    // no anchors at all verifies nothing
    assert!(matches!(
        verify_release(&signed(), &[], IAT),
        Err(ReleaseError::Sdf(SdfError::UntrustedSigner(_)))
    ));
}

#[test]
fn tampering_with_any_member_breaks_the_signature() {
    let p = publisher();
    for (from, to) in [("v1.2.0", "v1.2.1"), ("fs.read:/data", "fs.read:/")] {
        let text = String::from_utf8(signed()).unwrap();
        assert!(text.contains(from));
        let bad = text.replacen(from, to, 1).into_bytes();
        let e = verify_release(&bad, &[p.did()], IAT).unwrap_err();
        assert!(
            matches!(e, ReleaseError::Sdf(SdfError::BadSignature(_))),
            "{from}: {e:?}"
        );
    }
}

#[test]
fn the_type_is_closed_and_versioned() {
    let p = publisher();
    // an extra member is refused at sign time and at verify time
    let mut o = match Value::from_serde(&json!({
        "type": "crush.capsule.release", "v": 1, "iss": p.did(), "iat": IAT,
        "name": "x", "version": "1", "repo": "r", "tag": "t", "rev": REV, "caps": [],
        "extra": 1,
    }))
    .unwrap()
    {
        Value::Object(o) => o,
        _ => unreachable!(),
    };
    assert!(matches!(
        sdf::sign(&registry(), &o, &p),
        Err(SdfError::Schema(_))
    ));
    // ...and at verify time: a publisher whose registry allows `extra` signs it,
    // a verifier with the real schema refuses the bytes.
    let mut lax = Registry::sdf_v1();
    lax.register(
        TypeSchema::new("crush.capsule.release", 1)
            .required(&["name", "version", "repo", "tag", "rev", "caps", "extra"]),
    )
    .unwrap();
    let doc = sdf::sign(&lax, &o, &p).unwrap();
    let ctx = Context::new().anchor(p.did());
    assert!(matches!(
        sdf::verify(
            &sdf::to_jcs(&doc).unwrap(),
            "crush.capsule.release",
            &registry(),
            &ctx,
            IAT
        ),
        Err(SdfError::Schema(_))
    ));
    // a member missing
    o.remove("extra");
    o.remove("rev");
    assert!(matches!(
        sdf::sign(&registry(), &o, &p),
        Err(SdfError::Schema(_))
    ));
    // v2 is not registered: no downgrade or upgrade by accident
    o.insert("rev".into(), Value::String(REV.into()));
    o.insert("v".into(), Value::Int(2));
    assert_eq!(
        sdf::sign(&registry(), &o, &p),
        Err(SdfError::UnknownVersion)
    );
}

#[test]
fn the_plain_sdf_registry_does_not_know_the_type() {
    // A verifier that forgot to register it refuses, rather than accepting
    // an unknown type.
    let p = publisher();
    let ctx = Context::new().anchor(p.did());
    let e = sdf::verify(
        &signed(),
        "crush.capsule.release",
        &Registry::sdf_v1(),
        &ctx,
        IAT,
    )
    .unwrap_err();
    assert_eq!(e, SdfError::UnknownVersion);
}

#[test]
fn member_shapes_are_the_downstream_crates_job() {
    // SDF/1 only checks member names. A well-signed document with a wrong-shaped
    // `rev` or `caps` passes `sdf::verify`, so `verify_release` has to check them.
    let p = publisher();
    let ctx = Context::new().anchor(p.did());
    let draft = Draft {
        name: "x",
        version: "1",
        repo: "r",
        tag: "t",
        rev: "main",
        caps: &[],
    };
    let bad_rev = sign_release(&p, IAT, &draft).unwrap();
    assert!(sdf::verify(&bad_rev, "crush.capsule.release", &registry(), &ctx, IAT).is_ok());
    assert_eq!(
        verify_release(&bad_rev, &[p.did()], IAT),
        Err(ReleaseError::Shape("rev"))
    );
}

#[test]
fn the_type_name_is_part_of_what_is_signed() {
    // Relabel the signed bytes as a sibling type with the same members. The
    // expected-type check now passes, so only the signature (whose input
    // carries the type name) can refuse it.
    let p = publisher();
    let mut r = registry();
    r.register(
        TypeSchema::new("crush.capsule.revoke", 1)
            .required(&["name", "version", "repo", "tag", "rev", "caps"]),
    )
    .unwrap();
    let ctx = Context::new().anchor(p.did());
    let relabelled = String::from_utf8(signed())
        .unwrap()
        .replacen("crush.capsule.release", "crush.capsule.revoke", 1)
        .into_bytes();
    let e = sdf::verify(&relabelled, "crush.capsule.revoke", &r, &ctx, IAT).unwrap_err();
    assert!(matches!(e, SdfError::BadSignature(_)), "{e:?}");
    // and asking for the wrong type up front is a plain WrongType
    let e = sdf::verify(&signed(), "crush.capsule.revoke", &r, &ctx, IAT).unwrap_err();
    assert!(matches!(e, SdfError::WrongType { .. }), "{e:?}");
}
