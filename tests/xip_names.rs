//! `xip.name` v1: owner-first names on SDF/1. Names in these tests
//! are neutral (`acme`, `acme.builder`), keys are fixed seeds.

use xip_core::name_claim::{
    display, name_dht_key, parent_of, parse_display, sign_name, validate_name, verify_name_chain,
    Kind, NameError, NamePolicy, NameSpec, ResolvedName,
};
use xip_core::sdf::{self, SdfError};
use xip_core::XipIdentity;

const T0: i64 = 1_800_000_000;
const NOW: i64 = T0 + 100;
const DAY: i64 = 86_400;
const FED: &str = "fed-test";

fn id(n: u8) -> XipIdentity {
    XipIdentity::from_signing_key_bytes([n; 32])
}
struct W {
    notary: XipIdentity,
    acme: XipIdentity,
    builder: XipIdentity,
    other: XipIdentity,
}
fn w() -> W {
    W {
        notary: id(1),
        acme: id(2),
        builder: id(3),
        other: id(4),
    }
}

fn spec(name: &str, sub: &XipIdentity, kind: Kind) -> NameSpec {
    NameSpec {
        name: name.into(),
        sub: sub.did().into(),
        kind,
        fed: FED.into(),
        iat: T0,
        exp: T0 + DAY,
    }
}

/// `acme` (org, notary-issued) and `acme.builder` (agent, issued by acme's key).
fn pair(w: &W) -> (Vec<u8>, Vec<u8>) {
    let top = sign_name(&spec("acme", &w.acme, Kind::Org), &w.notary).unwrap();
    let sub = sign_name(&spec("acme.builder", &w.builder, Kind::Agent), &w.acme).unwrap();
    (sub, top)
}

fn verify(chain: &[&[u8]], w: &W) -> Result<ResolvedName, NameError> {
    let regs = [w.notary.did()];
    verify_name_chain(
        chain,
        &NamePolicy {
            federation: FED,
            registrars: &regs,
            revoked: &[],
        },
        NOW,
    )
}

// ---- grammar and direction ------------------------------------------------------

#[test]
fn names_are_owner_first() {
    assert_eq!(parent_of("acme.builder"), Some("acme"));
    assert_eq!(parent_of("acme.builder.ci"), Some("acme.builder"));
    assert_eq!(parent_of("acme"), None);
}

#[test]
fn grammar() {
    for ok in [
        "a",
        "acme",
        "acme.builder",
        "a-b.c-d",
        "0day",
        "a.b.c.d",
        &"a".repeat(32),
    ] {
        assert!(validate_name(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        ".a",
        "a.",
        "a..b",
        "-a",
        "a_b",
        "A",
        "a b",
        "a@b",
        "@a",
        "a.b.c.d.e",
        &"a".repeat(33),
        "é",
    ] {
        assert!(
            matches!(validate_name(bad), Err(NameError::Grammar(_))),
            "{bad:?}"
        );
    }
    // 4 labels of 32 is 131 characters: over the 128 cap
    let long = vec!["a".repeat(32); 4].join(".");
    assert!(validate_name(&long).is_err());
}

#[test]
fn at_is_a_display_prefix_only() {
    assert_eq!(display("acme.builder"), "@acme.builder");
    assert_eq!(parse_display("@acme.builder").unwrap(), "acme.builder");
    assert_eq!(parse_display("acme.builder").unwrap(), "acme.builder"); // same name
    assert!(parse_display("@@acme").is_err());
    assert!(parse_display("acme@builder").is_err()); // never a separator
    assert!(validate_name("@acme").is_err()); // not on the wire
}

// ---- a chain ---------------------------------------------------------------------------

#[test]
fn a_two_level_chain_resolves() {
    let w = w();
    let (sub, top) = pair(&w);
    let r = verify(&[&sub, &top], &w).unwrap();
    assert_eq!(r.name, "acme.builder");
    assert_eq!(r.sub, w.builder.did());
    assert_eq!(r.kind, Kind::Agent);
    assert_eq!(r.fed, FED);
    assert_eq!(r.valid_until, T0 + DAY);
    assert_eq!(r.chain.len(), 2);
    assert_eq!(r.chain[0].0, "acme"); // top-level first
                                      // a top-level name alone resolves too
    let alone = verify(&[&top], &w).unwrap();
    assert_eq!((alone.name.as_str(), alone.kind), ("acme", Kind::Org));
}

#[test]
fn only_the_parents_key_can_issue_a_sub_name() {
    let w = w();
    let (_, top) = pair(&w);
    // someone else signs acme.builder
    let forged = sign_name(&spec("acme.builder", &w.builder, Kind::Agent), &w.other).unwrap();
    assert!(
        matches!(verify(&[&forged, &top], &w), Err(NameError::Chain(m)) if m.contains("parent's key"))
    );
    // the agent signing its own name under acme is not the parent either
    let selfish = sign_name(&spec("acme.builder", &w.builder, Kind::Agent), &w.builder).unwrap();
    assert!(verify(&[&selfish, &top], &w).is_err());
}

#[test]
fn only_a_pinned_registrar_issues_a_top_level_name() {
    let w = w();
    let (sub, top) = pair(&w);
    let rogue = sign_name(&spec("acme", &w.acme, Kind::Org), &w.other).unwrap();
    assert!(matches!(
        verify(&[&sub, &rogue], &w),
        Err(NameError::UntrustedRegistrar(_))
    ));
    // a name that signs itself is a rogue registrar
    let own = sign_name(&spec("acme", &w.acme, Kind::Org), &w.acme).unwrap();
    assert!(matches!(
        verify(&[&own], &w),
        Err(NameError::UntrustedRegistrar(_))
    ));
    // no pinned registrar at all
    let none = verify_name_chain(
        &[&sub, &top],
        &NamePolicy {
            federation: FED,
            registrars: &[],
            revoked: &[],
        },
        NOW,
    );
    assert!(matches!(none, Err(NameError::UntrustedRegistrar(_))));
}

#[test]
fn chain_shape_is_checked() {
    let w = w();
    let (sub, top) = pair(&w);
    assert!(matches!(verify(&[], &w), Err(NameError::Chain(_))));
    // truncated: the sub-name alone
    assert!(matches!(verify(&[&sub], &w), Err(NameError::Chain(m)) if m.contains("truncated")));
    // wrong order
    assert!(verify(&[&top, &sub], &w).is_err());
    // the chain continues past the top-level name
    assert!(matches!(verify(&[&top, &top], &w), Err(NameError::Chain(m)) if m.contains("past")));
    // the next certificate is some other name
    let other_top = sign_name(&spec("globex", &w.acme, Kind::Org), &w.notary).unwrap();
    assert!(
        matches!(verify(&[&sub, &other_top], &w), Err(NameError::Chain(m)) if m.contains("parent"))
    );
    // more than four certificates
    let five: Vec<&[u8]> = vec![&sub[..]; 5];
    assert!(matches!(verify(&five, &w), Err(NameError::Chain(m)) if m.contains("longer than 4")));
}

#[test]
fn a_three_level_chain_resolves() {
    let w = w();
    let ci = id(7);
    let (sub, top) = pair(&w);
    let leaf = sign_name(&spec("acme.builder.ci", &ci, Kind::Machine), &w.builder).unwrap();
    let r = verify(&[&leaf, &sub, &top], &w).unwrap();
    assert_eq!(r.name, "acme.builder.ci");
    assert_eq!(r.kind, Kind::Machine);
    assert_eq!(r.chain.len(), 3);
}

#[test]
fn certificates_are_bound_to_one_federation() {
    let w = w();
    let (sub, top) = pair(&w);
    let regs = [w.notary.did()];
    let other = NamePolicy {
        federation: "fed-other",
        registrars: &regs,
        revoked: &[],
    };
    assert!(matches!(
        verify_name_chain(&[&sub, &top], &other, NOW),
        Err(NameError::Chain(m)) if m.contains("federation")
    ));
}

// ---- kinds ------------------------------------------------------------------------------

#[test]
fn kinds_fit_the_level() {
    let w = w();
    assert!(matches!(
        sign_name(&spec("acme", &w.acme, Kind::Agent), &w.notary),
        Err(NameError::Chain(_))
    ));
    assert!(matches!(
        sign_name(&spec("acme.builder", &w.builder, Kind::Human), &w.acme),
        Err(NameError::Chain(_))
    ));
    // a verifier refuses it even if a signer skipped the check (raw SDF signing)
    let mut o = sdf::Object::new();
    for (k, v) in [
        ("type", "xip.name"),
        ("iss", w.notary.did()),
        ("name", "acme"),
        ("sub", w.acme.did()),
        ("kind", "agent"),
        ("fed", FED),
    ] {
        o.insert(k.into(), sdf::Value::String(v.into()));
    }
    o.insert("v".into(), sdf::Value::Int(1));
    o.insert("iat".into(), sdf::Value::Int(T0));
    o.insert("exp".into(), sdf::Value::Int(T0 + DAY));
    let raw =
        sdf::to_jcs(&sdf::sign(&xip_core::name_claim::registry(), &o, &w.notary).unwrap()).unwrap();
    assert!(
        matches!(verify(&[&raw], &w), Err(NameError::Chain(m)) if m.contains("top-level names are"))
    );
    // and an unknown kind is a malformed member
    let bad = String::from_utf8(raw)
        .unwrap()
        .replace("\"agent\"", "\"robot\"");
    assert!(verify(&[bad.as_bytes()], &w).is_err());
}

// ---- expiry (XIP-4) ------------------------------------------------------------------

#[test]
fn expiry_is_enforced() {
    let w = w();
    let (sub, top) = pair(&w);
    let regs = [w.notary.did()];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &[],
    };
    assert!(verify_name_chain(&[&sub, &top], &pol, T0 + DAY - 1).is_ok());
    assert_eq!(
        verify_name_chain(&[&sub, &top], &pol, T0 + DAY).unwrap_err(),
        NameError::Sdf(SdfError::Expired)
    );
    // a lapsed parent ends its children even if the child's own exp is later
    let short_top = sign_name(
        &NameSpec {
            exp: T0 + 200,
            ..spec("acme", &w.acme, Kind::Org)
        },
        &w.notary,
    )
    .unwrap();
    assert!(verify_name_chain(&[&sub, &short_top], &pol, T0 + 150).is_ok());
    assert_eq!(
        verify_name_chain(&[&sub, &short_top], &pol, T0 + 250).unwrap_err(),
        NameError::Sdf(SdfError::Expired)
    );
    // valid_until is the earliest expiry on the chain
    assert_eq!(
        verify_name_chain(&[&sub, &short_top], &pol, T0 + 150)
            .unwrap()
            .valid_until,
        T0 + 200
    );
    // a certificate with exp not after iat cannot be signed
    assert!(sign_name(
        &NameSpec {
            exp: T0,
            ..spec("acme", &w.acme, Kind::Org)
        },
        &w.notary
    )
    .is_err());
}

#[test]
fn a_relayed_certificate_cannot_have_its_expiry_changed() {
    // XIP-4: the old encoding did not sign expires_at. Here exp is signed.
    let w = w();
    let (sub, top) = pair(&w);
    let text = String::from_utf8(sub).unwrap();
    let longer = text.replacen(
        &format!("\"exp\":{}", T0 + DAY),
        &format!("\"exp\":{}", T0 + 10 * DAY),
        1,
    );
    assert_ne!(longer, text);
    assert!(matches!(
        verify(&[longer.as_bytes(), &top], &w),
        Err(NameError::Sdf(SdfError::BadSignature(_)))
    ));
}

// ---- revocation ------------------------------------------------------------------------

#[test]
fn a_revoked_issuer_key_is_refused() {
    let w = w();
    let (sub, top) = pair(&w);
    let regs = [w.notary.did()];
    // acme's key is revoked from before the sub-name was issued
    let revoked = [(w.acme.did(), T0 - 1)];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &revoked,
    };
    assert!(matches!(
        verify_name_chain(&[&sub, &top], &pol, NOW),
        Err(NameError::Sdf(SdfError::Revoked(_)))
    ));
    // revoked from AFTER issuance: still refused, because nothing anchors it (fail closed)
    let later = [(w.acme.did(), T0 + 50)];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &later,
    };
    assert!(matches!(
        verify_name_chain(&[&sub, &top], &pol, NOW),
        Err(NameError::Sdf(SdfError::Unanchored(_)))
    ));
    // an unrelated revoked key changes nothing
    let unrelated = [(w.other.did(), T0 - 1)];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &unrelated,
    };
    assert!(verify_name_chain(&[&sub, &top], &pol, NOW).is_ok());
}

// ---- keys and the old encoding -----------------------------------------------------------

#[test]
fn dht_key_is_domain_separated_and_unambiguous() {
    let a = name_dht_key("fed-test", "acme.builder").unwrap();
    assert_eq!(a, name_dht_key("fed-test", "acme.builder").unwrap());
    assert_ne!(a, name_dht_key("fed-test", "acme").unwrap());
    assert_ne!(a, name_dht_key("fed-other", "acme.builder").unwrap());
    // shifting a character between the two fields does not collide
    assert_ne!(
        name_dht_key("ab", "c").unwrap(),
        name_dht_key("a", "bc").unwrap()
    );
    // pinned, and recomputed outside cargo (python hashlib) over the documented preimage:
    // sha256("xip-name-key:v1\0" || be32(len fed) || fed || be32(len name) || name)
    assert_eq!(
        a.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "50b460034c6c8b459895be8cd1a6d538f3773dd339814381f22b8414f8ad9448"
    );
}

#[test]
fn dht_key_refuses_names_that_are_not_names() {
    assert!(name_dht_key("fed-test", "Acme").is_err());
    assert!(name_dht_key("fed-test", "@acme").is_err());
    assert!(name_dht_key("", "acme").is_err());
}

#[test]
fn exact_128_byte_name_is_accepted() {
    let n = format!(
        "{}.{}.{}.{}",
        "a".repeat(32),
        "b".repeat(32),
        "c".repeat(32),
        "d".repeat(29)
    );
    assert_eq!(n.len(), 128);
    assert!(validate_name(&n).is_ok());
    assert!(validate_name(&format!("{n}x")).is_err());
}

#[test]
fn a_revoked_subject_key_is_not_handed_out() {
    let w = w();
    let (sub, top) = pair(&w);
    let regs = [w.notary.did()];
    // the leaf's own key is revoked: the issuers are fine, the answer is not
    let rev = [(w.builder.did(), T0 + 10)];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &rev,
    };
    assert!(matches!(
        verify_name_chain(&[&sub, &top], &pol, NOW),
        Err(NameError::Sdf(SdfError::Revoked(_)))
    ));
    // revoked in the future of `now`: not yet
    let later = [(w.builder.did(), NOW + 10)];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &later,
    };
    assert!(verify_name_chain(&[&sub, &top], &pol, NOW).is_ok());
    // a revoked registrar refuses the top-level certificate
    let rev = [(w.notary.did(), T0 - 1)];
    let pol = NamePolicy {
        federation: FED,
        registrars: &regs,
        revoked: &rev,
    };
    assert!(matches!(
        verify_name_chain(&[&sub, &top], &pol, NOW),
        Err(NameError::Sdf(
            SdfError::Revoked(_) | SdfError::Unanchored(_)
        ))
    ));
}

#[test]
fn a_sub_name_cannot_predate_its_parent() {
    let w = w();
    let (_, top) = pair(&w);
    let early = sign_name(
        &NameSpec {
            iat: T0 - 50,
            exp: T0 + DAY,
            ..spec("acme.builder", &w.builder, Kind::Agent)
        },
        &w.acme,
    )
    .unwrap();
    assert!(
        matches!(verify(&[&early, &top], &w), Err(NameError::Chain(m)) if m.contains("predates"))
    );
}

#[test]
fn a_future_dated_certificate_is_refused() {
    let w = w();
    let late = sign_name(
        &NameSpec {
            iat: NOW + 10_000,
            exp: NOW + DAY,
            ..spec("acme", &w.acme, Kind::Org)
        },
        &w.notary,
    )
    .unwrap();
    assert_eq!(
        verify(&[&late], &w).unwrap_err(),
        NameError::Sdf(SdfError::FutureIat)
    );
}

#[test]
fn a_certificate_that_expires_before_it_begins_is_refused() {
    // iat inside the clock skew, exp before iat but still in the future: SDF/1's
    // own time check passes it, so the verifier must refuse it.
    let w = w();
    let mut o = sdf::Object::new();
    for (k, v) in [
        ("type", "xip.name"),
        ("iss", w.notary.did()),
        ("name", "acme"),
        ("sub", w.acme.did()),
        ("kind", "org"),
        ("fed", FED),
    ] {
        o.insert(k.into(), sdf::Value::String(v.into()));
    }
    o.insert("v".into(), sdf::Value::Int(1));
    o.insert("iat".into(), sdf::Value::Int(NOW + 100));
    o.insert("exp".into(), sdf::Value::Int(NOW + 50));
    let raw =
        sdf::to_jcs(&sdf::sign(&xip_core::name_claim::registry(), &o, &w.notary).unwrap()).unwrap();
    assert!(
        matches!(verify(&[&raw], &w), Err(NameError::Shape(m)) if m.contains("exp must be after iat"))
    );
}
