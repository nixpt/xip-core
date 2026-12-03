//! SIGNING-SPEC §7 and §9 beyond the golden vectors: signer modes, `for` /
//! `chain` and the issuer table, anchors and key transitions, revocation, time,
//! size and closed schemas, and downstream registration.

use serde_json::json;
use xip_core::sdf::{
    self, encoding, AuthoritySet, Context, ForChain, Object, Registry, SdfError, SignerMode,
    TypeSchema, Value,
};
use xip_core::XipIdentity;

const IAT: i64 = 1_791_288_000;
const NOW: i64 = IAT;

fn id(n: u8) -> XipIdentity {
    XipIdentity::from_signing_key_bytes([n; 32])
}
fn did(i: &XipIdentity) -> String {
    encoding::did_from_key(i.verifying_key())
}
fn obj(v: serde_json::Value) -> Object {
    match Value::from_serde(&v).unwrap() {
        Value::Object(o) => o,
        _ => panic!("not an object"),
    }
}
fn reg() -> Registry {
    Registry::sdf_v1()
}
fn sign_all(mut doc: Object, signers: &[&XipIdentity]) -> Object {
    for s in signers {
        doc = sdf::sign(&reg(), &doc, s).unwrap();
    }
    doc
}
fn wire(doc: &Object) -> Vec<u8> {
    sdf::to_jcs(doc).unwrap()
}
fn verify(doc: &Object, ty: &str, ctx: &Context) -> Result<sdf::Verified, SdfError> {
    sdf::verify(&wire(doc), ty, &reg(), ctx, NOW)
}

struct Keys {
    root: XipIdentity,
    node: XipIdentity,
    agent: XipIdentity,
    human: XipIdentity,
    next: XipIdentity,
}
fn keys() -> Keys {
    Keys {
        root: id(1),
        node: id(2),
        agent: id(3),
        human: id(4),
        next: id(5),
    }
}

fn cert(issuer: &XipIdentity, aud: &XipIdentity, cap: &str, iat: i64, exp: i64) -> Object {
    sign_all(
        obj(json!({
            "type": "deck12.cert", "v": 1, "iss": did(issuer), "iat": iat, "exp": exp,
            "aud": did(aud), "cap": cap, "name": "x@nixpt.main", "role": "deck",
        })),
        &[issuer],
    )
}

fn ref_state(k: &Keys, chain: Vec<Object>) -> Object {
    let mut p = obj(json!({
        "type": "deck12.ref-state", "v": 1, "iss": did(&k.node), "iat": IAT, "exp": IAT + 600,
        "for": did(&k.root), "repo_id": "sha256:00", "epoch": 1, "seq": 1, "prev": null,
        "refs": {}, "refs_sha256": {}, "graveyard": {}, "notes": {}, "tombstones": [],
        "cause": {"kind": "heartbeat"},
    }));
    p.insert(
        "chain".into(),
        Value::Array(chain.into_iter().map(Value::Object).collect()),
    );
    sign_all(p, &[&k.node])
}

// ------------------------------------------------------------ anchors

#[test]
fn an_empty_context_verifies_nothing() {
    let k = keys();
    let c = cert(&k.root, &k.node, "entity.node", IAT, IAT + 10);
    assert_eq!(
        verify(&c, "deck12.cert", &Context::new())
            .unwrap_err()
            .code(),
        "untrusted-signer"
    );
    assert!(verify(&c, "deck12.cert", &Context::new().anchor(did(&k.root))).is_ok());
    // A valid signature by an unpinned key is still untrusted.
    let self_made = cert(&k.agent, &k.node, "entity.node", IAT, IAT + 10);
    assert_eq!(
        verify(
            &self_made,
            "deck12.cert",
            &Context::new().anchor(did(&k.root))
        )
        .unwrap_err()
        .code(),
        "untrusted-signer"
    );
}

// ------------------------------------------------------- for / chain

#[test]
fn node_acting_for_root_through_a_chain() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let node_cert = cert(&k.root, &k.node, "entity.node", IAT, IAT + 1000);
    let ok = verify(&ref_state(&k, vec![node_cert]), "deck12.ref-state", &ctx).unwrap();
    assert_eq!(ok.accountable, did(&k.root));
    assert_eq!(ok.signers, vec![did(&k.node)]);
}

#[test]
fn chain_rules() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let code = |chain| {
        verify(&ref_state(&k, chain), "deck12.ref-state", &ctx)
            .unwrap_err()
            .code()
    };
    // Leaf cap must be entity.node for deck documents.
    assert_eq!(
        code(vec![cert(
            &k.root,
            &k.node,
            "entity.human",
            IAT,
            IAT + 1000
        )]),
        "unauthorised-signer"
    );
    // chain[0].iss must be `for`.
    assert_eq!(
        code(vec![cert(
            &k.agent,
            &k.node,
            "entity.node",
            IAT,
            IAT + 1000
        )]),
        "unauthorised-signer"
    );
    // The last aud must be iss.
    assert_eq!(
        code(vec![cert(
            &k.root,
            &k.agent,
            "entity.node",
            IAT,
            IAT + 1000
        )]),
        "unauthorised-signer"
    );
    // Link valid at the outer iat: iat ≤ outer.iat < exp.
    assert_eq!(
        code(vec![cert(&k.root, &k.node, "entity.node", IAT - 10, IAT)]),
        "unauthorised-signer"
    );
    assert_eq!(
        code(vec![cert(
            &k.root,
            &k.node,
            "entity.node",
            IAT + 1,
            IAT + 9
        )]),
        "unauthorised-signer"
    );
    // A tampered link fails its own signature.
    let mut bad = cert(&k.root, &k.node, "entity.node", IAT, IAT + 1000);
    bad.insert("exp".into(), Value::Int(IAT + 1001));
    assert_eq!(code(vec![bad]), "bad-signature");
    // `for` without `chain` is a schema error.
    let mut p = ref_state(&k, vec![]);
    p.remove("chain");
    assert_eq!(
        verify(&p, "deck12.ref-state", &ctx).unwrap_err().code(),
        "schema"
    );
}

fn agent_cert_by_node(k: &Keys, cap: &str, chain: Vec<Object>) -> Object {
    let mut p = obj(json!({
        "type": "deck12.cert", "v": 1, "iss": did(&k.node), "iat": IAT, "exp": IAT + 100,
        "aud": did(&k.agent), "cap": cap, "name": "krishna@nixpt.main", "role": "agent",
        "for": did(&k.root),
    }));
    p.insert(
        "chain".into(),
        Value::Array(chain.into_iter().map(Value::Object).collect()),
    );
    sign_all(p, &[&k.node])
}

#[test]
fn issuer_table() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let node_cert = cert(&k.root, &k.node, "entity.node", IAT, IAT + 1000);
    // A node may certify an agent for its root…
    let ok = verify(
        &agent_cert_by_node(&k, "entity.agent", vec![node_cert.clone()]),
        "deck12.cert",
        &ctx,
    )
    .unwrap();
    assert_eq!(ok.accountable, did(&k.root));
    // …but never another node, a human or an admin.
    for cap in ["entity.node", "entity.human", "entity.admin"] {
        assert_eq!(
            verify(
                &agent_cert_by_node(&k, cap, vec![node_cert.clone()]),
                "deck12.cert",
                &ctx
            )
            .unwrap_err()
            .code(),
            "unauthorised-signer",
            "{cap}"
        );
    }
}

#[test]
fn two_link_chain_for_an_issue_event() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let event = |chain: Vec<Object>| {
        let mut p = obj(json!({
            "type": "deck12.issue-event", "v": 1, "iss": did(&k.agent), "iat": IAT,
            "for": did(&k.root), "repo_id": "sha256:00", "issue": 7, "kind": "comment",
            "body_sha256": "sha256:00", "prev": null,
        }));
        p.insert(
            "chain".into(),
            Value::Array(chain.into_iter().map(Value::Object).collect()),
        );
        sign_all(p, &[&k.agent])
    };
    let root_node = cert(&k.root, &k.node, "entity.node", IAT, IAT + 1000);
    let node_agent = cert(&k.node, &k.agent, "entity.agent", IAT, IAT + 1000);
    assert!(verify(
        &event(vec![root_node, node_agent.clone()]),
        "deck12.issue-event",
        &ctx
    )
    .is_ok());
    // Second link issued by a human key, not a node: refused.
    let root_human = cert(&k.root, &k.node, "entity.human", IAT, IAT + 1000);
    assert_eq!(
        verify(
            &event(vec![root_human, node_agent]),
            "deck12.issue-event",
            &ctx
        )
        .unwrap_err()
        .code(),
        "unauthorised-signer"
    );
}

// ----------------------------------------------------------- cosigned

#[test]
fn cosigned_introduce() {
    let k = keys();
    let p = obj(json!({
        "type": "deck12.introduce", "v": 1, "iss": did(&k.root), "iat": IAT,
        "node": did(&k.node), "name": "deck@nixpt.main",
    }));
    let ctx = Context::new().anchor(did(&k.node));
    let ok = verify(
        &sign_all(p.clone(), &[&k.root, &k.node]),
        "deck12.introduce",
        &ctx,
    )
    .unwrap();
    assert_eq!(ok.anchor, did(&k.node));
    assert_eq!(ok.accountable, did(&k.root));
    // Missing the cosigner.
    assert_eq!(
        verify(&sign_all(p.clone(), &[&k.root]), "deck12.introduce", &ctx)
            .unwrap_err()
            .code(),
        "unauthorised-signer"
    );
    // The signing API refuses an outsider.
    assert_eq!(
        sdf::sign(&reg(), &p, &k.agent).unwrap_err().code(),
        "unauthorised-signer"
    );
    // An outsider's extra signature fails the document.
    let mut doc = sign_all(p.clone(), &[&k.root, &k.node]);
    let input = sdf::signing_input("deck12.introduce", 1, &p).unwrap();
    if let Some(Value::Array(sigs)) = doc.get_mut("sigs") {
        sigs.push(Value::Object(obj(
            json!({"by": did(&k.agent), "sig": encoding::b64url_encode(&k.agent.sign(&input))}),
        )));
    }
    assert_eq!(
        verify(&doc, "deck12.introduce", &ctx).unwrap_err().code(),
        "unauthorised-signer"
    );
}

#[test]
fn rotate_must_reveal_the_commitment() {
    let k = keys();
    let p = obj(json!({
        "type": "deck12.rotate", "v": 1, "iss": did(&k.root), "iat": IAT,
        "old": did(&k.root), "new": did(&k.next), "next_root_hash": "sha256:11", "reason": "scheduled",
    }));
    let doc = sign_all(p, &[&k.root, &k.next]);
    let commit = |i: &XipIdentity| encoding::key_commitment(i.verifying_key());
    let good = Context::new()
        .anchor(did(&k.root))
        .next_root_hash(did(&k.root), commit(&k.next));
    assert!(verify(&doc, "deck12.rotate", &good).is_ok());
    let wrong = Context::new()
        .anchor(did(&k.root))
        .next_root_hash(did(&k.root), commit(&k.agent));
    assert_eq!(
        verify(&doc, "deck12.rotate", &wrong).unwrap_err().code(),
        "unauthorised-signer"
    );
}

#[test]
fn recover_by_the_precommitted_key() {
    let k = keys();
    let doc = sign_all(
        obj(json!({
            "type": "deck12.recover", "v": 1, "iss": did(&k.next), "iat": IAT,
            "old": did(&k.root), "next_root_hash": "sha256:22", "reason": "lost",
        })),
        &[&k.next],
    );
    let ctx = |c: String| {
        Context::new()
            .anchor(did(&k.root))
            .next_root_hash(did(&k.root), c)
    };
    let ok = verify(
        &doc,
        "deck12.recover",
        &ctx(encoding::key_commitment(k.next.verifying_key())),
    )
    .unwrap();
    assert_eq!(ok.anchor, did(&k.root));
    assert_eq!(
        verify(
            &doc,
            "deck12.recover",
            &ctx(encoding::key_commitment(k.agent.verifying_key()))
        )
        .unwrap_err()
        .code(),
        "unauthorised-signer"
    );
}

#[test]
fn tombstone_needs_human_cosigner_certs() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let build = |certs: Vec<Object>| {
        let mut p = obj(json!({
            "type": "deck12.tombstone", "v": 1, "iss": did(&k.node), "iat": IAT,
            "for": did(&k.root), "repo_id": "sha256:00", "objects": [], "refs": [], "bundles": [],
            "reason_class": "secret", "cosigners": [did(&k.human)],
        }));
        p.insert(
            "chain".into(),
            Value::Array(vec![Value::Object(cert(
                &k.root,
                &k.node,
                "entity.node",
                IAT,
                IAT + 1000,
            ))]),
        );
        p.insert(
            "cosigner_certs".into(),
            Value::Array(certs.into_iter().map(Value::Object).collect()),
        );
        sign_all(p, &[&k.node, &k.human])
    };
    let human = cert(&k.root, &k.human, "entity.human", IAT, IAT + 1000);
    assert!(verify(&build(vec![human]), "deck12.tombstone", &ctx).is_ok());
    // A cert with the wrong cap, or none at all.
    let agent = cert(&k.root, &k.human, "entity.agent", IAT, IAT + 1000);
    for certs in [vec![agent], vec![]] {
        assert_eq!(
            verify(&build(certs), "deck12.tombstone", &ctx)
                .unwrap_err()
                .code(),
            "unauthorised-signer"
        );
    }
}

// ---------------------------------------------------------- threshold

#[test]
fn threshold_member_cert() {
    let k = keys();
    let set = AuthoritySet {
        doc_id: "sha256:aa".into(),
        members: [did(&k.node), did(&k.agent), did(&k.human)].into(),
        threshold: 2,
    };
    let ctx = Context::new()
        .anchor(did(&k.root))
        .authority(did(&k.root), set);
    let p = |authority: &str| {
        obj(json!({
            "type": "deck12.member-cert", "v": 1, "iss": did(&k.root), "iat": IAT, "exp": IAT + 9,
            "org": "nixpt", "member": did(&k.next), "handle": "n", "roles": [], "scope": "*",
            "seq": 1, "prev": null, "authority": authority,
        }))
    };
    let ok = verify(
        &sign_all(p("sha256:aa"), &[&k.node, &k.agent]),
        "deck12.member-cert",
        &ctx,
    )
    .unwrap();
    assert_eq!(ok.accountable, did(&k.root));
    let code = |doc: Object| verify(&doc, "deck12.member-cert", &ctx).unwrap_err().code();
    assert_eq!(
        code(sign_all(p("sha256:aa"), &[&k.node])),
        "unauthorised-signer"
    );
    assert_eq!(
        code(sign_all(p("sha256:old"), &[&k.node, &k.agent])),
        "stale-authority"
    );
    assert_eq!(
        code(sign_all(p("sha256:aa"), &[&k.node, &k.next])),
        "unauthorised-signer"
    );
    // The root itself does not sign a threshold document.
    assert_eq!(
        sdf::sign(&reg(), &p("sha256:aa"), &k.root)
            .unwrap_err()
            .code(),
        "unauthorised-signer"
    );
}

// ------------------------------------------------ revocation and time

#[test]
fn revocation_and_backdating() {
    let k = keys();
    let c = cert(&k.root, &k.node, "entity.node", IAT, IAT + 1000);
    let doc_id = verify(&c, "deck12.cert", &Context::new().anchor(did(&k.root)))
        .unwrap()
        .doc_id;
    let base = || Context::new().anchor(did(&k.root));
    // Revoked after iat, but not anchored: the iat could be backdated.
    assert_eq!(
        verify(&c, "deck12.cert", &base().revoked(did(&k.root), IAT + 1))
            .unwrap_err()
            .code(),
        "unanchored"
    );
    // Anchored before `since` by someone else: history stands.
    assert!(verify(
        &c,
        "deck12.cert",
        &base()
            .revoked(did(&k.root), IAT + 1)
            .anchored(doc_id.clone(), IAT)
    )
    .is_ok());
    // Anchored, but not before `since`.
    assert_eq!(
        verify(
            &c,
            "deck12.cert",
            &base()
                .revoked(did(&k.root), IAT + 1)
                .anchored(doc_id, IAT + 1)
        )
        .unwrap_err()
        .code(),
        "unanchored"
    );
    // Issued at or after `since`.
    assert_eq!(
        verify(&c, "deck12.cert", &base().revoked(did(&k.root), IAT))
            .unwrap_err()
            .code(),
        "revoked"
    );
    // A revoked chain key fails the document that relied on it.
    let rs = ref_state(&k, vec![c]);
    assert_eq!(
        verify(&rs, "deck12.ref-state", &base().revoked(did(&k.node), IAT))
            .unwrap_err()
            .code(),
        "revoked"
    );
}

#[test]
fn time_rules_with_extreme_values() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let cap = |iat: i64, exp: i64, nbf: Option<i64>| {
        let mut p = obj(json!({
            "type": "xip.cap", "v": 1, "iss": did(&k.root), "iat": iat, "exp": exp,
            "aud": did(&k.agent), "cap": "x.read", "scope": "*", "jti": "AA", "meta": {},
        }));
        if let Some(n) = nbf {
            p.insert("nbf".into(), Value::Int(n));
        }
        wire(&sign_all(p, &[&k.root]))
    };
    let at =
        |bytes: &[u8], now| sdf::verify(bytes, "xip.cap", &reg(), &ctx, now).map_err(|e| e.code());
    let max = (1i64 << 53) - 1;
    assert!(at(&cap(IAT, IAT + 10, None), NOW).is_ok());
    assert_eq!(at(&cap(IAT, IAT + 10, None), IAT + 10), Err("expired"));
    assert_eq!(at(&cap(IAT + 301, IAT + 900, None), NOW), Err("future-iat"));
    assert!(at(&cap(IAT + 300, IAT + 900, None), NOW).is_ok());
    assert_eq!(
        at(&cap(IAT, IAT + 10, Some(IAT + 1)), NOW),
        Err("not-yet-valid")
    );
    // Extremes never wrap.
    assert_eq!(at(&cap(-max, max, None), i64::MAX), Err("expired"));
    assert_eq!(at(&cap(max, max, None), i64::MIN), Err("future-iat"));
    assert!(at(&cap(-max, max, None), 0).is_ok());
}

// ------------------------------------------- framing, size and schemas

#[test]
fn sigs_shape_and_size() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let c = cert(&k.root, &k.node, "entity.node", IAT, IAT + 10);
    let mut t = String::from_utf8(wire(&c)).unwrap();
    let code = |s: &str| {
        sdf::verify(s.as_bytes(), "deck12.cert", &reg(), &ctx, NOW)
            .unwrap_err()
            .code()
    };
    assert_eq!(code(&t.replace("\"sigs\":[", "\"sigs\":[{},")), "malformed");
    assert_eq!(
        code(&t.replace("\"sigs\":[{", "\"sigs\":[{\"x\":1,")),
        "malformed"
    );
    assert_eq!(code(&t.replace("\"sigs\"", "\"signatures\"")), "malformed");
    let start = t.find("\"sigs\":[").unwrap() + 8;
    let entry = t[start..start + t[start..].find(']').unwrap()].to_string();
    let seventeen = vec![entry.as_str(); 17].join(",");
    assert_eq!(
        code(&t.replace(&entry, &seventeen)),
        "malformed",
        "more than 16 sigs"
    );
    assert_eq!(
        code(&t.replace(&entry, &format!("{entry},{entry}"))),
        "unauthorised-signer"
    );
    // Token size cap is 4 KiB, checked before parsing.
    t = String::from_utf8(wire(&c)).unwrap();
    let pad = format!("{}{}", &t[..t.len() - 1], " ".repeat(4096) + "}");
    assert_eq!(
        sdf::verify(pad.as_bytes(), "deck12.token", &reg(), &ctx, NOW)
            .unwrap_err()
            .code(),
        "too-large"
    );
    // Unknown type: rejected before anything else.
    assert_eq!(
        sdf::verify(t.as_bytes(), "deck12.nope", &reg(), &ctx, NOW)
            .unwrap_err()
            .code(),
        "unknown-version"
    );
}

#[test]
fn closed_schemas() {
    let k = keys();
    let base = obj(json!({
        "type": "deck12.pin", "v": 1, "iss": did(&k.root), "iat": IAT,
        "target": {"cid": "x"}, "until": null, "reason": "r",
    }));
    let mut extra = base.clone();
    extra.insert("comment".into(), Value::String("hi".into()));
    let mut missing = base.clone();
    missing.remove("until");
    let mut with_for = base.clone();
    with_for.insert("for".into(), Value::String(did(&k.root)));
    with_for.insert("chain".into(), Value::Array(vec![]));
    for p in [extra, missing, with_for] {
        assert_eq!(sdf::sign(&reg(), &p, &k.root).unwrap_err().code(), "schema");
    }
    assert!(sdf::sign(&reg(), &base, &k.root).is_ok());
}

// ------------------------------------------------ downstream registration

#[test]
fn downstream_registers_its_own_types() {
    const TANTRA_LOG: TypeSchema = TypeSchema::new("tantra.log-entry", 1)
        .required(&["seq", "prev", "body_sha256"])
        .for_chain(ForChain::Optional {
            leaf_caps: &["entity.node"],
        });
    let k = keys();
    let mut r = Registry::sdf_v1();
    r.register(TANTRA_LOG).unwrap();
    let p = obj(json!({
        "type": "tantra.log-entry", "v": 1, "iss": did(&k.root), "iat": IAT,
        "seq": 1, "prev": null, "body_sha256": "sha256:00",
    }));
    let doc = sdf::sign(&r, &p, &k.root).unwrap();
    let ctx = Context::new().anchor(did(&k.root));
    assert!(sdf::verify(&wire(&doc), "tantra.log-entry", &r, &ctx, NOW).is_ok());
    // The stock registry doesn't know it.
    assert_eq!(
        sdf::verify(&wire(&doc), "tantra.log-entry", &reg(), &ctx, NOW).unwrap_err(),
        SdfError::UnknownVersion
    );
    // A custom cosigned type works the same way.
    let mut r2 = Registry::new();
    r2.register(
        TypeSchema::new("tantra.handoff", 1)
            .mode(SignerMode::Cosigned {
                cosigners_member: "to",
            })
            .required(&["to"]),
    )
    .unwrap();
    let h = obj(
        json!({"type": "tantra.handoff", "v": 1, "iss": did(&k.root), "iat": IAT, "to": did(&k.node)}),
    );
    let mut doc = sdf::sign(&r2, &h, &k.root).unwrap();
    doc = sdf::sign(&r2, &doc, &k.node).unwrap();
    assert_eq!(
        sdf::verify(&wire(&doc), "tantra.handoff", &r2, &ctx, NOW)
            .unwrap()
            .signers
            .len(),
        2
    );
}

// ---------------------------------------------------------------- review fixes

/// F1: `threshold-rotate` moves `iss`'s own pin. P's maintainers cannot sign a
/// transition whose `old` is another pinned root Q.
#[test]
fn threshold_rotate_old_must_be_iss() {
    let k = keys();
    let other_root = id(6);
    let set = AuthoritySet {
        doc_id: "sha256:aa".into(),
        members: [did(&k.node), did(&k.agent)].into(),
        threshold: 2,
    };
    let ctx = Context::new()
        .anchor(did(&k.root))
        .anchor(did(&other_root))
        .authority(did(&k.root), set);
    let p = |old: &str| {
        obj(json!({
            "type": "deck12.threshold-rotate", "v": 1, "iss": did(&k.root), "iat": IAT,
            "old": old, "new": did(&k.next), "next_root_hash": "sha256:11", "authority": "sha256:aa",
        }))
    };
    let ok = verify(
        &sign_all(p(&did(&k.root)), &[&k.node, &k.agent]),
        "deck12.threshold-rotate",
        &ctx,
    )
    .unwrap();
    assert_eq!(ok.anchor, did(&k.root));
    let err = verify(
        &sign_all(p(&did(&other_root)), &[&k.node, &k.agent]),
        "deck12.threshold-rotate",
        &ctx,
    )
    .unwrap_err();
    assert_eq!(err.code(), "schema", "{err}");
}

fn cert_nbf(issuer: &XipIdentity, aud: &XipIdentity, cap: &str, nbf: i64) -> Object {
    let mut p = obj(json!({
        "type": "deck12.cert", "v": 1, "iss": did(issuer), "iat": IAT, "exp": IAT + 1000,
        "aud": did(aud), "cap": cap, "name": "x@nixpt.main", "role": "deck",
    }));
    p.insert("nbf".into(), Value::Int(nbf));
    sign_all(p, &[issuer])
}

/// F3: `nbf` on an embedded cert (chain link or cosigner cert) is checked at
/// `now`, like the outer document's.
#[test]
fn embedded_cert_nbf_is_checked_at_now() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.root));
    let at = |doc: &Object, ty: &str, now: i64| {
        sdf::verify(&wire(doc), ty, &reg(), &ctx, now).map_err(|e| e.code())
    };
    // Chain link.
    let early = ref_state(&k, vec![cert_nbf(&k.root, &k.node, "entity.node", IAT)]);
    assert!(at(&early, "deck12.ref-state", NOW).is_ok());
    let late = ref_state(
        &k,
        vec![cert_nbf(&k.root, &k.node, "entity.node", IAT + 60)],
    );
    assert_eq!(at(&late, "deck12.ref-state", NOW), Err("not-yet-valid"));
    assert_eq!(
        at(&late, "deck12.ref-state", IAT + 59),
        Err("not-yet-valid")
    );
    assert!(at(&late, "deck12.ref-state", IAT + 60).is_ok());
    // Cosigner cert.
    let tomb = |human_cert: Object| {
        let mut p = obj(json!({
            "type": "deck12.tombstone", "v": 1, "iss": did(&k.node), "iat": IAT,
            "for": did(&k.root), "repo_id": "sha256:00", "objects": [], "refs": [], "bundles": [],
            "reason_class": "secret", "cosigners": [did(&k.human)],
        }));
        p.insert(
            "chain".into(),
            Value::Array(vec![Value::Object(cert(
                &k.root,
                &k.node,
                "entity.node",
                IAT,
                IAT + 1000,
            ))]),
        );
        p.insert(
            "cosigner_certs".into(),
            Value::Array(vec![Value::Object(human_cert)]),
        );
        sign_all(p, &[&k.node, &k.human])
    };
    assert!(at(
        &tomb(cert_nbf(&k.root, &k.human, "entity.human", IAT)),
        "deck12.tombstone",
        NOW
    )
    .is_ok());
    assert_eq!(
        at(
            &tomb(cert_nbf(&k.root, &k.human, "entity.human", IAT + 60)),
            "deck12.tombstone",
            NOW
        ),
        Err("not-yet-valid")
    );
}

/// F5: for cosigner lists, `sign` refuses exactly what `verify` refuses, with
/// the same error code.
#[test]
fn sign_refuses_what_verify_refuses_for_cosigner_lists() {
    let k = keys();
    let ctx = Context::new().anchor(did(&k.node)).anchor(did(&k.root));
    let introduce = |node: serde_json::Value| {
        obj(json!({
            "type": "deck12.introduce", "v": 1, "iss": did(&k.root), "iat": IAT,
            "node": node, "name": "deck@nixpt.main",
        }))
    };
    // Hand-sign, bypassing `sign`, to see what `verify` says.
    let hand_signed = |p: &Object, signers: &[&XipIdentity]| {
        let input = sdf::signing_input("deck12.introduce", 1, p).unwrap();
        let mut doc = p.clone();
        doc.insert(
            "sigs".into(),
            Value::Array(
                signers
                    .iter()
                    .map(|s| {
                        Value::Object(obj(json!({
                            "by": did(s), "sig": encoding::b64url_encode(&s.sign(&input)),
                        })))
                    })
                    .collect(),
            ),
        );
        doc
    };
    let cases: Vec<(&str, serde_json::Value, Vec<&XipIdentity>)> = vec![
        ("node == iss", json!(did(&k.root)), vec![&k.root]),
        ("iss in the list", json!([did(&k.root)]), vec![&k.root]),
        ("empty list", json!([]), vec![&k.root]),
        (
            "duplicate cosigner",
            json!([did(&k.node), did(&k.node)]),
            vec![&k.root, &k.node],
        ),
        ("not DIDs", json!(7), vec![&k.root]),
    ];
    for (name, node, signers) in cases {
        let p = introduce(node);
        let v = verify(&hand_signed(&p, &signers), "deck12.introduce", &ctx)
            .unwrap_err()
            .code();
        for s in &signers {
            assert_eq!(
                sdf::sign(&reg(), &p, s).unwrap_err().code(),
                v,
                "{name}: sign and verify disagree"
            );
        }
    }
    // The valid case still signs and verifies.
    let ok = sign_all(introduce(json!(did(&k.node))), &[&k.root, &k.node]);
    assert!(verify(&ok, "deck12.introduce", &ctx).is_ok());
}

// ------------------------------------------- issuer member (XIP-1, SIGNING-SPEC §13)

/// `xip.envelope` carries `from` **instead of** `iss` (captain, 2026-11-03): a type
/// may name its issuer member, and everything `iss` does moves to it.
const ENV_LIKE: TypeSchema = TypeSchema::new("acme.envelope", 1)
    .issuer_member("from")
    .required(&["to", "nonce"]);

fn env_reg() -> Registry {
    let mut r = Registry::new();
    r.register(ENV_LIKE).unwrap();
    r
}

#[test]
fn issuer_member_replaces_iss() {
    let k = keys();
    let r = env_reg();
    let p = obj(
        json!({"type": "acme.envelope", "v": 1, "from": did(&k.node), "iat": IAT,
                       "to": did(&k.root), "nonce": "n1"}),
    );
    let doc = sdf::sign(&r, &p, &k.node).unwrap();
    let ctx = Context::new().anchor(did(&k.node));
    let v = sdf::verify(&wire(&doc), "acme.envelope", &r, &ctx, NOW).unwrap();
    assert_eq!(v.accountable, did(&k.node));
    assert_eq!(v.signers, vec![did(&k.node)]);

    // Signed by someone other than `from`: the signer refuses, and so does verify.
    assert_eq!(
        sdf::sign(&r, &p, &k.agent).unwrap_err().code(),
        "unauthorised-signer"
    );
    let mut forged = sdf::sign(
        &r,
        &obj(
            json!({"type": "acme.envelope", "v": 1, "from": did(&k.agent),
        "iat": IAT, "to": did(&k.root), "nonce": "n1"}),
        ),
        &k.agent,
    )
    .unwrap();
    forged.insert("from".into(), Value::String(did(&k.node)));
    assert!(sdf::verify(&wire(&forged), "acme.envelope", &r, &ctx, NOW).is_err());

    // `iss` is not a member of such a type: never both, never `iss` alone.
    let mut both = p.clone();
    both.insert("iss".into(), Value::String(did(&k.node)));
    assert_eq!(sdf::sign(&r, &both, &k.node).unwrap_err().code(), "schema");
    let mut iss_only = p.clone();
    iss_only.remove("from");
    iss_only.insert("iss".into(), Value::String(did(&k.node)));
    assert_eq!(
        sdf::sign(&r, &iss_only, &k.node).unwrap_err().code(),
        "schema"
    );
    let mut no_from = p.clone();
    no_from.remove("from");
    assert_eq!(
        sdf::sign(&r, &no_from, &k.node).unwrap_err().code(),
        "schema"
    );
    let mut not_str = p.clone();
    not_str.insert("from".into(), Value::Int(1));
    assert_eq!(
        sdf::sign(&r, &not_str, &k.node).unwrap_err().code(),
        "schema"
    );
}

#[test]
fn issuer_member_registration_rules() {
    use xip_core::sdf::RegistryError;
    let bad = |s: TypeSchema| Registry::new().register(s).unwrap_err();
    // a reserved or common name, or one the schema also lists
    for m in ["type", "v", "iat", "nbf", "exp", "sigs", "for", "chain"] {
        assert_eq!(
            bad(TypeSchema::new("acme.x", 1).issuer_member(m)),
            RegistryError::BadIssuerMember(m.into()),
            "{m}"
        );
    }
    assert_eq!(
        bad(TypeSchema::new("acme.x", 1)
            .issuer_member("from")
            .required(&["from"])),
        RegistryError::BadMember("from".into())
    );
    // only single-signer types without for/chain (the only shape §13 needs)
    assert_eq!(
        bad(TypeSchema::new("acme.x", 1)
            .issuer_member("from")
            .required(&["to"])
            .mode(SignerMode::Cosigned {
                cosigners_member: "to"
            })),
        RegistryError::BadIssuerMember("from".into())
    );
    assert_eq!(
        bad(TypeSchema::new("acme.x", 1)
            .issuer_member("from")
            .for_chain(ForChain::Optional {
                leaf_caps: &["entity.node"]
            })),
        RegistryError::BadIssuerMember("from".into())
    );
    // `iss` itself is the default and stays valid
    assert!(Registry::new()
        .register(TypeSchema::new("acme.x", 1).issuer_member("iss"))
        .is_ok());
    // a type that keeps `iss` still refuses `from` as an unknown member
    let k = keys();
    let mut r = Registry::new();
    r.register(TypeSchema::new("acme.plain", 1)).unwrap();
    let p = obj(
        json!({"type": "acme.plain", "v": 1, "iss": did(&k.root), "iat": IAT, "from": did(&k.root)}),
    );
    assert_eq!(sdf::sign(&r, &p, &k.root).unwrap_err().code(), "schema");
}
