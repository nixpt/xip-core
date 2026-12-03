//! `xip.grant` / `xip.revoke` / `xip.revoke-snapshot` / `xip.request` (P3).
//! Owner handles never appear: keys are fixed seeds, names are not used.

use xip_core::grant::{
    self, sign_grant, sign_request, sign_revoke, sign_snapshot, verify_grant, verify_request,
    Grant, GrantError, GrantSpec, Policy, RevocationSnapshot, MAX_CHAIN,
};
use xip_core::sdf::{self, SdfError};
use xip_core::XipIdentity;

const T0: i64 = 1_800_000_000;
const NOW: i64 = T0 + 100;
const DAY: i64 = 86_400;

fn id(n: u8) -> XipIdentity {
    XipIdentity::from_signing_key_bytes([n; 32])
}
struct W {
    owner: XipIdentity,
    agent: XipIdentity,
    sub_agent: XipIdentity,
    other: XipIdentity,
    registry: XipIdentity,
}
fn w() -> W {
    W {
        owner: id(1),
        agent: id(2),
        sub_agent: id(3),
        other: id(4),
        registry: id(5),
    }
}

fn spec(sub: &XipIdentity, caps: &[&str]) -> GrantSpec {
    GrantSpec {
        sub: sub.did().to_string(),
        caps: caps.iter().map(|c| c.to_string()).collect(),
        iat: T0,
        exp: T0 + DAY,
        ..Default::default()
    }
}
fn policy<'a>(anchors: &'a [&'a str]) -> Policy<'a> {
    Policy {
        anchors,
        snapshot_max_age_secs: 3600,
    }
}
fn fresh() -> RevocationSnapshot {
    RevocationSnapshot::no_revocations(NOW - 10)
}
fn verify(bytes: &[u8], who: &XipIdentity) -> Result<Grant, GrantError> {
    verify_grant(bytes, &policy(&[who.did()]), Some(&fresh()), NOW)
}
fn doc_id(bytes: &[u8]) -> String {
    let w = w();
    let reg = grant::registry();
    let ctx = sdf::Context::new()
        .anchor(w.owner.did())
        .anchor(w.agent.did())
        .anchor(w.sub_agent.did());
    sdf::verify(bytes, "xip.grant", &reg, &ctx, NOW)
        .unwrap()
        .doc_id
}

/// owner -> agent (may delegate 1) with `caps`.
fn delegable(caps: &[&str]) -> Vec<u8> {
    let w = w();
    let mut s = spec(&w.agent, caps);
    s.delegate = 1;
    sign_grant(&s, &w.owner).unwrap()
}

// ---- a plain grant ------------------------------------------------------------

#[test]
fn a_grant_round_trips() {
    let w = w();
    let mut s = spec(&w.agent, &["capsule.publish:hello", "fs.write:/data"]);
    s.limits.insert("capsule.max_calls".into(), 5);
    s.uses = Some(3);
    let bytes = sign_grant(&s, &w.owner).unwrap();
    let g = verify(&bytes, &w.owner).unwrap();
    assert_eq!(g.sub, w.agent.did());
    assert_eq!(g.iss, w.owner.did());
    assert_eq!(g.root(), w.owner.did());
    assert_eq!(g.exp, T0 + DAY);
    assert_eq!(g.uses, Some(3));
    assert_eq!(g.delegate, 0);
    assert_eq!(g.chain.len(), 1);
    let publish = xip_cap::Capability::parse("capsule.publish:hello").unwrap();
    assert!(g
        .caps
        .decide(&publish, &[("capsule.max_calls", 5)])
        .is_allow());
    assert!(!g
        .caps
        .decide(&publish, &[("capsule.max_calls", 6)])
        .is_allow());
    assert!(!g
        .caps
        .decide(
            &xip_cap::Capability::parse("capsule.publish:other").unwrap(),
            &[("capsule.max_calls", 1)]
        )
        .is_allow());
}

#[test]
fn only_a_pinned_root_is_trusted() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    // a registry pinning someone else, or nobody, refuses it
    let e = verify(&bytes, &w.other).unwrap_err();
    assert!(
        matches!(e, GrantError::Sdf(SdfError::UntrustedSigner(_))),
        "{e:?}"
    );
    assert!(verify_grant(&bytes, &policy(&[]), Some(&fresh()), NOW).is_err());
    // an agent granting itself is just an unpinned root
    let selfish = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.agent).unwrap();
    assert!(matches!(
        verify(&selfish, &w.owner).unwrap_err(),
        GrantError::Sdf(SdfError::UntrustedSigner(_))
    ));
}

#[test]
fn exp_is_required_and_enforced() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    // expired
    let e = verify_grant(
        &bytes,
        &policy(&[w.owner.did()]),
        Some(&RevocationSnapshot::no_revocations(T0 + 2 * DAY)),
        T0 + 2 * DAY,
    )
    .unwrap_err();
    assert_eq!(e, GrantError::Sdf(SdfError::Expired));
    // not yet valid
    let mut s = spec(&w.agent, &["capsule.publish:hello"]);
    s.nbf = Some(T0 + 1000);
    let nbf = sign_grant(&s, &w.owner).unwrap();
    assert_eq!(
        verify(&nbf, &w.owner).unwrap_err(),
        GrantError::Sdf(SdfError::NotYetValid)
    );
    // a grant without exp is refused at sign time and at verify time
    let mut bad = spec(&w.agent, &["capsule.publish:hello"]);
    bad.exp = bad.iat;
    assert!(matches!(
        sign_grant(&bad, &w.owner),
        Err(GrantError::Shape(_))
    ));
    // A *correctly signed* grant that leaves `exp` out: signed under a registry
    // where exp is optional, verified under the real one. The schema refuses it.
    let mut lax = sdf::Registry::sdf_v1();
    lax.register(
        sdf::TypeSchema::new("xip.grant", 1)
            .required(&["sub", "caps"])
            .optional(&["limits", "uses", "delegate", "parent"]),
    )
    .unwrap();
    let mut o = sdf::Object::new();
    for (k, v) in [
        ("type", sdf::Value::String("xip.grant".into())),
        ("iss", sdf::Value::String(w.owner.did().to_string())),
        ("sub", sdf::Value::String(w.agent.did().to_string())),
    ] {
        o.insert(k.into(), v);
    }
    o.insert("v".into(), sdf::Value::Int(1));
    o.insert("iat".into(), sdf::Value::Int(T0));
    o.insert(
        "caps".into(),
        sdf::Value::Array(vec![sdf::Value::String("capsule.publish:hello".into())]),
    );
    let signed = sdf::to_jcs(&sdf::sign(&lax, &o, &w.owner).unwrap()).unwrap();
    assert!(matches!(
        verify(&signed, &w.owner).unwrap_err(),
        GrantError::Sdf(SdfError::Schema(_))
    ));
}

#[test]
fn unknown_capabilities_and_limits_refuse_the_whole_grant() {
    let w = w();
    assert!(matches!(
        sign_grant(
            &spec(&w.agent, &["capsule.publish:hello", "nosuch.thing"]),
            &w.owner
        ),
        Err(GrantError::Caps(_))
    ));
    let mut s = spec(&w.agent, &["capsule.publish:hello"]);
    s.limits.insert("capsule.max-bytes".into(), 1);
    assert!(matches!(sign_grant(&s, &w.owner), Err(GrantError::Caps(_))));
    // a verifier that knows fewer names than the signer refuses at verify time:
    // forge one with a registered-looking-but-unknown name by editing the bytes
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let text = String::from_utf8(bytes)
        .unwrap()
        .replace("capsule.publish:hello", "capsule.publishx:hello");
    assert!(verify(text.as_bytes(), &w.owner).is_err()); // bad signature first; the point is it never allows
}

#[test]
fn tampering_breaks_the_signature() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let text = String::from_utf8(bytes).unwrap().replace("hello", "world");
    assert!(matches!(
        verify(text.as_bytes(), &w.owner).unwrap_err(),
        GrantError::Sdf(SdfError::BadSignature(_))
    ));
}

// ---- delegation ----------------------------------------------------------------------

fn delegate_to(
    parent: Vec<u8>,
    _grantor: &XipIdentity,
    sub: &XipIdentity,
    caps: &[&str],
) -> GrantSpec {
    let mut s = spec(sub, caps);
    s.parent = Some(parent);
    s
}

#[test]
fn delegation_narrows_and_verifies_to_the_pinned_root() {
    let w = w();
    let parent = delegable(&["capsule.publish:*", "fs.write:/data"]);
    let s = delegate_to(parent, &w.agent, &w.sub_agent, &["capsule.publish:hello"]);
    let child = sign_grant(&s, &w.agent).unwrap();
    let g = verify(&child, &w.owner).unwrap();
    assert_eq!(g.sub, w.sub_agent.did());
    assert_eq!(g.iss, w.agent.did());
    assert_eq!(g.root(), w.owner.did());
    assert_eq!(g.chain.len(), 2);
    // the child carries only what it was given
    assert!(!g
        .caps
        .covers(&xip_cap::Capability::parse("fs.read:/data").unwrap()));
}

#[test]
fn delegation_that_widens_is_refused() {
    let w = w();
    let parent = delegable(&["capsule.publish:hello", "fs.write:/data"]);
    let widen = |caps: &[&str]| {
        let c = sign_grant(
            &delegate_to(parent.clone(), &w.agent, &w.sub_agent, caps),
            &w.agent,
        )
        .unwrap();
        verify(&c, &w.owner)
    };
    assert!(widen(&["capsule.publish:hello"]).is_ok());
    for bad in [
        &["capsule.publish:*"][..],
        &["capsule.publish:other"],
        &["fs.write:/"],
        &["net.connect:example.org:443"],
    ] {
        let e = widen(bad).unwrap_err();
        assert!(
            matches!(e, GrantError::Chain(m) if m.contains("broader")),
            "{bad:?}: {e:?}"
        );
    }
}

#[test]
fn delegation_must_come_from_the_parents_sub() {
    let w = w();
    let parent = delegable(&["capsule.publish:hello"]);
    // `other` was not given the parent, so cannot delegate it
    let c = sign_grant(
        &delegate_to(parent, &w.other, &w.sub_agent, &["capsule.publish:hello"]),
        &w.other,
    )
    .unwrap();
    assert!(
        matches!(verify(&c, &w.owner).unwrap_err(), GrantError::Chain(m) if m.contains("parent's sub"))
    );
}

#[test]
fn delegation_needs_permission_and_counts_down() {
    let w = w();
    // delegate = 0: the grantee may use it but not pass it on
    let closed = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let c = sign_grant(
        &delegate_to(closed, &w.agent, &w.sub_agent, &["capsule.publish:hello"]),
        &w.agent,
    )
    .unwrap();
    assert!(
        matches!(verify(&c, &w.owner).unwrap_err(), GrantError::Chain(m) if m.contains("does not allow"))
    );
    // child delegate must be smaller than the parent's
    let parent = delegable(&["capsule.publish:hello"]);
    let mut s = delegate_to(parent, &w.agent, &w.sub_agent, &["capsule.publish:hello"]);
    s.delegate = 1;
    let c = sign_grant(&s, &w.agent).unwrap();
    assert!(
        matches!(verify(&c, &w.owner).unwrap_err(), GrantError::Chain(m) if m.contains("smaller"))
    );
}

#[test]
fn child_time_and_uses_only_narrow() {
    let w = w();
    let mut p = spec(&w.agent, &["capsule.publish:hello"]);
    p.delegate = 1;
    p.nbf = Some(T0 + 10);
    p.uses = Some(5);
    let parent = sign_grant(&p, &w.owner).unwrap();
    let mk = |f: &dyn Fn(&mut GrantSpec)| {
        let mut s = delegate_to(
            parent.clone(),
            &w.agent,
            &w.sub_agent,
            &["capsule.publish:hello"],
        );
        s.nbf = Some(T0 + 20);
        s.uses = Some(2);
        f(&mut s);
        verify(&sign_grant(&s, &w.agent).unwrap(), &w.owner)
    };
    assert!(mk(&|_| {}).is_ok());
    assert!(
        matches!(mk(&|s| s.exp = T0 + DAY + 1).unwrap_err(), GrantError::Chain(m) if m.contains("exp"))
    );
    assert!(
        matches!(mk(&|s| s.nbf = None).unwrap_err(), GrantError::Chain(m) if m.contains("nbf"))
    );
    assert!(
        matches!(mk(&|s| s.nbf = Some(T0)).unwrap_err(), GrantError::Chain(m) if m.contains("nbf"))
    );
    assert!(
        matches!(mk(&|s| s.uses = None).unwrap_err(), GrantError::Chain(m) if m.contains("uses"))
    );
    assert!(
        matches!(mk(&|s| s.uses = Some(6)).unwrap_err(), GrantError::Chain(m) if m.contains("uses"))
    );
    assert!(
        matches!(mk(&|s| s.iat = T0 - 1).unwrap_err(), GrantError::Chain(m) if m.contains("iat"))
    );
}

#[test]
fn child_limits_only_narrow() {
    let w = w();
    let mut p = spec(&w.agent, &["capsule.publish:*"]);
    p.delegate = 1;
    p.limits.insert("capsule.max_calls".into(), 10);
    let parent = sign_grant(&p, &w.owner).unwrap();
    let mk = |lim: Option<u64>| {
        let mut s = delegate_to(
            parent.clone(),
            &w.agent,
            &w.sub_agent,
            &["capsule.publish:hello"],
        );
        if let Some(l) = lim {
            s.limits.insert("capsule.max_calls".into(), l);
        }
        verify(&sign_grant(&s, &w.agent).unwrap(), &w.owner)
    };
    assert!(mk(Some(10)).is_ok());
    assert!(mk(Some(3)).is_ok());
    assert!(mk(Some(11)).is_err());
    assert!(mk(None).is_err()); // dropping the parent's limit widens
}

#[test]
fn chains_are_capped() {
    // owner -> a -> b -> c -> d is 4 grants: ok. a fifth is refused.
    let ids: Vec<XipIdentity> = (10..16).map(id).collect();
    let anchor = id(1);
    let mut cur = {
        let mut s = spec(&ids[0], &["capsule.publish:hello"]);
        s.delegate = 3;
        sign_grant(&s, &anchor).unwrap()
    };
    for k in 1..MAX_CHAIN {
        let mut s = spec(&ids[k], &["capsule.publish:hello"]);
        s.delegate = (3 - k) as u8;
        s.parent = Some(cur);
        cur = sign_grant(&s, &ids[k - 1]).unwrap();
    }
    let g = verify_grant(&cur, &policy(&[anchor.did()]), Some(&fresh()), NOW).unwrap();
    assert_eq!(g.chain.len(), MAX_CHAIN);
    // one more level is impossible by the delegate counter, so force it: the last
    // grant had delegate 0, so a child is refused for that reason
    let mut s = spec(&ids[MAX_CHAIN], &["capsule.publish:hello"]);
    s.parent = Some(cur);
    let over = sign_grant(&s, &ids[MAX_CHAIN - 1]).unwrap();
    assert!(verify_grant(&over, &policy(&[anchor.did()]), Some(&fresh()), NOW).is_err());
}

// ---- revocation ---------------------------------------------------------------------

fn snapshot_with(revokes: Vec<Vec<u8>>, iat: i64, dist: &XipIdentity) -> RevocationSnapshot {
    let signed = sign_snapshot(&revokes, iat, dist).unwrap();
    RevocationSnapshot::verify(&signed, &[dist.did()], NOW).unwrap()
}

#[test]
fn a_verifier_without_a_snapshot_fails_closed() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    assert_eq!(
        verify_grant(&bytes, &policy(&[w.owner.did()]), None, NOW).unwrap_err(),
        GrantError::SnapshotRequired
    );
}

#[test]
fn a_stale_snapshot_fails_closed_and_the_age_is_the_verifiers() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let old = RevocationSnapshot::no_revocations(NOW - 3601);
    let strict = verify_grant(&bytes, &policy(&[w.owner.did()]), Some(&old), NOW).unwrap_err();
    assert!(
        matches!(strict, GrantError::SnapshotStale { age_secs: 3601 }),
        "{strict:?}"
    );
    // the same snapshot passes under a verifier that allows a day
    let lax = Policy {
        anchors: &[w.owner.did()],
        snapshot_max_age_secs: DAY,
    };
    assert!(verify_grant(&bytes, &lax, Some(&old), NOW).is_ok());
    // a snapshot from the future is refused
    let future = RevocationSnapshot::no_revocations(NOW + 3600);
    assert_eq!(
        verify_grant(&bytes, &policy(&[w.owner.did()]), Some(&future), NOW).unwrap_err(),
        GrantError::SnapshotFromFuture
    );
}

#[test]
fn the_grantor_can_revoke() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let rev = sign_revoke(&doc_id(&bytes), T0 + 50, &w.owner).unwrap();
    let snap = snapshot_with(vec![rev], NOW - 5, &w.registry);
    let e = verify_grant(&bytes, &policy(&[w.owner.did()]), Some(&snap), NOW).unwrap_err();
    assert!(matches!(e, GrantError::Revoked(_)), "{e:?}");
}

#[test]
fn only_the_grantor_or_an_ancestor_can_revoke() {
    let w = w();
    let parent = delegable(&["capsule.publish:*"]);
    let child = sign_grant(
        &delegate_to(
            parent.clone(),
            &w.agent,
            &w.sub_agent,
            &["capsule.publish:hello"],
        ),
        &w.agent,
    )
    .unwrap();
    let child_id = doc_id(&child);
    let anchors = [w.owner.did()];
    let pol = policy(&anchors);
    let check = |revoker: &XipIdentity, target: &str| {
        let rev = sign_revoke(target, T0 + 50, revoker).unwrap();
        let snap = snapshot_with(vec![rev], NOW - 5, &w.registry);
        verify_grant(&child, &pol, Some(&snap), NOW)
    };
    // the child's own grantor (the agent) and the root (an ancestor) both can
    assert!(matches!(
        check(&w.agent, &child_id).unwrap_err(),
        GrantError::Revoked(_)
    ));
    assert!(matches!(
        check(&w.owner, &child_id).unwrap_err(),
        GrantError::Revoked(_)
    ));
    // the holder cannot cancel the grant it was given, and a stranger cannot
    assert!(check(&w.sub_agent, &child_id).is_ok());
    assert!(check(&w.other, &child_id).is_ok());
    // revoking the parent revokes what was delegated from it
    assert!(matches!(
        check(&w.owner, &doc_id(&parent)).unwrap_err(),
        GrantError::Revoked(_)
    ));
    // a delegate cannot revoke its parent (it is a descendant, not an ancestor)
    assert!(check(&w.agent, &doc_id(&parent)).is_ok()); // agent is the parent's SUB, not its iss
}

#[test]
fn a_snapshot_must_come_from_a_pinned_distributor_and_carry_valid_revokes() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let rev = sign_revoke(&doc_id(&bytes), T0 + 50, &w.owner).unwrap();
    let signed = sign_snapshot(std::slice::from_ref(&rev), NOW - 5, &w.registry).unwrap();
    // unpinned distributor
    assert!(RevocationSnapshot::verify(&signed, &[w.other.did()], NOW).is_err());
    // a tampered revoke inside makes the snapshot fail as a whole (signature of the outer)
    let text = String::from_utf8(signed).unwrap();
    assert!(RevocationSnapshot::verify(
        text.replacen("xip.revoke\"", "xip.revokx\"", 1).as_bytes(),
        &[w.registry.did()],
        NOW
    )
    .is_err());
    // a revoke with a bad inner signature fails even inside a validly signed snapshot
    let mut broken = String::from_utf8(rev).unwrap();
    let at = broken.find("\"sig\":\"").unwrap() + 7;
    broken.replace_range(
        at..at + 1,
        if &broken[at..at + 1] == "A" { "B" } else { "A" },
    );
    let parsed = sdf::parse(broken.as_bytes()).unwrap();
    let mut o = sdf::Object::new();
    o.insert(
        "type".into(),
        sdf::Value::String("xip.revoke-snapshot".into()),
    );
    o.insert("v".into(), sdf::Value::Int(1));
    o.insert(
        "iss".into(),
        sdf::Value::String(w.registry.did().to_string()),
    );
    o.insert("iat".into(), sdf::Value::Int(NOW - 5));
    o.insert(
        "revokes".into(),
        sdf::Value::Array(vec![sdf::Value::Object(parsed)]),
    );
    let doc = sdf::sign(&grant::registry(), &o, &w.registry).unwrap();
    let bytes2 = sdf::to_jcs(&doc).unwrap();
    assert!(RevocationSnapshot::verify(&bytes2, &[w.registry.did()], NOW).is_err());
}

// ---- presenting -----------------------------------------------------------------------

#[test]
fn a_grant_is_not_a_bearer_token() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let g = verify(&bytes, &w.owner).unwrap();
    let aud = id(9);
    let req = sign_request(
        &g.doc_id,
        aud.did(),
        "nonce-000000000001",
        "op-sha256:aaaa",
        NOW,
        &w.agent,
    )
    .unwrap();
    let ok = verify_request(&req, &g, aud.did(), "op-sha256:aaaa", NOW, 60).unwrap();
    assert_eq!(ok.nonce, "nonce-000000000001");
    // someone who only saw the grant cannot present it
    let stolen = sign_request(
        &g.doc_id,
        aud.did(),
        "nonce-000000000002",
        "op-sha256:aaaa",
        NOW,
        &w.other,
    )
    .unwrap();
    assert!(verify_request(&stolen, &g, aud.did(), "op-sha256:aaaa", NOW, 60).is_err());
    // a request for another enforcer, another grant, or outside the window
    assert!(
        matches!(verify_request(&req, &g, id(8).did(), "op-sha256:aaaa", NOW, 60), Err(GrantError::Request(m)) if m.contains("enforcer"))
    );
    let other_grant = sign_request(
        "sha256:other",
        aud.did(),
        "nonce-000000000003",
        "op-sha256:aaaa",
        NOW,
        &w.agent,
    )
    .unwrap();
    assert!(
        matches!(verify_request(&other_grant, &g, aud.did(), "op-sha256:aaaa", NOW, 60), Err(GrantError::Request(m)) if m.contains("grant"))
    );
    let old = sign_request(
        &g.doc_id,
        aud.did(),
        "nonce-000000000004",
        "op-sha256:aaaa",
        NOW - 1000,
        &w.agent,
    )
    .unwrap();
    assert!(
        matches!(verify_request(&old, &g, aud.did(), "op-sha256:aaaa", NOW, 60), Err(GrantError::Request(m)) if m.contains("window"))
    );
    let short = sign_request(&g.doc_id, aud.did(), "n", "op-sha256:aaaa", NOW, &w.agent).unwrap();
    assert!(verify_request(&short, &g, aud.did(), "op-sha256:aaaa", NOW, 60).is_err());
}

#[test]
fn the_new_types_are_in_the_registry_and_closed() {
    let r = grant::registry();
    for t in [
        "xip.grant",
        "xip.revoke",
        "xip.revoke-snapshot",
        "xip.request",
    ] {
        assert!(r.get(t, 1).is_some(), "{t}");
        assert!(r.get(t, 2).is_none());
    }
}

#[test]
fn a_request_is_bound_to_its_operation_and_the_grants_own_window() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let g = verify(&bytes, &w.owner).unwrap();
    let aud = id(9);
    let nonce = "nonce-00000000000A";
    let req = sign_request(&g.doc_id, aud.did(), nonce, "sha256:op-one", NOW, &w.agent).unwrap();
    assert!(verify_request(&req, &g, aud.did(), "sha256:op-one", NOW, 60).is_ok());
    // the same signed request cannot be attached to another operation
    assert!(
        matches!(verify_request(&req, &g, aud.did(), "sha256:op-two", NOW, 60), Err(GrantError::Request(m)) if m.contains("operation"))
    );
    // a cached Grant is not honoured past its own exp
    let late = g.exp + 1;
    let req_late =
        sign_request(&g.doc_id, aud.did(), nonce, "sha256:op-one", late, &w.agent).unwrap();
    assert!(
        matches!(verify_request(&req_late, &g, aud.did(), "sha256:op-one", late, 60), Err(GrantError::Request(m)) if m.contains("expired"))
    );
}

#[test]
fn extreme_clock_values_do_not_panic() {
    let w = w();
    let bytes = sign_grant(&spec(&w.agent, &["capsule.publish:hello"]), &w.owner).unwrap();
    let anchors = [w.owner.did()];
    let pol = Policy {
        anchors: &anchors,
        snapshot_max_age_secs: 3600,
    };
    for as_of in [i64::MIN, i64::MAX, 0] {
        let r = verify_grant(
            &bytes,
            &pol,
            Some(&RevocationSnapshot::no_revocations(as_of)),
            NOW,
        );
        assert!(r.is_err(), "{as_of}");
    }
    // negative times sign as negative times, with an honest error if out of range
    let mut s = spec(&w.agent, &["capsule.publish:hello"]);
    s.iat = -5;
    s.exp = -1;
    assert!(sign_grant(&s, &w.owner).is_ok());
}
