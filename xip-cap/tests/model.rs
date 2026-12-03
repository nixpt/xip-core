//! Behaviour of the capability model. Every `covers` rule has a positive and a
//! negative case; the negatives are the ones a prefix match would get wrong.

use xip_cap::registry::{self, ACTIONS, LIMITS};
use xip_cap::{CapError, Capability, Decision, GrantSet, Reason, ScopeKind, SetError};

fn cap(s: &str) -> Capability {
    Capability::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}
fn covers(g: &str, r: &str) -> bool {
    cap(g).covers(&cap(r))
}
const SHA: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const SHA2: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000002";

// ---- grammar --------------------------------------------------------------

#[test]
fn parses_and_round_trips() {
    for s in [
        "fs.read:/data",
        "fs.read",
        "fs.*:*",
        "net.connect:example.org:443",
        "net.connect:example.org:8000-8100",
        "net.subscribe:chat/room-1",
        "repo.push:acme/**",
        "task.submit:offer-7",
        "capsule.publish:hello",
        "x-acme.thing:anything",
    ] {
        assert_eq!(cap(s).to_string(), s);
    }
}

#[test]
fn refuses_malformed_and_unregistered() {
    let bad = |s: &str| Capability::parse(s).unwrap_err();
    assert_eq!(bad("fs"), CapError::Shape);
    assert_eq!(bad("fs.read.more"), CapError::Shape);
    assert!(matches!(bad("FS.read"), CapError::BadLabel(_)));
    assert!(matches!(bad("fs.Read"), CapError::BadLabel(_)));
    assert!(matches!(bad("fs."), CapError::BadLabel(_)));
    assert!(matches!(bad("nosuch.read"), CapError::UnknownNamespace(_)));
    assert!(matches!(bad("fs.nosuch"), CapError::UnknownAction(_)));
    // names in use elsewhere but not registered yet fail closed
    assert!(matches!(bad("store.read"), CapError::UnknownNamespace(_)));
    assert!(matches!(bad("x-.thing"), CapError::UnknownNamespace(_)));
    assert_eq!(bad("fs.read:relative/dir"), CapError::BadScope);
    assert_eq!(bad("fs.read:/a/../b"), CapError::BadScope);
    assert_eq!(bad("fs.read:/a//b"), CapError::BadScope);
    assert_eq!(bad("fs.read:/a/"), CapError::BadScope);
    assert_eq!(bad("fs.read:/a\"b"), CapError::BadScope);
    assert_eq!(bad("fs.read:"), CapError::BadScope);
    assert_eq!(bad("infer.run:sha256:abc"), CapError::BadScope);
    assert_eq!(bad("dev.gpu:notadid"), CapError::BadScope);
    assert_eq!(bad("net.connect:a:99999"), CapError::BadScope);
    assert_eq!(bad("net.connect:a:90-80"), CapError::BadScope);
    assert_eq!(bad("net.connect:a:0"), CapError::BadScope);
    assert_eq!(bad("net.*:example.org"), CapError::AmbiguousWildcard);
    assert_eq!(
        bad(&format!("fs.read:/{}", "a".repeat(300))),
        CapError::TooLong
    );
}

#[test]
fn io_file_is_an_alias_of_fs() {
    assert_eq!(cap("io.file.read:/d"), cap("fs.read:/d"));
    assert_eq!(cap("io.file.write:/d").to_string(), "fs.write:/d");
    // only those two exact names; anything else under io.file is refused
    assert!(Capability::parse("io.file.delete:/d").is_err());
    assert!(Capability::parse("io.file.readx:/d").is_err());
}

#[test]
fn every_registry_entry_is_well_formed() {
    for d in ACTIONS {
        assert!(Capability::parse(&format!("{}.{}", d.ns, d.action)).is_ok());
        assert!(!d.meaning.is_empty());
        for i in d.implies {
            assert!(
                registry::action(d.ns, i).is_some(),
                "{}.{} implies unknown {i}",
                d.ns,
                d.action
            );
            assert_eq!(
                registry::action(d.ns, i).unwrap().kind,
                d.kind,
                "implied action needs the same scope kind"
            );
        }
    }
    for l in LIMITS {
        assert!(
            registry::namespace_known(l.ns),
            "limit for unknown namespace {}",
            l.ns
        );
        assert!(registry::limit_known(&format!("{}.{}", l.ns, l.key)));
        assert!(
            l.key.starts_with("max_") || l.key.ends_with("_secs"),
            "unit in the key: {}",
            l.key
        );
    }
    // no duplicate names
    for (i, a) in ACTIONS.iter().enumerate() {
        assert!(ACTIONS[i + 1..]
            .iter()
            .all(|b| (a.ns, a.action) != (b.ns, b.action)));
    }
}

// ---- covers, per scope kind -----------------------------------------------

#[test]
fn path_covers_segment_wise() {
    assert!(covers("fs.read:/data", "fs.read:/data"));
    assert!(covers("fs.read:/data", "fs.read:/data/x/y"));
    assert!(!covers("fs.read:/data", "fs.read:/database"));
    assert!(!covers("fs.read:/data", "fs.read:/"));
    assert!(covers("fs.read:/", "fs.read:/anything"));
    assert!(!covers("fs.read:/data/x", "fs.read:/data"));
}

#[test]
fn write_implies_read_but_not_the_reverse() {
    assert!(covers("fs.write:/d", "fs.read:/d/x"));
    assert!(covers("fs.write:/d", "fs.write:/d/x"));
    assert!(!covers("fs.read:/d", "fs.write:/d"));
    assert!(!covers("fs.write:/d", "fs.list:/d")); // implies only what the table says
    assert!(!covers("fs.write:/d", "fs.read:/e"));
}

#[test]
fn hostport_host_equality_and_port_containment() {
    assert!(covers(
        "net.connect:example.org:443",
        "net.connect:example.org:443"
    ));
    assert!(!covers(
        "net.connect:example.org:443",
        "net.connect:example.org:80"
    ));
    assert!(!covers(
        "net.connect:example.org:443",
        "net.connect:evil-example.org:443"
    ));
    assert!(!covers(
        "net.connect:example.org:443",
        "net.connect:example.org.evil.net:443"
    ));
    assert!(covers(
        "net.connect:example.org",
        "net.connect:example.org:8080"
    )); // no port = any port
    assert!(!covers(
        "net.connect:example.org:443",
        "net.connect:example.org"
    )); // request names no port
    assert!(covers(
        "net.connect:example.org:8000-8100",
        "net.connect:example.org:8050"
    ));
    assert!(covers(
        "net.connect:example.org:8000-8100",
        "net.connect:example.org:8010-8020"
    ));
    assert!(!covers(
        "net.connect:example.org:8000-8100",
        "net.connect:example.org:8090-8200"
    ));
    assert!(covers("net.connect:*", "net.connect:example.org:1"));
}

#[test]
fn topic_covers_below_not_siblings() {
    assert!(covers("net.subscribe:chat", "net.subscribe:chat"));
    assert!(covers("net.subscribe:chat", "net.subscribe:chat/room"));
    assert!(!covers("net.subscribe:chat", "net.subscribe:chatty"));
    assert!(!covers("net.subscribe:chat/room", "net.subscribe:chat"));
}

#[test]
fn equality_kinds() {
    assert!(covers("task.submit:offer-1", "task.submit:offer-1"));
    assert!(!covers("task.submit:offer-1", "task.submit:offer-10"));
    assert!(covers(
        &format!("infer.run:{SHA}"),
        &format!("infer.run:{SHA}")
    ));
    assert!(!covers(
        &format!("infer.run:{SHA}"),
        &format!("infer.run:{SHA2}")
    ));
    assert!(covers("dev.gpu:did:key:z6Mk1", "dev.gpu:did:key:z6Mk1"));
    assert!(!covers("dev.gpu:did:key:z6Mk1", "dev.gpu:did:key:z6Mk12"));
}

#[test]
fn glob_matching_and_delegation_of_patterns() {
    assert!(covers("repo.read:acme/*", "repo.read:acme/web"));
    assert!(!covers("repo.read:acme/*", "repo.read:acme/web/deep")); // * stops at /
    assert!(covers("repo.read:acme/**", "repo.read:acme/web/deep"));
    assert!(!covers("repo.read:acme/**", "repo.read:acmefoo/x"));
    assert!(covers("repo.read:**", "repo.read:any/thing"));
    // a pattern as the request (a child delegating a narrower pattern)
    assert!(covers("repo.read:acme/**", "repo.read:acme/*"));
    assert!(covers("repo.read:acme/*", "repo.read:acme/*"));
    assert!(!covers("repo.read:acme/*", "repo.read:acme/**")); // ** is wider than *
    assert!(!covers("repo.read:acme/web", "repo.read:acme/*"));
    assert!(!covers("repo.read:acme/**", "repo.read:acmefoo/**"));
}

#[test]
fn wildcards_and_omitted_scope() {
    assert!(covers("fs.*:/d", "fs.read:/d/x"));
    assert!(covers("fs.*:/d", "fs.remove:/d/x"));
    assert!(!covers("fs.*:/d", "net.connect:a:1"));
    assert!(covers("fs.read:*", "fs.read:/any/where"));
    assert!(covers("fs.*:*", "fs.write:/any/where"));
    // an omitted scope is nothing, never everything
    assert!(!covers("fs.read", "fs.read:/d"));
    assert!(!covers("net.*:*", "fs.read:/d"));
    // a wildcard scope is not covered by a specific one
    assert!(!covers("fs.read:/d", "fs.read:*"));
    // mixed-kind namespace takes only `*`
    assert!(covers("net.*:*", "net.subscribe:chat"));
    assert!(covers("net.*:*", "net.connect:example.org:443"));
}

#[test]
fn experimental_namespaces_are_opaque_ids() {
    assert!(covers("x-acme.job:j1", "x-acme.job:j1"));
    assert!(!covers("x-acme.job:j1", "x-acme.job:j10"));
    assert!(!covers("x-acme.job:j1", "x-other.job:j1"));
}

#[test]
fn scope_kinds_are_what_the_adr_lists() {
    // one of each kind is in the table, except `none` (no action takes it yet)
    for k in [
        ScopeKind::Path,
        ScopeKind::Glob,
        ScopeKind::Exact,
        ScopeKind::Did,
        ScopeKind::Sha256,
        ScopeKind::HostPort,
        ScopeKind::Topic,
    ] {
        assert!(ACTIONS.iter().any(|d| d.kind == k), "{k:?} unused");
    }
    assert!(!ScopeKind::None.validate("x"));
    assert!(ScopeKind::None.covers("", ""));
}

// ---- sets, narrowing, decide ------------------------------------------------

fn set<'a>(caps: &[&'a str], limits: &[(&'a str, u64)]) -> GrantSet {
    GrantSet::from_parts(caps.iter().copied(), limits.iter().copied()).unwrap()
}

#[test]
fn set_normalizes() {
    let s = set(
        &["fs.read:/d", "fs.write:/d", "fs.read:/d/x", "fs.read:/d"],
        &[],
    );
    assert_eq!(s.caps().len(), 1);
    assert_eq!(s.caps()[0].to_string(), "fs.write:/d");
    // order does not matter
    assert_eq!(
        set(&["fs.write:/d", "fs.read:/d"], &[]),
        set(&["fs.read:/d", "fs.write:/d"], &[])
    );
    // an unrelated cap does not get absorbed
    assert_eq!(set(&["fs.write:/d", "fs.read:/e"], &[]).caps().len(), 2);
}

#[test]
fn set_refuses_bad_input() {
    assert!(matches!(
        GrantSet::from_parts(["fs.read:/d", "nosuch.x"], []),
        Err(SetError::BadCap(1, _))
    ));
    assert!(matches!(
        GrantSet::from_parts(["fs.read:/d"], [("fs.max-bytes", 1)]),
        Err(SetError::UnknownLimit(_))
    ));
    assert!(matches!(
        GrantSet::from_parts([], [("nosuch.max_bytes", 1)]),
        Err(SetError::UnknownLimit(_))
    ));
    assert!(matches!(
        GrantSet::from_parts([], [("fs.max_bytes", 1 << 60)]),
        Err(SetError::LimitTooLarge(_))
    ));
    let many: Vec<String> = (0..300).map(|i| format!("task.submit:o{i}")).collect();
    assert_eq!(
        GrantSet::from_parts(many.iter().map(String::as_str), []).unwrap_err(),
        SetError::TooManyCaps
    );
}

#[test]
fn narrows_caps_and_limits() {
    let parent = set(
        &["fs.write:/d", "net.connect:example.org:443"],
        &[("fs.max_bytes", 100)],
    );
    // narrower caps, limit kept or lowered
    assert!(parent.narrows(&set(&["fs.read:/d/x"], &[("fs.max_bytes", 100)])));
    assert!(parent.narrows(&set(&["fs.read:/d/x"], &[("fs.max_bytes", 5)])));
    // nothing at all is narrower than anything
    assert!(parent.narrows(&set(&[], &[("fs.max_bytes", 1)])));
    // broader cap
    assert!(!parent.narrows(&set(&["fs.write:/"], &[("fs.max_bytes", 100)])));
    assert!(!parent.narrows(&set(
        &["fs.read:/d", "net.connect:example.org:80"],
        &[("fs.max_bytes", 100)]
    )));
    // raised limit, or dropped limit
    assert!(!parent.narrows(&set(&["fs.read:/d"], &[("fs.max_bytes", 101)])));
    assert!(!parent.narrows(&set(&["fs.read:/d"], &[])));
    // a limit the parent lacks may be added
    let open = set(&["fs.write:/d"], &[]);
    assert!(open.narrows(&set(&["fs.read:/d"], &[("fs.max_bytes", 7)])));
    // a set narrows itself
    assert!(parent.narrows(&parent));
}

#[test]
fn decide_denies_by_default() {
    let s = set(
        &["fs.write:/d", "dev.gpu:did:key:z6Mk1"],
        &[("dev.max_calls", 10)],
    );
    let allow = |r: &str, u: &[(&str, u64)]| s.decide(&cap(r), u);
    assert_eq!(allow("fs.read:/d/x", &[]), Decision::Allow);
    assert_eq!(allow("fs.read:/e", &[]), Decision::Deny(Reason::NotCovered));
    assert_eq!(
        allow("net.connect:example.org:443", &[]),
        Decision::Deny(Reason::NotCovered)
    );
    // a request must be concrete and carry the scope its action needs
    assert_eq!(allow("fs.*:/d", &[]), Decision::Deny(Reason::BadRequest));
    assert_eq!(allow("fs.read:*", &[]), Decision::Deny(Reason::BadRequest));
    assert_eq!(allow("fs.read", &[]), Decision::Deny(Reason::BadRequest));
    // limits
    assert_eq!(
        allow("dev.gpu:did:key:z6Mk1", &[("dev.max_calls", 10)]),
        Decision::Allow
    );
    assert_eq!(
        allow("dev.gpu:did:key:z6Mk1", &[("dev.max_calls", 11)]),
        Decision::Deny(Reason::LimitExceeded("dev.max_calls".into()))
    );
    // usage under a key nobody registered is refused, even if the set has no limit on it
    assert_eq!(
        allow("fs.read:/d", &[("fs.bogus", 1)]),
        Decision::Deny(Reason::UnknownLimit("fs.bogus".into()))
    );
    // a registered limit the set does not carry does not limit
    assert_eq!(
        allow("fs.read:/d", &[("fs.max_bytes", 1 << 40)]),
        Decision::Allow
    );
    // an empty set allows nothing
    assert_eq!(
        GrantSet::new().decide(&cap("fs.read:/d"), &[]),
        Decision::Deny(Reason::NotCovered)
    );
}

#[test]
fn a_bare_set_is_an_authority() {
    use xip_cap::Authority;
    let s = set(&["task.submit:offer-1"], &[]);
    assert!(s
        .authorize("did:key:zX", &cap("task.submit:offer-1"), &[])
        .is_allow());
    assert!(!s
        .authorize("did:key:zX", &cap("task.submit:offer-2"), &[])
        .is_allow());
}

// ---- review fixes (reviewer at eb1896a) ---------------------------------------

#[test]
fn hostile_globs_finish_fast() {
    // `**a` x40 then `**b` against a long run of `a`: exponential with a
    // backtracking matcher. Must return promptly (and be a clean "no").
    let pat = format!("repo.read:{}**b", "**a".repeat(40));
    let g = cap(&pat);
    let r = cap(&format!("repo.read:{}", "a".repeat(80)));
    let t = std::time::Instant::now();
    assert!(!g.covers(&r));
    let many = set(&[&pat], &[]);
    assert!(many.narrows(&many));
    assert!(
        t.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
    // and the matcher still matches
    assert!(covers("repo.read:a*b*c", "repo.read:aXXbYYc"));
    assert!(!covers("repo.read:a*b*c", "repo.read:aXX/bYYc"));
    assert!(covers("repo.read:a**c", "repo.read:aXX/bYYc"));
    assert!(!covers("repo.read:a*b", "repo.read:a"));
}

#[test]
fn requests_must_not_carry_patterns_or_wildcard_hosts() {
    let s = set(&["net.connect:*:80", "repo.push:**"], &[]);
    let d = |r: &str| s.decide(&cap(r), &[]);
    assert_eq!(d("net.connect:*:80"), Decision::Deny(Reason::BadRequest));
    assert_eq!(d("repo.push:**"), Decision::Deny(Reason::BadRequest));
    assert_eq!(d("repo.push:acme/*"), Decision::Deny(Reason::BadRequest));
    // concrete targets under the same grants are fine
    assert_eq!(d("net.connect:example.org:80"), Decision::Allow);
    assert_eq!(d("repo.push:acme/web"), Decision::Allow);
}

#[test]
fn limits_cannot_be_skipped_by_leaving_usage_out() {
    let s = set(
        &["fs.read:/a", "dev.gpu:did:key:z6Mk1"],
        &[("fs.max_bytes", 5)],
    );
    let r = cap("fs.read:/a/b");
    assert_eq!(
        s.decide(&r, &[]),
        Decision::Deny(Reason::UsageMissing("fs.max_bytes".into()))
    );
    assert_eq!(s.decide(&r, &[("fs.max_bytes", 5)]), Decision::Allow);
    // repeated keys add up
    assert_eq!(
        s.decide(&r, &[("fs.max_bytes", 3), ("fs.max_bytes", 3)]),
        Decision::Deny(Reason::LimitExceeded("fs.max_bytes".into()))
    );
    // another namespace's limit does not apply, and its usage key is not accepted
    assert_eq!(
        s.decide(&cap("dev.gpu:did:key:z6Mk1"), &[]),
        Decision::Allow
    );
    assert_eq!(
        s.decide(&r, &[("fs.max_bytes", 1), ("dev.max_bytes", 1)]),
        Decision::Deny(Reason::BadRequest)
    );
}

#[test]
fn backslash_is_not_a_path_character() {
    assert_eq!(
        Capability::parse("fs.read:/a\\..\\b").unwrap_err(),
        CapError::BadScope
    );
}
