//! Scope kinds. Each kind has one `validate` and one `covers` rule, implemented
//! once.

/// How an action's scope is interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeKind {
    /// No scope; the action stands alone.
    None,
    /// Absolute path. A scope covers itself and everything below it, segment-wise.
    Path,
    /// `*` (no `/`) and `**` (anything) pattern, used for repo names and the like.
    Glob,
    /// An opaque id; equality.
    Exact,
    /// `did:key:...`; equality.
    Did,
    /// `sha256:<64 lowercase hex>`; equality.
    Sha256,
    /// `host[:port[-port]]`. No port covers every port; a port or range covers
    /// the ports inside it. Host `*` covers every host.
    HostPort,
    /// Gossip topic, `/`-separated; a topic covers itself and the topics below it.
    Topic,
}

const MAX_SCOPE: usize = 192;

fn visible(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SCOPE
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'"')
}

impl ScopeKind {
    /// Is `s` a well-formed scope of this kind? `*` is checked by the caller.
    pub fn validate(self, s: &str) -> bool {
        if !visible(s) {
            return false;
        }
        match self {
            ScopeKind::None => false,
            ScopeKind::Path => path_ok(s),
            ScopeKind::Glob => !s.starts_with('/') && !s.contains("//") && !s.contains(".."),
            ScopeKind::Exact => true,
            ScopeKind::Did => did_ok(s),
            ScopeKind::Sha256 => sha_ok(s),
            ScopeKind::HostPort => hostport(s).is_some() || s.starts_with('/'),
            ScopeKind::Topic => topic_ok(s),
        }
    }

    /// May `s` appear in a *request* (a concrete target)? Patterns and wildcard
    /// hosts are for grants only.
    pub fn concrete(self, s: &str) -> bool {
        match self {
            ScopeKind::Glob => !has_wild(s),
            ScopeKind::HostPort => !s.starts_with('*') && !s.contains('*'),
            _ => true,
        }
    }

    /// Does the grant scope `g` cover the requested scope `r`? Both are already
    /// validated, and neither is `*` (the caller handles that).
    pub fn covers(self, g: &str, r: &str) -> bool {
        match self {
            ScopeKind::None => true,
            ScopeKind::Path => under(g, r, '/'),
            ScopeKind::Topic => under(g, r, '/'),
            ScopeKind::Exact | ScopeKind::Did | ScopeKind::Sha256 => g == r,
            ScopeKind::Glob => glob_covers(g, r),
            ScopeKind::HostPort => hostport_covers(g, r),
        }
    }
}

/// `g` covers `r` if equal, or `r` is below `g` at a `sep` boundary.
fn under(g: &str, r: &str, sep: char) -> bool {
    if g == r || g == "/" {
        return g == r || r.starts_with('/');
    }
    r.len() > g.len() && r.starts_with(g) && r[g.len()..].starts_with(sep)
}

fn path_ok(s: &str) -> bool {
    if !s.starts_with('/') || s.contains('\\') {
        return false;
    }
    if s == "/" {
        return true;
    }
    !s.ends_with('/')
        && s[1..]
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn did_ok(s: &str) -> bool {
    match s.strip_prefix("did:key:") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric()),
        None => false,
    }
}

fn sha_ok(s: &str) -> bool {
    match s.strip_prefix("sha256:") {
        Some(h) => h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        None => false,
    }
}

fn topic_ok(s: &str) -> bool {
    !s.starts_with('/')
        && !s.ends_with('/')
        && s.split('/').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

// ---- glob ----------------------------------------------------------------

fn has_wild(s: &str) -> bool {
    s.contains('*')
}

fn glob_covers(g: &str, r: &str) -> bool {
    if !has_wild(r) {
        return glob_match(g.as_bytes(), r.as_bytes());
    }
    // `r` is itself a pattern (delegation). Sound cases only: equal, `**`, or
    // `g` is `<literal>/**` and `r` stays under that literal.
    if g == r || g == "**" {
        return true;
    }
    match g.strip_suffix("/**") {
        Some(p) if !has_wild(p) => r.starts_with(p) && r[p.len()..].starts_with('/'),
        _ => false,
    }
}

/// `*` matches any run without `/`; a run of two or more `*` matches any run.
/// Dynamic programming over (token, text position): O(pattern x text), no
/// backtracking, so a hostile pattern cannot blow up.
fn glob_match(p: &[u8], t: &[u8]) -> bool {
    let n = t.len();
    let mut cur = alloc::vec![false; n + 1];
    cur[0] = true;
    let mut i = 0;
    while i < p.len() {
        let mut next = alloc::vec![false; n + 1];
        if p[i] == b'*' {
            let mut run = 0;
            while i < p.len() && p[i] == b'*' {
                run += 1;
                i += 1;
            }
            for k in 0..=n {
                next[k] = cur[k] || (k > 0 && next[k - 1] && (run > 1 || t[k - 1] != b'/'));
            }
        } else {
            for k in 0..n {
                if cur[k] && t[k] == p[i] {
                    next[k + 1] = true;
                }
            }
            i += 1;
        }
        cur = next;
    }
    cur[n]
}

// ---- hostport ------------------------------------------------------------

/// `(host, ports)`; `ports` is `None` for "any".
fn hostport(s: &str) -> Option<(&str, Option<(u16, u16)>)> {
    let (host, ports) = match s.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    let host_ok = host == "*"
        || (!host.is_empty()
            && host
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
            && !host.starts_with(['.', '-'])
            && !host.ends_with(['.', '-']));
    if !host_ok {
        return None;
    }
    let ports = match ports {
        None => None,
        Some(p) => {
            let (lo, hi) = match p.split_once('-') {
                Some((a, b)) => (port(a)?, port(b)?),
                None => (port(p)?, port(p)?),
            };
            if lo > hi {
                return None;
            }
            Some((lo, hi))
        }
    };
    Some((host, ports))
}

fn port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match s.parse::<u16>() {
        Ok(0) | Err(_) => None,
        Ok(n) => Some(n),
    }
}

fn hostport_covers(g: &str, r: &str) -> bool {
    match (hostport(g), hostport(r)) {
        (Some((gh, gp)), Some((rh, rp))) => {
            (gh == "*" || gh == rh)
                && match (gp, rp) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some((a, b)), Some((c, d))) => a <= c && d <= b,
                }
        }
        // multiaddr and other opaque forms: equality only
        _ => g == r,
    }
}
