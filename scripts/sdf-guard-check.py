#!/usr/bin/env python3
"""Guard-removal check for xip_core::sdf.

For each guard: patch it out of the source, run the test that pins it, and
require that test to FAIL; then restore the file from git. A guard whose test
still passes with the guard removed is not actually tested, and the script
exits non-zero.

Run from the crate root with a clean worktree:  python3 -I scripts/sdf-guard-check.py
"""
import subprocess
import sys

GUARDS = [
    (
        "duplicate members (lax parser keeps the last)",
        "src/sdf/json.rs",
        "if obj.contains_key(&key) {",
        "if false && obj.contains_key(&key) {",
        ["--test", "sdf_vectors", "n4_duplicate_member"],
    ),
    (
        "floats (lax parser truncates 1791288000.0 to an integer)",
        "src/sdf/json.rs",
        """        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(JsonError::Float);
        }""",
        """        let int_end = self.i;
        while matches!(self.peek(), Some(b'.' | b'e' | b'E' | b'+' | b'0'..=b'9')) {
            self.i += 1;
        }
        let digits_end_override = int_end;""",
        ["--test", "sdf_vectors", "n5_float"],
        # The integer is then read from start..int_end.
        ("let text = std::str::from_utf8(&self.s[start..self.i])",
         "let text = std::str::from_utf8(&self.s[start..digits_end_override])"),
    ),
    (
        "lone surrogates (lax parser substitutes U+FFFD)",
        "src/sdf/json.rs",
        """                                    if !self.s[self.i..].starts_with(b"\\\\u") {
                                        return Err(JsonError::LoneSurrogate);
                                    }""",
        """                                    if !self.s[self.i..].starts_with(b"\\\\u") {
                                        out.push('\\u{fffd}');
                                        continue;
                                    }""",
        ["--test", "sdf_vectors", "n9_lone_surrogate_does_not_alias"],
    ),
    (
        "base64url canonicality (unused bits + re-encode check)",
        "src/sdf/encoding.rs",
        "if n != 64 || acc != 0 {",
        "if n != 64 {",
        ["--test", "sdf_vectors", "n7_non_canonical_signature_string"],
        ("if b64url_encode(&out) != s {", "if false && b64url_encode(&out) != s {"),
    ),
    (
        "verify_strict (replaced by non-strict Verifier::verify)",
        "src/sdf/verify.rs",
        "key.verify_strict(&input, &Signature::from_bytes(&raw))",
        "ed25519_dalek::Verifier::verify(&key, &input, &Signature::from_bytes(&raw))",
        ["--test", "sdf_vectors", "strict_verify_rejects_small_order_r"],
    ),
    (
        "weak-key rejection",
        "src/sdf/encoding.rs",
        "if vk.is_weak() {",
        "if false && vk.is_weak() {",
        ["--test", "sdf_vectors", "n1_weak_key_universal_forgery_is_rejected"],
    ),
    (
        "weak-key rejection AND verify_strict together (N1 forgery accepted)",
        "src/sdf/encoding.rs",
        "if vk.is_weak() {",
        "if false && vk.is_weak() {",
        ["--test", "sdf_vectors", "n1_forgery_fails_even_if_a_caller_pins_the_weak_did"],
        None,
        ("src/sdf/verify.rs",
         "key.verify_strict(&input, &Signature::from_bytes(&raw))",
         "ed25519_dalek::Verifier::verify(&key, &input, &Signature::from_bytes(&raw))"),
    ),
    (
        "`by` authorisation (single mode: by must equal iss)",
        "src/sdf/verify.rs",
        "if signers.len() != 1 || signers[0] != iss {",
        "if signers.len() != 1 {",
        ["--test", "sdf_vectors", "n8_signed_by_someone_else"],
    ),
    (
        "unknown version (lax: fall back to v1's schema)",
        "src/sdf/verify.rs",
        "let schema = registry.get(expected, v).ok_or(SdfError::UnknownVersion)?;",
        "let schema = registry\n        .get(expected, v)\n        .or_else(|| registry.get(expected, 1))\n        .ok_or(SdfError::UnknownVersion)?;",
        ["--test", "sdf_vectors", "n6_unknown_version"],
    ),
    # Review fixes (vega on PR #6).
    (
        "F1: threshold-rotate old == iss (P's maintainers re-point Q's root)",
        "src/sdf/verify.rs",
        """        Anchoring::ThresholdRotate => {
            old_is_iss(c)?;""",
        """        Anchoring::ThresholdRotate => {""",
        ["--test", "sdf_rules", "threshold_rotate_old_must_be_iss"],
    ),
    (
        "F3: embedded cert nbf checked at now",
        "src/sdf/verify.rs",
        "if checked.embedded_nbf.is_some_and(|n| n > now) {",
        "if false && checked.embedded_nbf.is_some_and(|n| n > now) {",
        ["--test", "sdf_rules", "embedded_cert_nbf_is_checked_at_now"],
    ),
    (
        "F5: sign() runs the cosigner-list checks (lax: empty/duplicate lists sign)",
        "src/sdf/mod.rs",
        "let cos = verify::cosigners(&payload, cosigners_member)?;",
        """let cos: Vec<&str> = match payload.get(cosigners_member) {
                Some(Value::String(d)) => vec![d.as_str()],
                Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };""",
        ["--test", "sdf_rules", "sign_refuses_what_verify_refuses_for_cosigner_lists"],
    ),
    (
        "F5: sign() refuses iss listed as its own cosigner",
        "src/sdf/mod.rs",
        "if cos.contains(&iss) {",
        "if false && cos.contains(&iss) {",
        ["--test", "sdf_rules", "sign_refuses_what_verify_refuses_for_cosigner_lists"],
    ),
    (
        "XIP-1: an issuer member other than iss only on single-signer types",
        "src/sdf/registry.rs",
        "|| s.mode != SignerMode::Single",
        "|| false",
        ["--test", "sdf_rules", "issuer_member_registration_rules"],
    ),
    (
        "XIP-1: an envelope's xip version is checked (xip is not in the v1 document)",
        "src/envelope.rs",
        "if self.xip != XIP_PROTOCOL_VERSION {",
        "if false && self.xip != XIP_PROTOCOL_VERSION {",
        ["--test", "xip1_envelope", "every_field_is_signed"],
    ),
    (
        "review S1: a token time with a sub-second part is refused (SDF/1 signs whole seconds)",
        "src/capability.rs",
        "if t.is_some_and(|t| t.timestamp_subsec_nanos() != 0) {",
        "if false && t.is_some_and(|t| t.timestamp_subsec_nanos() != 0) {",
        ["--test", "xip1_cap", "sub_second_times_are_dropped_at_sign_and_refused_at_verify"],
    ),
    (
        "review S2: a legacy envelope outside its time window is refused (ts/nonce shift)",
        "src/envelope.rs",
        "if older_than(now.timestamp(), self.ts, LEGACY_ENVELOPE_MAX_SKEW_SECS) {",
        "if false && older_than(now.timestamp(), self.ts, LEGACY_ENVELOPE_MAX_SKEW_SECS) {",
        ["--test", "xip1_envelope", "a_legacy_envelope_is_refused_outside_its_time_window"],
    ),
]


def patch(path, old, new):
    src = open(path).read()
    if src.count(old) != 1:
        sys.exit(f"guard text not found exactly once in {path}: {old!r}")
    open(path, "w").write(src.replace(old, new))


def restore(paths):
    subprocess.run(["git", "checkout", "--", *paths], check=True)


def main():
    if subprocess.run(["git", "diff", "--quiet", "--", "src"]).returncode != 0:
        sys.exit("src/ has uncommitted changes; commit or stash them first")
    failures = 0
    for g in GUARDS:
        name, path, old, new, test = g[:5]
        extra = g[5] if len(g) > 5 else None
        other = g[6] if len(g) > 6 else None
        touched = [path]
        try:
            patch(path, old, new)
            if extra:
                patch(path, *extra)
            if other:
                patch(*other)
                touched.append(other[0])
            r = subprocess.run(
                ["cargo", "test", "-q", *test],
                capture_output=True,
                text=True,
            )
        finally:
            restore(touched)
        out = r.stdout + r.stderr
        panic = next(
            (line.strip() for line in out.splitlines() if "panicked at" in line), ""
        )
        detail = [
            line.strip()
            for line in out.splitlines()
            if line.strip().startswith(("left:", "right:", "called `Result"))
        ]
        if r.returncode == 0:
            failures += 1
            print(f"NOT PINNED  {name}: {' '.join(test[2:])} still passes")
        else:
            print(f"guard removed -> FAILS  {name}")
            print(f"    test: {test[1]}::{test[2]}")
            if panic:
                print(f"    {panic}")
            for d in detail[:2]:
                print(f"    {d[:200]}")
    # And with every guard restored, the suite is green again.
    r = subprocess.run(["cargo", "test", "-q"], capture_output=True, text=True)
    print("restored -> " + ("PASS" if r.returncode == 0 else "FAIL"))
    tail = [line for line in r.stdout.splitlines() if line.startswith("test result")]
    for line in tail or [r.stderr[-400:]]:
        print("    " + line)
    sys.exit(1 if failures or r.returncode else 0)


main()
