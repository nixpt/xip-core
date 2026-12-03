//! Gates for private-key custody — the fix for the origin crate's world-readable key file.
//!
//! The carved-from implementation persisted the raw 32-byte Ed25519 private
//! key with `std::fs::write` and set no mode, yielding **0644** under a normal
//! umask, and its load path accepted a key file at any mode. These tests fix
//! that behaviour in place so it cannot regress.
//!
//! ⚠️ Read `THREAT_MODEL.md` for what this does and does not buy: where every
//! agent already shares one uid, `0600` stops nothing. It matters the moment a
//! second uid exists, which is precisely when it is too late to add.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use xip_core::error::ProtoError;
use xip_core::identity::{XipIdentity, KEY_FILE_MODE};

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "xip-core-perm-{tag}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn mode_of(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_generated_key_is_never_group_or_world_readable() {
    let d = scratch("create");
    let p = d.join("identity.key");

    // Control: the umask in effect here is the permissive one that produced
    // the original 0644 bug, so a plain write would fail this test.
    let control = d.join("control.bin");
    std::fs::write(&control, b"x").unwrap();
    let control_mode = mode_of(&control);

    XipIdentity::load_or_generate(&p).unwrap();
    let mode = mode_of(&p);

    assert_eq!(
        mode, KEY_FILE_MODE,
        "private key written with mode {mode:04o}, expected {KEY_FILE_MODE:04o} \
         (a plain write here yields {control_mode:04o})"
    );
    assert_eq!(mode & 0o077, 0, "key is readable outside its owner");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn save_narrows_an_existing_overly_permissive_file() {
    let d = scratch("narrow");
    let p = d.join("identity.key");
    // A key file that already exists at 0644 -- the state the origin crate left
    // behind. OpenOptions::mode only applies on *creation*, so this is the
    // case a naive fix silently misses.
    std::fs::write(&p, [0u8; 32]).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(mode_of(&p), 0o644, "control: fixture is not 0644");

    XipIdentity::generate().save(&p).unwrap();
    assert_eq!(
        mode_of(&p),
        KEY_FILE_MODE,
        "save() left an existing key file at a wider mode"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn load_refuses_a_world_readable_key_rather_than_warning() {
    let d = scratch("refuse");
    let p = d.join("identity.key");
    let identity = XipIdentity::generate();
    identity.save(&p).unwrap();

    // Control: at 0600 it loads, and loads as the same identity.
    let loaded = XipIdentity::load(&p).expect("control: 0600 key must load");
    assert_eq!(loaded.did(), identity.did());

    for bad in [0o644, 0o640, 0o604, 0o666] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(bad)).unwrap();
        match XipIdentity::load(&p) {
            Err(ProtoError::InsecureKeyPermissions { mode, .. }) => {
                assert_eq!(mode, bad, "reported the wrong mode");
            }
            other => panic!("mode {bad:04o} was accepted or misreported: {other:?}"),
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn load_or_generate_does_not_silently_replace_an_insecure_key() {
    let d = scratch("noclobber");
    let p = d.join("identity.key");
    let original = XipIdentity::generate();
    original.save(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();

    // The dangerous failure mode: treating "cannot use this key" as "no key",
    // generating a new one and overwriting the old. That would silently change
    // the node's DID and destroy the only copy of its identity.
    let err = XipIdentity::load_or_generate(&p);
    assert!(
        matches!(err, Err(ProtoError::InsecureKeyPermissions { .. })),
        "load_or_generate must surface the permission error, got {err:?}"
    );
    let still_there = std::fs::read(&p).unwrap();
    assert_eq!(
        still_there,
        original.to_signing_key_bytes(),
        "the existing key was overwritten"
    );
    let _ = std::fs::remove_dir_all(&d);
}
