//! The runtime core version is the release tag's version: an app checks
//! `core_version()` to know which frozen core it runs. Bumped with every core tag
//! (v0.2.2: ctutils 0.4.4, RUSTSEC-2026-0385; v0.3.0-rc.1: group chats, profile 0.3; rc.2: wedge detection), so a build of v0.2.1 and one of
//! v0.2.2 can never report the same version.
#![allow(clippy::unwrap_used, missing_docs)]

use securecore_ffi::{ciphersuite_id, core_version, profile_version};

#[test]
fn core_version_is_the_release_tag_version() {
    assert_eq!(core_version(), "0.3.0-rc.9");
    // Profile 0.3 (group chats); the crate version moves with the next core tag.
    assert_eq!(profile_version(), "oqulta-mls-profile/0.3.3");
    assert_eq!(ciphersuite_id(), 0x004E);
}
