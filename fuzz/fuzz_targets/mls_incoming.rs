//! SecureCore `process_incoming`: every byte string the relay can deliver to a device goes through
//! it (Welcome, PrivateMessage, and everything the profile refuses). It must return an error, never
//! panic, abort or allocate without bound, for any input. One device identity is reused across
//! iterations (key generation per input would dominate the run); state is a fresh provider of the
//! shipping shape (RustCrypto inside `ProfileCrypto`).
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
#[path = "../support/guarded_provider.rs"]
mod guarded_provider;
use securecore_core::DeviceIdentity;

static IDENTITY: OnceLock<DeviceIdentity> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let identity = IDENTITY.get_or_init(|| DeviceIdentity::generate().expect("identity"));
    let provider = guarded_provider::Guarded::new();
    let expected = [vec![0u8; 32]];
    let _ = securecore_core::process_incoming(&provider, identity, data, &expected);
});
