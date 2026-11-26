//! SecureCore `validate_peer_key_package`: a KeyPackage fetched from the relay directory is
//! attacker-controlled (a malicious relay can serve anything). Must fail closed without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
#[path = "../support/guarded_provider.rs"]
mod guarded_provider;

fuzz_target!(|data: &[u8]| {
    let provider = guarded_provider::Guarded::new();
    let _ = securecore_core::validate_peer_key_package(&provider, data, &[0u8; 32]);
});
