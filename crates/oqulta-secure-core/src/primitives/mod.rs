//! Cryptographic building blocks. **Not a messaging API.**
//!
//! Everything here is a thin, typed wrapper over an established implementation
//! of a standardised primitive, verified against the standard's own test
//! vectors in `tests/kat_*.rs`. Calling these directly gives you exactly
//! that primitive and nothing more: no session, no ratchet, no replay
//! protection, no identity binding, no forward secrecy. Those properties are
//! what the protocol layer behind [`crate::core::Core`] exists to provide,
//! and that layer is not ratified yet.
//!
//! Application and binding code must go through [`crate::core`]. This module
//! is public so that the KATs, the protocol layer, and reviewers can reach
//! the primitives by name.

pub mod aead;
pub mod kdf;
pub mod keys;
pub mod rng;
pub mod secret;

// Executable conformance contract for the platform key-wrapping boundary.
// Opt-in (`test-support`), so adapter crates can run it against a real
// provider. Passing it is not provider approval; see the module's own docs.
// Deliberately a `//` comment, not `///`: an outer doc here would be
// concatenated with the module's inner docs and its intra-doc links resolved
// in *this* module's scope, where `KeyWrap` is not imported.
#[cfg(any(test, feature = "test-support"))]
pub mod wrap_conformance;
