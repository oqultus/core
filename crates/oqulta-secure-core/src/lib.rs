//! # oQulta Secure Core
//!
//! A clean-room, permissively licensed (Apache-2.0 OR MIT) end-to-end
//! encryption core written in pure, `#![forbid(unsafe_code)]` Rust.
//!
//! **Status: development scaffold.** Nothing in this crate is wired into any
//! oQulta release, and nothing here touches production keys, sessions or
//! conversations. It exists so that protocol work can be implemented and
//! tested in isolation while the architecture (ADR, wire specification,
//! threat model) is finalised.
//!
//! ## Design rules
//!
//! * Only established, peer-reviewed primitives, through widely deployed
//!   pure-Rust implementations (`RustCrypto`, dalek-cryptography) whose
//!   upstream audits are referenced, with scope, in
//!   `docs/dependency-inventory.md`. **This crate itself is unaudited.**
//!   X25519 (RFC 7748), Ed25519 (RFC 8032), ChaCha20-Poly1305 (RFC 8439),
//!   HKDF-SHA256 (RFC 5869). Post-quantum hybrid key agreement (ML-KEM-768,
//!   FIPS 203) is a planned addition behind a suite identifier, not a
//!   replacement.
//! * No novel ciphers, no novel handshakes, no "better than Signal" claims.
//! * Specification-only development: no source from `libsignal` or any other
//!   GPL/AGPL implementation has been read, copied or transliterated.
//! * Every secret is a typed newtype that zeroizes on drop and redacts itself
//!   in `Debug` output. This one is a claim about absence, so it is enforced
//!   rather than asserted by hand: `tests/secret_boundary.rs` holds a
//!   reviewed inventory of every secret-bearing type, renders each through
//!   `{:?}` and `{:#?}`, requires a `ZeroizeOnDrop` bound on each, and scans
//!   `src/` for the declarations it can classify. The defect that prompted
//!   it, on 2026-10-18: `WrappedKey` derived `Debug` and printed its whole
//!   wrapped blob — the at-rest ciphertext of a private key, not its
//!   plaintext — while the suite was green. The reviewer's SB-A1
//!   then showed the classifier itself misses fixed-size arrays, aliases and
//!   nested wrappers, so the derive guarantee holds only for declarations the
//!   classifier recognises. That finding is OPEN.
//! * Fail closed: unknown versions, malformed input and failed verification
//!   are errors, never best-effort.
//! * `no_std + alloc` by default-feature opt-out (`--no-default-features`),
//!   so the same core compiles for WASM and embedded binding crates.
//!
//! ## Layout
//!
//! | module          | contents                                                      |
//! |-----------------|---------------------------------------------------------------|
//! | [`error`]              | the single typed [`Error`] enum and [`Result`] alias          |
//! | [`primitives::rng`]    | CSPRNG trait re-exports and the OS entropy source             |
//! | [`primitives::secret`] | zeroizing, redacting secret byte containers                   |
//! | [`primitives::kdf`]    | HKDF-SHA256 extract/expand and domain-separated labelled KDF  |
//! | [`primitives::aead`]   | ChaCha20-Poly1305 seal/open                                   |
//! | [`primitives::keys`]   | Ed25519 identity keys, X25519 agreement keys, key wrapping    |
//! | [`wire`]               | protocol version, opaque suite identifier, envelope header    |
//! | [`ocex`]               | OCEX-1 structural lab framing (separately named; untrusted)   |
//! | [`credential`]         | SC-03 draft-1 certificate/roster structural parsing; unverified |
//! | [`store`]              | CAS-gated session persistence trait (platform-provided)       |
//! | [`core`]               | the `Core` handle, command/outcome envelopes, API traits      |
//!
//! [`primitives`] is a toolbox, not a messaging API: it gives exactly the
//! named primitive and no protocol property. Applications go through
//! [`core`].

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(rust_2018_idioms)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod core;
pub mod credential;
pub mod error;
pub mod ocex;
pub mod primitives;
pub mod store;
pub mod wire;

pub use error::{Error, Result};

/// Semantic version of this crate, from `Cargo.toml`.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Domain-separation prefix mixed into every labelled key derivation.
///
/// Changing this string changes every derived key; it is part of the protocol
/// and bumps with [`wire::ProtocolVersion`], never silently. The value is
/// explicitly experimental: it is not a deployed protocol's label.
pub const DOMAIN: &[u8] = b"oQulta-SecureCore/experimental";
