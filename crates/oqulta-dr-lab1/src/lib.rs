//! # DR-LAB1 — laboratory component, structural prep only
//!
//! Design record 23 freezes an exact parameter table for a
//! classical Double Ratchet laboratory component, DR-LAB1. This crate
//! implements the parts of that table that are **pure structure**: the frozen
//! constants, the 48-byte header, the associated-data construction, the wire
//! framing and its bounds, the counter policy, and the skipped-key budget
//! arithmetic.
//!
//! ## What this crate does NOT do, by construction
//!
//! **It performs no cryptography.** There is no key agreement, no KDF, no
//! cipher, no MAC, and no ratchet step in it. Every cryptographic operation
//! the profile needs is declared as a trait in [`provider`] with **no
//! implementation anywhere in this crate**, so a caller cannot encrypt,
//! decrypt, derive or authenticate anything through it.
//!
//! That is not a convenience; it is the gate. The reviewer's
//! design record 97 records R0 as open — the AES/CBC/padding
//! providers are unselected and the independent byte vectors are `PENDING` —
//! and R1 (build admission) with it. Doc 23 says in terms: *"No new AES/CBC
//! implementation or dependency is authorized before provenance review"* and
//! *"An alternative AEAD requires a separate reviewed profile, not a local
//! shortcut to fit available scaffold primitives."* So the scaffold's
//! ChaCha20-Poly1305 is **not** wired in here, and no AES, CBC, PKCS#7 or
//! standalone HMAC dependency is added.
//!
//! ## Status
//!
//! **Prep, not R2.** Design record 23 permits a Rust implementation of this component
//! only in a separate nonshipping harness after two reviewers other than the
//! author accept these parameters. That acceptance
//! has not happened: the profile's author is recused from approving
//! it. This crate therefore contains only what is safe to write before that
//! ruling — a transcription of a frozen table and the structural logic around
//! it — and it is offered for review, not presented as accepted.
//!
//! Nothing here is reachable from `oqulta_secure_core::core::Core`, and doc 23
//! forbids it being: *"Do not expose it through `Core::execute` or mobile
//! bindings."* The crate is `publish = false` and is not referenced by the
//! core crate, any binding, or the application.
//!
//! ## Why the structural half is worth writing first
//!
//! It is where implementation defects concentrate and where no oracle is
//! needed to find them: header canonicality, the at-boundary acceptance of the
//! 4096-byte caller AD and the 65536-byte plaintext, the exact 96..65632 wire
//! window, checked counter arithmetic with no wrap, and the combined skip
//! budget that doc 23 requires be *"checked before derivation/allocation"* and
//! *"reject without mutation rather than silently evict"*. All of that is
//! testable exhaustively today, and it shortens R2 to wiring the providers in.
//!
//! ## Layout
//!
//! | module       | contents                                                      |
//! |--------------|---------------------------------------------------------------|
//! | [`profile`]  | the frozen doc-23 constants, with the derived relations asserted |
//! | [`error`]    | the lab's own error classes, each tied to the line that demands it |
//! | [`keys`]     | opaque 32-byte key material: zeroizing, redacting, provider-produced |
//! | [`kdf`]      | the KDF chain structure: exact inputs, call order, output splits |
//! | [`header`]   | the exactly-48-byte header and its canonicality rule          |
//! | [`ad`]       | the associated-data construction and the caller-AD cap        |
//! | [`wire`]     | `header48 \|\| ciphertext \|\| tag32` framing and the size window |
//! | [`counter`]  | u64 monotonic checked chain indices; exhaustion, never wrap    |
//! | [`skip`]     | the combined skip budget and the stored-skipped-key ceiling    |
//! | [`skipped`]  | the bounded retained-skipped-key store, keyed on raw DH bytes  |
//! | [`send`]     | commit-before-release sequencing and the durable sending record |
//! | [`receive`]  | tentative receive: authenticate, plan, commit, release plaintext |
//! | [`session`]  | the one sealed record a store commits: root key plus both halves |
//! | [`provider`] | the cryptographic obligations, as traits with no implementation |

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod ad;
pub mod counter;
pub mod error;
pub mod header;
pub mod identity;
pub mod kdf;
pub mod keys;
pub mod profile;
pub mod provider;
pub mod receive;
pub mod send;
pub mod session;
pub mod skip;
pub mod skipped;
pub mod wire;

pub use error::{LabError, LabResult};

/// The architecture document this crate transcribes, for anyone diffing
/// [`profile`] against its source.
pub const PROFILE_SOURCE: &str = "design record 23 (not published), \
     'Precise DR-LAB1 component contract (review candidate)'";

/// Whether any cryptographic provider is wired into this build.
///
/// Always `false`, and a test asserts it. It exists so a reviewer can grep for
/// one symbol instead of reading the whole crate, and so that wiring a
/// provider in without reading [`provider`]'s preconditions fails a test.
pub const ANY_PROVIDER_WIRED: bool = false;
