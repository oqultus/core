//! RECV-A1: the authentication witness.
//!
//! The reviewer's finding, whose correction
//! criterion offered two routes: *"bind exact authenticated frame, AD and
//! session to downstream use, OR explicitly mark synthetic unchecked
//! assertion and prohibit trusted use"*. Both are taken here, because they
//! close different things — the binding stops a witness being reused, and the
//! restriction stops a witness being mistaken for evidence in the first
//! place.
//!
//! An integration test links as an **external crate**, so this is what an
//! application can and cannot reach.
//!
//! ## What was wrong
//!
//! `Authenticated` held the header and the ciphertext **length**, and its own
//! documentation claimed "one frame's witness cannot be used for another".
//! That claim was false: two frames sharing a header and a ciphertext length
//! produced byte-identical witnesses however much their ciphertext, tag or
//! caller AD differed. `Authenticated::for_frame` was also public and
//! default-build, so any caller could mint a "verified" witness for any frame
//! while nothing in the crate can verify a MAC.
//!
//! ## The honest position on what this proves
//!
//! No provider is admitted, so nothing here authenticates anything. These
//! tests show that a witness is bound to one exact frame and context and that
//! a default build cannot mint one at all. They do **not** show that any MAC
//! was checked, because none was. The tag binding below is sound only under
//! the assumption of a sound MAC, which is the provider's property and is not
//! established.

// Requires `test-support`: the only `Authenticated` constructor is gated
// there, because no provider is admitted and a default build must not be able
// to mint an authentication witness at all (RECV-A1). An integration test is
// an external crate, so `cfg(test)` does not reach it — only the feature
// does. Without the feature this file compiles to nothing, which is correct:
// there is no witness to test.
#![cfg(feature = "test-support")]

use oqulta_dr_lab1::error::LabError;
use oqulta_dr_lab1::header::Header;
use oqulta_dr_lab1::identity::{Revision, SessionId, SESSION_ID_LEN};
use oqulta_dr_lab1::keys::ChainKey;
use oqulta_dr_lab1::profile::{HEADER_DH_LEN, KEY_LEN, MAX_CALLER_AD_LEN};
use oqulta_dr_lab1::receive::{Authenticated, ReceiveSession};
use oqulta_dr_lab1::wire::{decode, encode};

fn sid(seed: u8) -> SessionId {
    SessionId::new([seed; SESSION_ID_LEN])
}
fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
    [seed; HEADER_DH_LEN]
}
fn session(seed: u8) -> ReceiveSession {
    ReceiveSession::with_chain(dh(0xD0), ChainKey::new([0xC0; KEY_LEN]))
        .with_identity(sid(seed), Revision::new(1))
}

/// Encode a frame so a witness can be minted for it.
fn framed(header: &Header, body: &[u8], tag: &[u8; 32]) -> Vec<u8> {
    encode(header, body, tag).expect("frames")
}

// ------------------------------------------- exact frame binding

#[test]
fn a_witness_binds_the_exact_ciphertext_not_merely_its_length() {
    // The reviewer's witness, and the one the old doc comment denied was possible:
    // same header, same length, different bytes.
    let header = Header::new(dh(0xD0), 0, 0);
    let a = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let b = framed(&header, &[0xC2; 16], &[0x7A; 32]);

    let fa = decode(&a).expect("decodes");
    let fb = decode(&b).expect("decodes");
    assert_eq!(fa.ciphertext.len(), fb.ciphertext.len(), "same length");
    assert_eq!(fa.header, fb.header, "same header");

    let wa = Authenticated::unchecked_for_test(sid(0xA1), &fa, &[]).expect("witness");
    let wb = Authenticated::unchecked_for_test(sid(0xA1), &fb, &[]).expect("witness");
    assert_ne!(
        wa, wb,
        "two frames differing only in ciphertext produced one witness"
    );
    assert!(wa.covers(sid(0xA1), &fa, &[]));
    assert!(
        !wa.covers(sid(0xA1), &fb, &[]),
        "a witness for frame A covered frame B"
    );
}

#[test]
fn a_witness_binds_the_tag() {
    let header = Header::new(dh(0xD0), 0, 0);
    let a = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let b = framed(&header, &[0xC1; 16], &[0x7B; 32]);
    let fa = decode(&a).expect("decodes");
    let fb = decode(&b).expect("decodes");

    let wa = Authenticated::unchecked_for_test(sid(0xA1), &fa, &[]).expect("witness");
    assert!(!wa.covers(sid(0xA1), &fb, &[]), "the tag is not bound");
    assert_ne!(
        Authenticated::unchecked_for_test(sid(0xA1), &fb, &[]).expect("witness"),
        wa
    );
}

#[test]
fn a_witness_binds_the_caller_associated_data() {
    // The same authenticated ciphertext under different AD is a different
    // claim: AD is what ties a frame to its context.
    let header = Header::new(dh(0xD0), 0, 0);
    let bytes = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let frame = decode(&bytes).expect("decodes");

    let w = Authenticated::unchecked_for_test(sid(0xA1), &frame, b"context-a").expect("witness");
    assert!(w.covers(sid(0xA1), &frame, b"context-a"));
    for other in [&b""[..], b"context-b", b"context-a "] {
        assert!(
            !w.covers(sid(0xA1), &frame, other),
            "a witness for one AD covered another"
        );
    }
}

#[test]
fn a_witness_binds_the_session() {
    let header = Header::new(dh(0xD0), 0, 0);
    let bytes = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let frame = decode(&bytes).expect("decodes");

    let w = Authenticated::unchecked_for_test(sid(0xA1), &frame, &[]).expect("witness");
    assert!(w.covers(sid(0xA1), &frame, &[]));
    assert!(
        !w.covers(sid(0xB2), &frame, &[]),
        "a witness from one session covered another"
    );
    assert_eq!(w.session(), sid(0xA1));
}

#[test]
fn every_bound_component_is_reported_exactly() {
    let header = Header::new(dh(0xE2), 3, 4);
    let bytes = framed(&header, &[0x55; 32], &[0x66; 32]);
    let frame = decode(&bytes).expect("decodes");
    let w = Authenticated::unchecked_for_test(sid(0x11), &frame, b"ad").expect("witness");

    assert_eq!(w.header(), &header);
    assert_eq!(w.ciphertext(), &[0x55; 32]);
    assert_eq!(w.ciphertext_len(), 32);
    assert_eq!(w.tag(), &[0x66; 32]);
    assert_eq!(w.caller_ad(), b"ad");
}

// ------------------------------------- downstream use is bound too

#[test]
fn accept_refuses_a_witness_minted_for_another_session() {
    // The binding has to reach downstream use, not just sit in the type.
    let s = session(0xA1);
    let header = Header::new(dh(0xD0), 0, 0);
    let bytes = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let frame = decode(&bytes).expect("decodes");

    let foreign = Authenticated::unchecked_for_test(sid(0xB2), &frame, &[]).expect("witness");
    assert_eq!(
        s.accept(foreign, false).unwrap_err(),
        LabError::StageMismatch,
        "a witness from another session reached a plan"
    );

    // The session's own witness is accepted, so the refusal is specific.
    let own = Authenticated::unchecked_for_test(s.session(), &frame, &[]).expect("witness");
    assert!(s.accept(own, false).is_ok());
}

#[test]
fn two_candidates_differing_only_in_ciphertext_have_distinct_tokens() {
    // RECV-A1 reaching the receipt layer. Before the tag was in the token,
    // two frames with one header and one length produced equal tokens, so a
    // receipt for either released the other.
    let s = session(0xA1);
    let header = Header::new(dh(0xD0), 0, 0);
    let a = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let b = framed(&header, &[0xC2; 16], &[0x8B; 32]);
    let fa = decode(&a).expect("decodes");
    let fb = decode(&b).expect("decodes");

    let ca = s
        .accept(
            Authenticated::unchecked_for_test(s.session(), &fa, &[]).expect("witness"),
            false,
        )
        .expect("accepts");
    let cb = s
        .accept(
            Authenticated::unchecked_for_test(s.session(), &fb, &[]).expect("witness"),
            false,
        )
        .expect("accepts");
    assert_ne!(
        ca.token(),
        cb.token(),
        "two distinct frames produced one receive token, so a receipt for \
         either would release the other"
    );
}

// --------------------------------- the constructor is restricted

#[test]
fn the_unchecked_constructor_is_named_and_gated() {
    // "Production constructor restricted" is a property of the source, so it
    // is checked against the source: a `for_frame` that authenticates nothing
    // must not reappear, and the only constructor must stay behind
    // `test-support`.
    let text = include_str!("../src/receive.rs");

    assert!(
        !text.contains("pub fn for_frame("),
        "a default-build `for_frame` constructor is back. It mints a \
         'verified' witness while nothing in this crate can verify a MAC, \
         which is RECV-A1 exactly."
    );

    let at = text
        .find("pub fn unchecked_for_test(")
        .expect("the unchecked constructor still exists");
    let before = &text[..at];
    let gate = before
        .rfind("#[cfg(any(test, feature = \"test-support\"))]")
        .expect("it is gated");
    assert!(
        before.len() - gate < 1200,
        "the nearest test-support gate is {} bytes above \
         `unchecked_for_test`, too far to be the one gating it",
        before.len() - gate
    );

    // And no other constructor exists: anything returning `Self` inside the
    // `Authenticated` impl would be a second route.
    let impl_at = text
        .find("impl Authenticated {")
        .expect("the impl block exists");
    let impl_end = text[impl_at..]
        .find("\n}\n")
        .map_or(text.len(), |o| impl_at + o);
    let body = &text[impl_at..impl_end];
    let constructors = body.matches("-> LabResult<Self>").count() + body.matches("-> Self").count();
    assert_eq!(
        constructors, 1,
        "`Authenticated` has {constructors} constructors; exactly one, \
         gated and named unchecked, is the RECV-A1 position"
    );
}

#[test]
fn an_oversized_caller_ad_is_refused() {
    // Doc 23 caps caller AD at 4096 bytes. The witness is where that enters,
    // so it is checked there rather than trusted to a later layer.
    let header = Header::new(dh(0xD0), 0, 0);
    let bytes = framed(&header, &[0xC1; 16], &[0x7A; 32]);
    let frame = decode(&bytes).expect("decodes");

    let at_limit = vec![0xAD; MAX_CALLER_AD_LEN];
    assert!(Authenticated::unchecked_for_test(sid(0xA1), &frame, &at_limit).is_ok());

    let over = vec![0xAD; MAX_CALLER_AD_LEN + 1];
    assert_eq!(
        Authenticated::unchecked_for_test(sid(0xA1), &frame, &over).unwrap_err(),
        LabError::LimitExceeded
    );
}

#[test]
fn the_witness_does_not_claim_to_authenticate() {
    // The documentation is part of the correction: RECV-A1's second route is
    // to "explicitly mark synthetic unchecked assertion". A future reader who
    // believes this type authenticates would be making the mistake the old
    // doc comment invited, so the marking is asserted rather than assumed.
    let text = include_str!("../src/receive.rs");
    let at = text
        .find("pub struct Authenticated {")
        .expect("the type exists");
    let docs = &text[at.saturating_sub(4000)..at];
    for phrase in [
        "unchecked",
        "No cryptographic provider is admitted",
        "not evidence of authentication",
        "prohibit trusted use",
    ] {
        assert!(
            docs.contains(phrase),
            "the doc comment no longer says {phrase:?}; the type would read \
             as an authentication guarantee it cannot provide"
        );
    }
    // And the old false claim must not return.
    assert!(
        !docs.contains("It is bound to the header and the ciphertext length"),
        "the retracted claim is back"
    );
}
