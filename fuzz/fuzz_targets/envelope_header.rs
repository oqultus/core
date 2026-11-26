#![no_main]
//! `EnvelopeHeader::decode` must never panic, must accept exactly the
//! documented version byte, and must round-trip whatever it accepts.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::wire::{EnvelopeHeader, ProtocolVersion};
use oqulta_secure_core::Error;

fuzz_target!(|data: &[u8]| {
    match EnvelopeHeader::decode(data) {
        Ok((h, rest)) => {
            assert_eq!(h.version, ProtocolVersion::CURRENT);
            assert_eq!(&h.encode()[..], &data[..EnvelopeHeader::LEN]);
            assert_eq!(rest, &data[EnvelopeHeader::LEN..]);
        }
        Err(Error::Malformed) => assert!(data.len() < EnvelopeHeader::LEN),
        Err(Error::UnsupportedProtocolVersion(v)) => {
            assert_eq!(data[0], v);
            assert_ne!(v, ProtocolVersion::CURRENT.to_byte());
        }
        Err(e) => panic!("unexpected error class {e:?}"),
    }
});
