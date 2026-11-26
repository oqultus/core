#![no_main]
//! `ocex::Frame::decode` must never panic, must accept exactly the documented
//! grammar, and must round-trip every accepted frame byte-exactly.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::ocex::{Frame, Kind, HEADER_LEN, LAB_SUITES, MAX_PAYLOAD_LEN, MAGIC, REVISION};
use oqulta_secure_core::Error;

fuzz_target!(|data: &[u8]| {
    match Frame::decode(data) {
        Ok(f) => {
            assert!(data.len() >= HEADER_LEN + 1 && data.len() <= HEADER_LEN + MAX_PAYLOAD_LEN);
            assert_eq!(&data[..4], &MAGIC);
            assert_eq!(data[4], REVISION);
            assert_eq!(Kind::from_byte(data[5]).unwrap(), f.kind);
            assert!(LAB_SUITES.contains(&f.suite));
            assert_eq!(f.payload, &data[HEADER_LEN..]);
            assert_eq!(f.encode().unwrap(), data);
            assert_eq!(&data[..32], &f.authenticated_prefix());
            let dbg = format!("{f:?}");
            assert!(dbg.contains("bytes]"));
        }
        Err(Error::Malformed) => {
            // short header, bad magic, zero length, truncation or trailing
            assert!(
                data.len() < HEADER_LEN
                    || data[..4] != MAGIC
                    || u32::from_be_bytes([data[32], data[33], data[34], data[35]]) == 0
                    || data.len() != HEADER_LEN + u32::from_be_bytes([data[32], data[33], data[34], data[35]]) as usize
            );
        }
        Err(Error::UnsupportedProtocolVersion(v)) => assert!(data.len() >= HEADER_LEN && data[4] == v && v != REVISION),
        Err(Error::InvalidInput) => {
            assert!(data.len() >= HEADER_LEN);
            let suite = u16::from_be_bytes([data[6], data[7]]);
            assert!(Kind::from_byte(data[5]).is_err() || !LAB_SUITES.contains(&suite));
        }
        Err(Error::LimitExceeded) => {
            assert!(data.len() >= HEADER_LEN);
            assert!(u32::from_be_bytes([data[32], data[33], data[34], data[35]]) as usize > MAX_PAYLOAD_LEN);
        }
        Err(e) => panic!("unexpected error class {e:?}"),
    }
});
