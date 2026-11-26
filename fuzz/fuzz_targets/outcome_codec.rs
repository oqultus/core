#![no_main]
//! `Outcome::decode` must never panic, must enforce the size cap before
//! allocating, and must round-trip through `encode`.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::core::{Outcome, ENVELOPE_VERSION, MAX_OUTCOME_LEN};
use oqulta_secure_core::Error;

fuzz_target!(|data: &[u8]| {
    match Outcome::decode(data) {
        Ok(o) => {
            assert!(data.len() <= MAX_OUTCOME_LEN);
            assert_eq!(data[0], ENVELOPE_VERSION);
            match &o {
                Outcome::Ok(p) => {
                    assert_eq!(data[1], 0x00);
                    assert_eq!(&p[..], &data[2..]);
                }
                Outcome::Err(code) => {
                    assert_eq!(data[1], 0xFF);
                    assert_eq!(data.len(), 3);
                    assert_eq!(data[2], *code);
                }
            }
            assert_eq!(o.encode().unwrap(), data);
            // Debug must redact the payload: it names the length, never the bytes.
            let dbg = format!("{o:?}");
            if let Outcome::Ok(p) = &o {
                assert!(dbg.contains("REDACTED"), "{dbg}");
                if p.len() >= 4 {
                    assert!(!dbg.contains(&format!("{:?}", &p[..4])), "{dbg}");
                }
            }
        }
        Err(Error::LimitExceeded) => assert!(data.len() > MAX_OUTCOME_LEN),
        Err(Error::UnsupportedProtocolVersion(v)) => assert_eq!(data[0], v),
        Err(Error::Malformed) => {
            assert!(data.len() < 2 || (data[1] != 0x00 && !(data[1] == 0xFF && data.len() == 3)));
        }
        Err(e) => panic!("unexpected error class {e:?}"),
    }
});
