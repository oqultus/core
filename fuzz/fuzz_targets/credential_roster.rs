#![no_main]
//! `credential::UnverifiedRoster::parse` must never panic, must accept only
//! exactly-sized rosters with 1..=16 strictly increasing non-zero ids, and
//! must expose consistent entries for everything it accepts.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::credential::{roster_len, UnverifiedRoster, REVISION, ROSTER_MAGIC};
use oqulta_secure_core::Error;

fuzz_target!(|data: &[u8]| {
    match UnverifiedRoster::parse(data) {
        Ok(r) => {
            assert_eq!(&data[..4], &ROSTER_MAGIC);
            assert_eq!(data[4], REVISION);
            assert!((1..=16).contains(&r.len()));
            assert_eq!(Some(data.len()), roster_len(r.len()));
            assert!(r.revision() >= 1);
            assert_eq!(r.revision() == 1, r.previous_commitment() == [0u8; 32]);
            assert!(r.expires_at() > r.issued_at());
            let mut prev: Option<[u8; 16]> = None;
            let mut n = 0;
            for e in r.entries() {
                assert!(e.device_id != [0u8; 16]);
                if let Some(p) = prev {
                    assert!(e.device_id > p);
                }
                prev = Some(e.device_id);
                n += 1;
            }
            assert_eq!(n, r.len());
            assert!(r.entry(r.len()).is_none());
            let _ = r.unverified_signing_input();
            let _ = r.unverified_commitment();
            let _ = format!("{r:?}");
        }
        Err(Error::Malformed | Error::InvalidInput | Error::UnsupportedProtocolVersion(_) | Error::LimitExceeded) => {}
        Err(e) => panic!("unexpected error class {e:?}"),
    }
});
