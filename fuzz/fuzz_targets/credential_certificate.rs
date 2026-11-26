#![no_main]
//! `credential::UnverifiedCertificate::parse` must never panic, must accept
//! only 177-byte inputs with the documented header, and must expose
//! consistent bytes for everything it accepts.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::credential::{UnverifiedCertificate, CERT_LEN, CERT_MAGIC, CERT_UNSIGNED_LEN, REVISION};
use oqulta_secure_core::Error;

fuzz_target!(|data: &[u8]| {
    match UnverifiedCertificate::parse(data) {
        Ok(c) => {
            assert_eq!(data.len(), CERT_LEN);
            assert_eq!(&data[..4], &CERT_MAGIC);
            assert_eq!(data[4], REVISION);
            assert!(c.device_id() != [0u8; 16]);
            assert!(c.issuance_revision() >= 1);
            assert!(c.not_after() > c.not_before());
            assert_eq!(&c.unverified_signing_input()[20..], &data[..CERT_UNSIGNED_LEN]);
            assert_eq!(c.unverified_signature()[..], data[CERT_UNSIGNED_LEN..]);
            let _ = c.unverified_commitment();
            let _ = format!("{c:?}");
        }
        Err(Error::Malformed | Error::InvalidInput | Error::UnsupportedProtocolVersion(_)) => {}
        Err(e) => panic!("unexpected error class {e:?}"),
    }
});
