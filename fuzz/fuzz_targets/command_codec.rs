#![no_main]
//! `Command::decode` must never panic, must enforce the size cap before
//! anything else, and must round-trip through `encode`.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::core::{Command, CommandKind, ENVELOPE_VERSION, MAX_COMMAND_LEN};
use oqulta_secure_core::Error;

fuzz_target!(|data: &[u8]| {
    match Command::decode(data) {
        Ok(cmd) => {
            assert!(data.len() <= MAX_COMMAND_LEN);
            assert_eq!(data[0], ENVELOPE_VERSION);
            assert_eq!(CommandKind::from_byte(data[1]).unwrap(), cmd.kind);
            assert_eq!(cmd.payload, &data[2..]);
            assert_eq!(cmd.encode().unwrap(), data);
            // Debug must not reproduce the payload.
            let dbg = format!("{cmd:?}");
            assert!(dbg.contains("REDACTED"));
            if cmd.payload.len() >= 4 {
                assert!(!dbg.contains(&format!("{:?}", &cmd.payload[..4])));
            }
        }
        Err(Error::LimitExceeded) => assert!(data.len() > MAX_COMMAND_LEN),
        Err(Error::Malformed) => assert!(data.len() < 2),
        Err(Error::UnsupportedProtocolVersion(v)) => assert_eq!(data[0], v),
        Err(Error::InvalidInput) => assert!(CommandKind::from_byte(data[1]).is_err()),
        Err(e) => panic!("unexpected error class {e:?}"),
    }
});
