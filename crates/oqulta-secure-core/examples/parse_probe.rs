//! Differential-testing probe: parse SC-03 structures and print the outcome
//! class, one per input line, so an independent model can be diffed against
//! this crate byte-for-byte. Input lines: `cert <hex>` or `roster <hex>`.
//! Output lines: `OK` or the `Error` variant name. No state, no crypto.

use std::io::{self, BufRead, Write};

use oqulta_secure_core::credential::{UnverifiedCertificate, UnverifiedRoster};
use oqulta_secure_core::Error;

fn class(r: Result<(), Error>) -> &'static str {
    match r {
        Ok(()) => "OK",
        Err(Error::Malformed) => "Malformed",
        Err(Error::UnsupportedProtocolVersion(_)) => "UnsupportedProtocolVersion",
        Err(Error::InvalidInput) => "InvalidInput",
        Err(Error::LimitExceeded) => "LimitExceeded",
        Err(_) => "Other",
    }
}

fn main() {
    let stdin = io::stdin();
    let mut out = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            writeln!(out, "BadLine").expect("stdout");
            continue;
        };
        // A missing hex field is an empty input, which the parsers must refuse.
        let hex = parts.next().unwrap_or("");
        let Ok(bytes) = hex::decode(hex) else {
            writeln!(out, "BadHex").expect("stdout");
            continue;
        };
        let r = match kind {
            "cert" => UnverifiedCertificate::parse(&bytes).map(|_| ()),
            "roster" => UnverifiedRoster::parse(&bytes).map(|_| ()),
            _ => {
                writeln!(out, "BadKind").expect("stdout");
                continue;
            }
        };
        writeln!(out, "{}", class(r)).expect("stdout");
    }
}
