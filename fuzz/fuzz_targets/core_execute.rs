#![no_main]
//! `Core::execute` must always return a decodable outcome, must never reach
//! the platform providers for an unratified capability, and must never
//! return `Ok` while no protocol is implemented.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::core::{Core, Outcome};
use oqulta_secure_core::primitives::keys::KeyWrap;
use oqulta_secure_core::store::{
    Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SessionId, SessionStore,
};
use oqulta_secure_core::{Error, Result};
use zeroize::Zeroizing;

struct Untouchable;
impl SessionStore for Untouchable {
    fn load(&self, _: &SessionId) -> Result<Option<Record>> {
        panic!("store reached")
    }
    fn commit(&mut self, _: &SessionId, _: Option<Revision>, _: Commit<'_>) -> Result<CommitOutcome> {
        panic!("store reached")
    }
    fn pending_outbound(&self, _: &SessionId) -> Result<Vec<Outbound>> {
        panic!("store reached")
    }
    fn ack_outbound(&mut self, _: &SessionId, _: RequestId) -> Result<()> {
        panic!("store reached")
    }
    fn pending_events(&self, _: &SessionId) -> Result<Vec<Event>> {
        panic!("store reached")
    }
    fn ack_events(&mut self, _: &SessionId, _: u64) -> Result<()> {
        panic!("store reached")
    }
    fn delete(&mut self, _: &SessionId, _: Revision) -> Result<()> {
        panic!("store reached")
    }
}
impl KeyWrap for Untouchable {
    fn wrap(&self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("wrapper reached")
    }
    fn unwrap(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        panic!("wrapper reached")
    }
}

fuzz_target!(|data: &[u8]| {
    let mut facade = Core::new(Untouchable, Untouchable);
    let out = facade.execute(data);
    match Outcome::decode(&out).expect("outcome must decode") {
        Outcome::Ok(p) => {
            assert_eq!(data, &[0x01, 0x01], "Ok only for the Capabilities query");
            assert_eq!(p.len(), 8);
        }
        Outcome::Err(code) => {
            let allowed = [
                Error::Malformed.code(),
                Error::InvalidInput.code(),
                Error::UnsupportedCapability.code(),
                Error::UnsupportedProtocolVersion(0).code(),
                Error::LimitExceeded.code(),
            ];
            assert!(allowed.contains(&code), "unexpected code {code}");
        }
    }
});
