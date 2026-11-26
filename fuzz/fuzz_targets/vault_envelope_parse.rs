#![no_main]
use libfuzzer_sys::fuzz_target;
use securecore_vault::Envelope;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = Envelope::parse(data) {
        let encoded = envelope.to_bytes().expect("parsed envelope must encode");
        assert_eq!(encoded, data);
        assert_eq!(Envelope::parse(&encoded), Ok(envelope));
    }
});
