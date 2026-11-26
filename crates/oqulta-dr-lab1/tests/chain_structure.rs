//! Conformance of the KDF chain structure to doc 23's invocation contract.
//!
//! The derivations themselves are provider calls and no provider exists — R0
//! and R1 are open. But *what the provider is asked for* is something this
//! crate decides, and getting it wrong is a protocol defect no amount of
//! cryptographic strength recovers from. So the provider here is a
//! **recorder**: it logs every call and returns a trivially predictable
//! pattern, and these tests assert the arguments and the order.
//!
//! ## The stub is emphatically not cryptography
//!
//! [`CallRecorder`]'s "HKDF" ignores its salt, its IKM and its info string
//! entirely and returns a function of the output length alone;
//! `the_stub_is_not_cryptography` asserts exactly that, so no reader can
//! mistake these tests for validation of HKDF or HMAC. Nothing here says the
//! derivations are correct. They say the right bytes are handed to the right
//! call in the right order, which is the half that can be settled now.
//!
//! The stub lives in `tests/` rather than `src/` on purpose: the inertness
//! guard in `no_provider_is_admitted.rs` scans `src/` for any provider
//! implementation and must keep finding none.

use std::cell::RefCell;

use oqulta_dr_lab1::error::{LabError, LabResult};
use oqulta_dr_lab1::kdf::{
    chain_step, message_key_material, root_step, split_encryption_output, split_root_output,
};
use oqulta_dr_lab1::keys::{ChainKey, MessageKey, RootKey, SharedSecret};
use oqulta_dr_lab1::profile::{
    CIPHER_KEY_LEN, ENCRYPTION_KDF_INFO, ENCRYPTION_KDF_OUTPUT_LEN, IV_LEN, KDF_RK_INFO,
    KDF_RK_OUTPUT_LEN, KEY_LEN, MAC_KEY_LEN,
};
use oqulta_dr_lab1::provider::{KdfProvider, MacProvider};
use zeroize::Zeroizing;

/// One recorded provider call.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Hkdf {
        salt: Vec<u8>,
        ikm: Vec<u8>,
        info: Vec<u8>,
        out_len: usize,
    },
    Hmac {
        key: Vec<u8>,
        message: Vec<u8>,
    },
}

/// **NOT CRYPTOGRAPHY.** Records calls and returns predictable bytes.
#[derive(Default)]
struct CallRecorder {
    calls: RefCell<Vec<Call>>,
}

impl CallRecorder {
    fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }

    fn hkdf_calls(&self) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| matches!(c, Call::Hkdf { .. }))
            .collect()
    }

    /// The pattern the stub writes: a function of position only.
    fn pattern(index: usize) -> u8 {
        u8::try_from(index % 256).unwrap_or(0) ^ 0xA5
    }
}

impl KdfProvider for CallRecorder {
    fn hkdf_sha256(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> LabResult<()> {
        self.calls.borrow_mut().push(Call::Hkdf {
            salt: salt.to_vec(),
            ikm: ikm.to_vec(),
            info: info.to_vec(),
            out_len: out.len(),
        });
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = Self::pattern(index);
        }
        Ok(())
    }
}

impl MacProvider for CallRecorder {
    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> LabResult<[u8; 32]> {
        self.calls.borrow_mut().push(Call::Hmac {
            key: key.to_vec(),
            message: message.to_vec(),
        });
        // A function of the input byte, so a test can tell which call an
        // output came from. Not a MAC.
        Ok([*message.first().unwrap_or(&0); 32])
    }

    fn verify(&self, key: &[u8], message: &[u8], _tag: &[u8; 32]) -> LabResult<()> {
        self.calls.borrow_mut().push(Call::Hmac {
            key: key.to_vec(),
            message: message.to_vec(),
        });
        // Verifies nothing.
        Ok(())
    }
}

fn root() -> RootKey {
    RootKey::new([0x11; KEY_LEN])
}
fn dh() -> SharedSecret {
    SharedSecret::from_provider([0x22; KEY_LEN]).expect("non-zero")
}
fn chain() -> ChainKey {
    ChainKey::new([0x33; KEY_LEN])
}

#[test]
fn the_stub_is_not_cryptography() {
    // Its "HKDF" output depends on nothing but the requested length, which is
    // asserted here so these tests cannot be read as validating a KDF.
    let recorder = CallRecorder::default();
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    recorder
        .hkdf_sha256(b"salt-one", b"ikm-one", b"info-one", &mut a)
        .unwrap();
    recorder
        .hkdf_sha256(b"completely-different", b"different", b"different", &mut b)
        .unwrap();
    assert_eq!(
        a, b,
        "the stub's output varied with its inputs; it is meant to be inert"
    );
}

#[test]
fn the_root_step_calls_the_kdf_exactly_once_with_doc_23s_arguments() {
    let recorder = CallRecorder::default();
    let (new_root, new_chain) = root_step(&recorder, &root(), &dh()).unwrap();

    assert_eq!(
        recorder.calls(),
        vec![Call::Hkdf {
            salt: root().expose().to_vec(),
            ikm: dh().expose().to_vec(),
            info: KDF_RK_INFO.to_vec(),
            out_len: KDF_RK_OUTPUT_LEN,
        }],
        "KDF_RK must be HKDF-SHA256 with salt=RK, IKM=DH output, \
         info=oQulta-DR-LAB1-root, L=64, called once"
    );

    // And the split lands where doc 23 says.
    let expected: Vec<u8> = (0..KDF_RK_OUTPUT_LEN).map(CallRecorder::pattern).collect();
    assert_eq!(new_root.expose(), &expected[..KEY_LEN]);
    assert_eq!(new_chain.expose(), &expected[KEY_LEN..]);
}

#[test]
fn the_info_string_reaches_the_provider_with_no_terminal_zero() {
    // Doc 23: "The KDF labels are exact ASCII with NO terminal zero, unlike
    // the SC-03 domains." Asserted on what the provider actually received,
    // not on the constant.
    let recorder = CallRecorder::default();
    root_step(&recorder, &root(), &dh()).unwrap();
    message_key_material(&recorder, &MessageKey::new([0x44; KEY_LEN])).unwrap();

    for call in recorder.hkdf_calls() {
        let Call::Hkdf { info, .. } = call else {
            unreachable!("filtered to HKDF calls")
        };
        assert_ne!(info.len(), 0, "a label reached the provider empty");
        assert!(info.is_ascii(), "a label reached the provider as non-ASCII");
        assert!(
            !info.contains(&0u8),
            "a label reached the provider with a zero byte: {info:?}"
        );
    }
}

#[test]
fn the_chain_step_makes_two_keyed_calls_differing_only_in_one_input_byte() {
    let recorder = CallRecorder::default();
    let (message_key, next_chain) = chain_step(&recorder, &chain()).unwrap();

    assert_eq!(
        recorder.calls(),
        vec![
            Call::Hmac {
                key: chain().expose().to_vec(),
                message: vec![0x01],
            },
            Call::Hmac {
                key: chain().expose().to_vec(),
                message: vec![0x02],
            },
        ],
        "KDF_CK must be two HMAC-SHA256 calls keyed by CK, input byte 01 then 02"
    );

    // The assignment is the part that matters: 01 is the message key, 02 is
    // the next chain key. Swapping them makes every message key equal to the
    // chain key that follows it, so the whole chain falls to one message.
    assert_eq!(
        message_key.expose(),
        &[0x01; KEY_LEN],
        "the message key did not come from the 0x01 call"
    );
    assert_eq!(
        next_chain.expose(),
        &[0x02; KEY_LEN],
        "the next chain key did not come from the 0x02 call"
    );
}

#[test]
fn the_message_key_is_never_the_next_chain_key() {
    let recorder = CallRecorder::default();
    let (message_key, next_chain) = chain_step(&recorder, &chain()).unwrap();
    assert_ne!(message_key.expose(), next_chain.expose());
}

#[test]
fn a_provider_that_ignores_the_input_byte_is_refused() {
    // The defensive check: a provider returning the same bytes for both calls
    // would hand back a message key that is also the next chain key.
    struct ConstantMac;
    impl MacProvider for ConstantMac {
        fn hmac_sha256(&self, _key: &[u8], _message: &[u8]) -> LabResult<[u8; 32]> {
            Ok([0x7E; 32])
        }
        fn verify(&self, _: &[u8], _: &[u8], _: &[u8; 32]) -> LabResult<()> {
            Ok(())
        }
    }
    assert_eq!(
        chain_step(&ConstantMac, &chain()).unwrap_err(),
        LabError::InvalidProviderOutput,
        "a provider that ignored its input byte was accepted"
    );
}

#[test]
fn the_encryption_kdf_is_called_once_with_doc_23s_arguments() {
    let recorder = CallRecorder::default();
    let message_key = MessageKey::new([0x55; KEY_LEN]);
    let material = message_key_material(&recorder, &message_key).unwrap();

    assert_eq!(
        recorder.calls(),
        vec![Call::Hkdf {
            salt: vec![0u8; 32],
            ikm: message_key.expose().to_vec(),
            info: ENCRYPTION_KDF_INFO.to_vec(),
            out_len: ENCRYPTION_KDF_OUTPUT_LEN,
        }],
        "the encryption KDF must be HKDF-SHA256 with salt=32 zero bytes, \
         IKM=message key, info=oQulta-DR-LAB1-aead, L=80, called once"
    );

    let expected: Vec<u8> = (0..ENCRYPTION_KDF_OUTPUT_LEN)
        .map(CallRecorder::pattern)
        .collect();
    assert_eq!(material.cipher_key.expose(), &expected[..CIPHER_KEY_LEN]);
    assert_eq!(
        material.mac_key.expose(),
        &expected[CIPHER_KEY_LEN..CIPHER_KEY_LEN + MAC_KEY_LEN]
    );
    assert_eq!(
        material.iv.as_bytes(),
        &expected[CIPHER_KEY_LEN + MAC_KEY_LEN..]
    );
    assert_eq!(material.iv.as_bytes().len(), IV_LEN);
}

#[test]
fn the_encryption_salt_is_thirty_two_zero_bytes_not_an_empty_salt() {
    // RFC 5869 treats an absent salt as HashLen zeros, so an implementation
    // could pass an empty slice and get the same PRK. Doc 23 says 32 zero
    // bytes, and a byte vector derived from one and checked against the other
    // would still agree — so the distinction has to be pinned here, where the
    // argument is visible.
    let recorder = CallRecorder::default();
    message_key_material(&recorder, &MessageKey::new([0x66; KEY_LEN])).unwrap();
    let Call::Hkdf { salt, .. } = recorder.hkdf_calls().remove(0) else {
        unreachable!()
    };
    assert_eq!(salt.len(), 32, "the salt was not 32 bytes");
    assert!(salt.iter().all(|b| *b == 0));
}

#[test]
fn a_chain_runs_for_many_messages_with_two_calls_each() {
    let recorder = CallRecorder::default();
    let mut current = chain();
    let mut message_keys = Vec::new();
    for _ in 0..16 {
        let (message_key, next) = chain_step(&recorder, &current).unwrap();
        message_keys.push(message_key.expose().to_vec());
        current = next;
    }
    assert_eq!(recorder.calls().len(), 32, "two calls per message");

    // Every call in the chain is keyed by the chain key of its step, and the
    // input bytes alternate 01, 02 throughout.
    for (index, call) in recorder.calls().into_iter().enumerate() {
        let Call::Hmac { message, .. } = call else {
            panic!("the chain step must only use the MAC provider")
        };
        let expected = if index % 2 == 0 { 0x01 } else { 0x02 };
        assert_eq!(message, vec![expected], "call {index}");
    }
}

#[test]
fn a_root_step_then_a_chain_step_use_the_chain_key_the_root_produced() {
    let recorder = CallRecorder::default();
    let (_new_root, new_chain) = root_step(&recorder, &root(), &dh()).unwrap();
    let before = recorder.calls().len();
    let (_mk, _next) = chain_step(&recorder, &new_chain).unwrap();

    let follow_on: Vec<Call> = recorder.calls().split_off(before);
    for call in follow_on {
        let Call::Hmac { key, .. } = call else {
            panic!("expected MAC calls")
        };
        assert_eq!(
            key,
            new_chain.expose().to_vec(),
            "the chain step was not keyed by the chain key the root step produced"
        );
    }
}

#[test]
fn the_splits_refuse_degenerate_provider_output() {
    // Also reachable through the public split functions, so a caller using
    // them directly gets the same refusals.
    let mut root_bytes = [0u8; KDF_RK_OUTPUT_LEN];
    root_bytes[..KEY_LEN].copy_from_slice(&[0x9A; KEY_LEN]);
    root_bytes[KEY_LEN..].copy_from_slice(&[0x9A; KEY_LEN]);
    assert_eq!(
        split_root_output(&Zeroizing::new(root_bytes)).unwrap_err(),
        LabError::InvalidProviderOutput
    );

    let mut enc_bytes = [0u8; ENCRYPTION_KDF_OUTPUT_LEN];
    enc_bytes[..CIPHER_KEY_LEN].copy_from_slice(&[0x9B; CIPHER_KEY_LEN]);
    enc_bytes[CIPHER_KEY_LEN..CIPHER_KEY_LEN + MAC_KEY_LEN].copy_from_slice(&[0x9B; MAC_KEY_LEN]);
    assert_eq!(
        split_encryption_output(&Zeroizing::new(enc_bytes)).unwrap_err(),
        LabError::InvalidProviderOutput
    );
}

#[test]
fn an_all_zero_dh_output_never_reaches_the_root_kdf() {
    // Doc 23's DH row: "reject all-zero shared secret". The refusal happens
    // at construction, so the provider is never called at all.
    assert_eq!(
        SharedSecret::from_provider([0u8; KEY_LEN]).unwrap_err(),
        LabError::InvalidProviderOutput
    );
    let recorder = CallRecorder::default();
    assert!(
        recorder.calls().is_empty(),
        "a rejected agreement still reached the KDF"
    );
}
