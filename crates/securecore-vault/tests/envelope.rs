//! Host evidence for envelope v2, H2C, and calibration.

#[cfg(feature = "soft-hw")]
mod tests {
    use rand_core::{CryptoRng, RngCore};
    use securecore_vault::{
        envelope::*,
        soft::{MissingAlias, SoftHmac, SoftSe},
        *,
    };
    use std::time::{Duration, Instant};

    const PW: &[u8] = b"correct horse battery staple";
    const PARAMS: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        k: 16,
    };
    struct FixedRng(u8);
    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            u32::from(self.0)
        }
        fn next_u64(&mut self) -> u64 {
            u64::from(self.0)
        }
        fn fill_bytes(&mut self, out: &mut [u8]) {
            out.fill(self.0);
            self.0 = self.0.wrapping_add(0x11);
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(out);
            Ok(())
        }
    }
    impl CryptoRng for FixedRng {}
    fn hw() -> SoftHmac {
        SoftHmac {
            alias: b"kat-alias".to_vec(),
            key: [0x44; 32],
        }
    }
    fn se() -> SoftSe {
        SoftSe {
            alias: b"kat-alias".to_vec(),
            sk: p256::NonZeroScalar::try_from(&[0x55; 32][..]).unwrap(),
        }
    }
    fn envelope(hw: &dyn HardwareStep) -> Envelope {
        wrap(PW, b"vault", PARAMS, hw, &[0x33; 32], &mut FixedRng(0x11)).unwrap()
    }

    // Generated once from the fixed inputs above, then frozen for compatibility.
    const HMAC_KAT: &str = concat!(
        "4f5156450200057661756c7411111111111111111111111111111111096b6174",
        "2d616c6961730000004000000001000000010000001022222222222222222222",
        "2222765a6b01445b98aa1e796dacd85de3fad1447aea9b5a836995a88f4efa22",
        "3d134f4d05051ac6492ded0154ed6dc8217a",
    );
    const SE_KAT: &str = concat!(
        "4f5156450200057661756c7411111111111111111111111111111111096b6174",
        "2d616c6961730000004000000001000000010000001022222222222222222222",
        "2222f9f90b61c5bef7e2ae4083a6481a24203b2a35775df4635a330bb2f4ee08",
        "d4325e6b7fb75ca65ac13a1280f7cd2460af",
    );

    #[test]
    fn frozen_hmac_and_se_vectors() {
        for (hw, expected) in [
            (&hw() as &dyn HardwareStep, HMAC_KAT),
            (&se() as &dyn HardwareStep, SE_KAT),
        ] {
            let env = envelope(hw);
            assert_eq!(hex::encode(env.to_bytes().unwrap()), expected);
            assert_eq!(Envelope::parse(&env.to_bytes().unwrap()).unwrap(), env);
            assert_eq!(*unwrap(&env, PW, hw).unwrap(), [0x33; 32]);
        }
    }

    #[test]
    fn independent_contexts_aliases_and_trial() {
        let hw1 = hw();
        let hw2 = SoftHmac {
            alias: b"other-alias".to_vec(),
            key: [0x66; 32],
        };
        let mut rng = FixedRng(0x11);
        let a = wrap(PW, b"chat:1", PARAMS, &hw1, &[0x33; 32], &mut rng).unwrap();
        let b = wrap(PW, b"chat:2", PARAMS, &hw2, &[0x77; 32], &mut rng).unwrap();
        assert_ne!(a.salt(), b.salt());
        assert_ne!(a.to_bytes().unwrap(), b.to_bytes().unwrap());
        assert_eq!(*unwrap(&a, PW, &hw1).unwrap(), [0x33; 32]);
        assert_eq!(*unwrap(&b, PW, &hw2).unwrap(), [0x77; 32]);
        assert_eq!(unwrap(&b, PW, &hw1), Err(VaultError::UnwrapFailed));
        assert_eq!(unwrap(&a, PW, &hw2), Err(VaultError::UnwrapFailed));
        assert_eq!(trial_unwrap(&a, PW, &hw1), Ok(true));
        assert_eq!(trial_unwrap(&a, b"wrong", &hw1), Ok(false));
    }

    #[test]
    fn every_field_is_bound() {
        let hw = hw();
        let env = envelope(&hw);
        let bytes = env.to_bytes().unwrap();
        // Every byte covers magic, version, level, lengths, fields, nonce and tag.
        for offset in 0..bytes.len() {
            for value in [
                bytes[offset].wrapping_add(1),
                bytes[offset].wrapping_sub(1),
                bytes[offset] ^ 1,
            ] {
                let mut changed = bytes.clone();
                changed[offset] = value;
                match Envelope::parse(&changed) {
                    Err(e) => assert_eq!(e, VaultError::Malformed),
                    Ok(env) => assert_eq!(unwrap(&env, PW, &hw), Err(VaultError::UnwrapFailed)),
                }
            }
        }
    }

    #[test]
    fn precomputed_argon_has_no_oracle() {
        let env = envelope(&hw());
        let other = SoftHmac {
            alias: hw().alias.clone(),
            key: [0x45; 32],
        };
        let params = argon2::Params::new(64, 1, 1, Some(32)).unwrap();
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        for pw in [PW, b"wrong"] {
            let mut a = zeroize::Zeroizing::new([0; 32]);
            let mut blocks = zeroize::Zeroizing::new(vec![argon2::Block::default(); 64]);
            argon
                .hash_password_into_with_memory(pw, env.salt(), a.as_mut(), &mut blocks)
                .unwrap();
            assert_eq!(
                unwrap_with_a(&env, &a, &other),
                Err(VaultError::UnwrapFailed)
            );
        }
    }

    struct Failing;
    impl HardwareStep for Failing {
        fn alias_id(&self) -> &[u8] {
            b"kat-alias"
        }
        fn level(&self) -> SecurityLevel {
            SecurityLevel::Software
        }
        fn step(&self, _: &[u8; 36], _: &mut [u8; 32]) -> Result<(), HwError> {
            Err(HwError::Failed)
        }
    }
    #[test]
    fn hardware_errors_are_preserved() {
        let env = envelope(&hw());
        let missing = MissingAlias {
            alias: env.alias_id().to_vec(),
        };
        assert_eq!(unwrap(&env, PW, &missing), Err(VaultError::AliasMissing));
        assert_eq!(
            trial_unwrap(&env, PW, &missing),
            Err(VaultError::AliasMissing)
        );
        assert_eq!(unwrap(&env, PW, &Failing), Err(VaultError::Hardware));
        assert_eq!(
            wrap(PW, b"vault", PARAMS, &missing, &[0; 32], &mut FixedRng(0)),
            Err(VaultError::AliasMissing)
        );
    }

    #[test]
    fn parser_caps_and_lengths_are_fast() {
        let bytes = envelope(&hw()).to_bytes().unwrap();
        let params_offset = 7 + 5 + 16 + 1 + 9;
        let mut cases = Vec::new();
        for (offset, value) in [
            (0, u32::MAX),
            (4, 1_000_000),
            (8, 2),
            (12, 1_000_000),
            (0, 7),
            (4, 0),
            (12, 0),
        ] {
            let mut b = bytes.clone();
            b[params_offset + offset..params_offset + offset + 4]
                .copy_from_slice(&value.to_be_bytes());
            cases.push(b);
        }
        for (offset, value) in [(6, 255), (6, 0), (28, 255), (28, 0), (5, 255)] {
            let mut b = bytes.clone();
            b[offset] = value;
            cases.push(b);
        }
        for len in 0..bytes.len() {
            cases.push(bytes[..len].to_vec());
        }
        let mut extended = bytes.clone();
        extended.push(0);
        cases.push(extended);
        for b in cases {
            let start = Instant::now();
            assert_eq!(Envelope::parse(&b), Err(VaultError::Malformed));
            assert!(start.elapsed() <= Duration::from_millis(500));
        }
    }

    #[test]
    fn validation_precedes_work() {
        struct NoWork;
        impl HardwareStep for NoWork {
            fn alias_id(&self) -> &[u8] {
                b"a"
            }
            fn level(&self) -> SecurityLevel {
                SecurityLevel::StrongBox
            }
            fn step(&self, _: &[u8; 36], _: &mut [u8; 32]) -> Result<(), HwError> {
                panic!("must reject before hardware")
            }
        }
        let mut rng = FixedRng(0x11);
        assert_eq!(
            wrap(PW, b"vault", PARAMS, &NoWork, &[0; 32], &mut rng),
            Err(VaultError::Malformed)
        );
        assert_eq!(rng.0, 0x11);
        for context in [vec![], vec![0; 65]] {
            assert_eq!(
                wrap(PW, &context, PARAMS, &hw(), &[0; 32], &mut rng),
                Err(VaultError::Malformed)
            );
        }
        for alias in [vec![], vec![0; 65]] {
            assert_eq!(
                wrap(
                    PW,
                    b"vault",
                    PARAMS,
                    &SoftHmac {
                        alias,
                        key: [0; 32]
                    },
                    &[0; 32],
                    &mut rng
                ),
                Err(VaultError::Malformed)
            );
        }
    }

    #[test]
    fn rfc9380_and_vault_dst_vectors() {
        let dst = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
        for (msg, expected) in [
        ("", "042c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e48a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415"),
        ("abc", "040bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e"),
        ("abcdef0123456789", "0465038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3")
    ] { assert_eq!(hex::encode(hash_to_curve_x963_dst(msg.as_bytes(), dst).unwrap()), expected); }
        assert_eq!(hex::encode(hash_to_curve_x963(b"oqulta-vault-test").unwrap()), "042f3f9cc2c80383d101d7e615dfd7b0af7662eb2a6711d31762fc4ef13774f7cf89f16cef2039a529b0ec177709a1a99afcc19b7792cb1f7a334a97a46a3023c1");
    }

    #[test]
    fn se_step_not_computable_from_public_key() {
        use p256::{elliptic_curve::sec1::ToEncodedPoint, ProjectivePoint, PublicKey};
        let hw = se();
        let input = [0x42; 36];
        let pk = ProjectivePoint::GENERATOR * hw.sk.as_ref();
        let point = PublicKey::from_sec1_bytes(&se_point(&input).unwrap())
            .unwrap()
            .to_projective();
        let mut actual = zeroize::Zeroizing::new([0; 32]);
        hw.step(&input, &mut actual).unwrap();
        for guess in [pk, point, pk + point] {
            let encoded = guess.to_affine().to_encoded_point(false);
            let mut output = zeroize::Zeroizing::new([0; 32]);
            se_finish(&(*encoded.x().unwrap()).into(), &mut output).unwrap();
            assert!(output != actual);
        }
    }

    #[test]
    fn calibration_rules() {
        for (level, floor) in [
            (SecurityLevel::Software, 1),
            (SecurityLevel::StrongBox, 8),
            (SecurityLevel::Tee, 60),
            (SecurityLevel::SecureEnclave, 60),
        ] {
            for runs in [&[][..], &[0]] {
                assert_eq!(calibrated_k(level, runs, 1000), floor);
            }
            assert_eq!(
                calibrated_k(level, &[501, 100], 1000),
                501.max(floor).min(level.ceiling())
            );
            assert_eq!(calibrated_k(level, &[u32::MAX], u32::MAX), level.ceiling());
            assert_eq!(calibrated_k(level, &[500], 0), floor);
        }
        // ceil: 3 ops/s × 0.5 s = 1.5 → 2.
        assert_eq!(calibrated_k(SecurityLevel::Software, &[3], 500), 2);
        assert_eq!(calibrated_k(SecurityLevel::Tee, &[182], 400), 73);
        assert_eq!(calibrated_k(SecurityLevel::StrongBox, &[30], 400), 12);
        assert_eq!(recalibrated_k(SecurityLevel::Tee, 100, 50), 100);
        assert_eq!(recalibrated_k(SecurityLevel::Tee, 100, 150), 150);
        // TEE k above the StrongBox ceiling, rotated to StrongBox: clamps to 256 instead of failing wrap.
        assert_eq!(recalibrated_k(SecurityLevel::StrongBox, 1_500, 12), 256);
        assert_eq!(recalibrated_k(SecurityLevel::Tee, 1, 1), 60);
        assert!(!needs_recalibration(100, 125));
        assert!(needs_recalibration(100, 126));
        assert!(!needs_recalibration(u32::MAX, u32::MAX));
    }

    #[test]
    fn saturated_measurement_and_failures() {
        let rate = measure_saturated(&hw(), 4, Duration::from_millis(30)).unwrap();
        assert!(rate > 0);
        assert_eq!(
            measure_saturated(&hw(), 3, Duration::from_millis(1)),
            Err(VaultError::Malformed)
        );
        assert_eq!(
            measure_saturated(&hw(), 4, Duration::ZERO),
            Err(VaultError::Malformed)
        );
        assert_eq!(
            measure_saturated(&Failing, 4, Duration::from_millis(20)),
            Err(VaultError::Hardware)
        );
        assert_eq!(
            measure_saturated(
                &MissingAlias { alias: vec![1] },
                4,
                Duration::from_millis(20)
            ),
            Err(VaultError::AliasMissing)
        );
    }

    #[test]
    fn ten_thousand_arbitrary_inputs() {
        // Fixed-seed xorshift64 is only a parser input generator, never a cryptographic RNG.
        let mut state = 0x123456789abcdef0u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let valid = envelope(&hw()).to_bytes().unwrap();
        let mut successes = 0;
        for i in 0..10_000 {
            let len = usize::try_from(next() % 512).unwrap();
            let bytes = if i % 2 == 0 {
                let mut bytes = valid[..6].to_vec();
                bytes.extend((0..len).map(|_| next().to_le_bytes()[0]));
                bytes
            } else {
                let mut bytes = valid.clone();
                let offset = usize::try_from(next()).unwrap() % bytes.len();
                bytes[offset] ^= next().to_le_bytes()[0];
                bytes
            };
            if let Ok(env) = Envelope::parse(&bytes) {
                successes += 1;
                assert_eq!(env.to_bytes().unwrap(), bytes);
            }
        }
        assert!(successes > 0);
    }
}
