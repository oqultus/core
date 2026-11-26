//! Version two device-bound passphrase envelopes.

use crate::hw::{HardwareStep, HwError, SecurityLevel};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use hkdf::Hkdf;
use rand_core::CryptoRngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Current wire version.
pub const ENVELOPE_VERSION: u8 = 2;
/// Minimum production Argon2 memory in KiB.
pub const M_KIB_MIN: u32 = 65_536;
/// Maximum Argon2 memory in KiB.
pub const M_KIB_MAX: u32 = 262_144;
/// Minimum production Argon2 iterations.
pub const T_MIN: u32 = 3;
/// Maximum Argon2 iterations.
pub const T_MAX: u32 = 10;
/// Required Argon2 parallelism.
pub const P: u32 = 1;
/// Maximum hardware chain length.
pub const K_MAX: u32 = 4_096;

/// Bounded password and hardware work factors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Argon2 memory in KiB.
    pub m_kib: u32,
    /// Argon2 iteration count.
    pub t: u32,
    /// Argon2 parallelism (one).
    pub p: u32,
    /// Hardware chain length.
    pub k: u32,
}

/// Public, authenticated envelope metadata and ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Wire version.
    version: u8,
    /// Hardware protection class.
    level: SecurityLevel,
    /// Application context, 1..=64 bytes.
    context: Vec<u8>,
    /// Independent Argon2 salt.
    salt: [u8; 16],
    /// Device alias, 1..=64 bytes.
    alias_id: Vec<u8>,
    /// Bounded work factors.
    params: KdfParams,
    /// AEAD nonce.
    nonce: [u8; 12],
    /// Encrypted key followed by its authentication tag.
    wrapped: [u8; 48],
}

/// Envelope operation failure; authentication failures reveal no password oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Wrong password, hardware key, or authenticated metadata.
    UnwrapFailed,
    /// Hardware alias no longer exists.
    AliasMissing,
    /// Invalid encoding or parameters.
    Malformed,
    /// Hardware operation failed.
    Hardware,
}

impl From<HwError> for VaultError {
    fn from(error: HwError) -> Self {
        match error {
            HwError::AliasMissing => Self::AliasMissing,
            HwError::Failed => Self::Hardware,
        }
    }
}

fn validate(
    level: SecurityLevel,
    context: &[u8],
    alias: &[u8],
    p: KdfParams,
) -> Result<(), VaultError> {
    let (min_m, min_t) = match level {
        #[cfg(feature = "soft-hw")]
        SecurityLevel::Software => (8, 1),
        _ => (M_KIB_MIN, T_MIN),
    };
    if !(1..=64).contains(&context.len())
        || !(1..=64).contains(&alias.len())
        || !(min_m..=M_KIB_MAX).contains(&p.m_kib)
        || !(min_t..=T_MAX).contains(&p.t)
        || p.p != P
        || !(level.floor()..=level.ceiling().min(K_MAX)).contains(&p.k)
    {
        return Err(VaultError::Malformed);
    }
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], VaultError> {
    let (head, tail) = input.split_at_checked(n).ok_or(VaultError::Malformed)?;
    *input = tail;
    Ok(head)
}
fn array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], VaultError> {
    take(input, N)?
        .try_into()
        .map_err(|_| VaultError::Malformed)
}
fn short_field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], VaultError> {
    let [len] = array(input)?;
    if !(1..=64).contains(&len) {
        return Err(VaultError::Malformed);
    }
    take(input, usize::from(len))
}

impl Envelope {
    /// Read the envelope version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Read the envelope level.
    pub fn level(&self) -> SecurityLevel {
        self.level
    }

    /// Read the envelope context.
    pub fn context(&self) -> &[u8] {
        &self.context
    }

    /// Read the envelope salt.
    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// Read the envelope alias id.
    pub fn alias_id(&self) -> &[u8] {
        &self.alias_id
    }

    /// Read the bounded password and hardware work factors.
    pub fn params(&self) -> KdfParams {
        self.params
    }

    /// Read the envelope nonce.
    pub fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }

    /// Read the encrypted key and its authentication tag.
    pub fn wrapped(&self) -> &[u8; 48] {
        &self.wrapped
    }

    fn validate(&self) -> Result<(), VaultError> {
        if self.version != ENVELOPE_VERSION {
            return Err(VaultError::Malformed);
        }
        validate(self.level, &self.context, &self.alias_id, self.params)
    }

    /// Encode the envelope, returning Malformed if its fields are invalid.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        self.validate()?;
        let (Ok(ctx_len), Ok(alias_len)) = (
            u8::try_from(self.context.len()),
            u8::try_from(self.alias_id.len()),
        ) else {
            return Err(VaultError::Malformed);
        };
        let mut out = Vec::with_capacity(
            100usize
                .saturating_add(self.context.len())
                .saturating_add(self.alias_id.len()),
        );
        out.extend_from_slice(b"OQVE");
        out.extend_from_slice(&[self.version, self.level.byte(), ctx_len]);
        out.extend_from_slice(&self.context);
        out.extend_from_slice(&self.salt);
        out.push(alias_len);
        out.extend_from_slice(&self.alias_id);
        for n in [
            self.params.m_kib,
            self.params.t,
            self.params.p,
            self.params.k,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.wrapped);
        Ok(out)
    }

    /// Parse with bounded, checked reads; reject trailing bytes before allocating.
    pub fn parse(mut input: &[u8]) -> Result<Self, VaultError> {
        if take(&mut input, 4)? != b"OQVE" {
            return Err(VaultError::Malformed);
        }
        let [version, level] = array(&mut input)?;
        if version != ENVELOPE_VERSION {
            return Err(VaultError::Malformed);
        }
        let level = match level {
            #[cfg(feature = "soft-hw")]
            0 => SecurityLevel::Software,
            1 => SecurityLevel::StrongBox,
            2 => SecurityLevel::Tee,
            3 => SecurityLevel::SecureEnclave,
            _ => return Err(VaultError::Malformed),
        };
        let context = short_field(&mut input)?;
        let salt = array(&mut input)?;
        let alias_id = short_field(&mut input)?;
        let params = KdfParams {
            m_kib: u32::from_be_bytes(array(&mut input)?),
            t: u32::from_be_bytes(array(&mut input)?),
            p: u32::from_be_bytes(array(&mut input)?),
            k: u32::from_be_bytes(array(&mut input)?),
        };
        validate(level, context, alias_id, params)?;
        let nonce = array(&mut input)?;
        let wrapped = array(&mut input)?;
        if !input.is_empty() {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            version,
            level,
            context: context.to_vec(),
            salt,
            alias_id: alias_id.to_vec(),
            params,
            nonce,
            wrapped,
        })
    }

    fn binding(&self) -> Result<Vec<u8>, VaultError> {
        let mut b = b"oqulta/vault-kek/v2".to_vec();
        b.extend_from_slice(&[self.version, self.level.byte()]);
        for field in [self.context.as_slice(), &self.salt, &self.alias_id] {
            b.extend_from_slice(
                &u32::try_from(field.len())
                    .map_err(|_| VaultError::Malformed)?
                    .to_be_bytes(),
            );
            b.extend_from_slice(field);
        }
        for n in [
            self.params.m_kib,
            self.params.t,
            self.params.p,
            self.params.k,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        Ok(b)
    }
}

fn argon(env: &Envelope, pw: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let p = Params::new(env.params.m_kib, env.params.t, env.params.p, Some(32))
        .map_err(|_| VaultError::Malformed)?;
    let n = usize::try_from(env.params.m_kib).map_err(|_| VaultError::Malformed)?;
    // Block implements Zeroize; Zeroizing<Vec<Block>> erases every initialized block
    // before releasing the allocation, including on errors and unwinding.
    let mut blocks = Zeroizing::new(Vec::<Block>::new());
    blocks
        .try_reserve_exact(n)
        .map_err(|_| VaultError::Malformed)?;
    blocks.resize(n, Block::default());
    let mut a = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into_with_memory(pw, &env.salt, a.as_mut(), &mut blocks)
        .map_err(|_| VaultError::Malformed)?;
    Ok(a)
}
/// Residual: `drop(Zeroizing::new(prk))` wipes only the PRK copy returned to us; the HMAC state inside the
/// `hkdf` 0.12 object still holds a PRK-equivalent that cannot be erased from here. Derived buffers are erased on drop.
fn kek(
    a: &[u8; 32],
    hw: &dyn HardwareStep,
    binding: &[u8],
    k: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut h = Zeroizing::new(*a);
    let mut input = Zeroizing::new([0; 36]);
    for i in 1..=k {
        for (dst, src) in input.iter_mut().zip(h.iter().chain(i.to_be_bytes().iter())) {
            *dst = *src;
        }
        hw.step(&input, &mut h)?;
    }
    let mut ikm = Zeroizing::new([0; 64]);
    for (dst, src) in ikm.iter_mut().zip(a.iter().chain(h.iter())) {
        *dst = *src;
    }
    let mut out = Zeroizing::new([0; 32]);
    let (prk, hkdf) = Hkdf::<Sha256>::extract(None, ikm.as_ref());
    drop(Zeroizing::new(prk));
    hkdf.expand(binding, out.as_mut())
        .map_err(|_| VaultError::Hardware)?;
    Ok(out)
}

/// Wrap a key after validating all work factors and identifiers, before RNG or hardware use.
pub fn wrap(
    pw: &[u8],
    context: &[u8],
    params: KdfParams,
    hw: &dyn HardwareStep,
    key: &[u8; 32],
    rng: &mut impl CryptoRngCore,
) -> Result<Envelope, VaultError> {
    let level = hw.level();
    let alias = hw.alias_id();
    validate(level, context, alias, params)?;
    let mut env = Envelope {
        version: ENVELOPE_VERSION,
        level,
        context: context.to_vec(),
        salt: [0; 16],
        alias_id: alias.to_vec(),
        params,
        nonce: [0; 12],
        wrapped: [0; 48],
    };
    rng.try_fill_bytes(&mut env.salt)
        .map_err(|_| VaultError::Hardware)?;
    rng.try_fill_bytes(&mut env.nonce)
        .map_err(|_| VaultError::Hardware)?;
    let binding = env.binding()?;
    let a = argon(&env, pw)?;
    let kek = kek(&a, hw, &binding, params.k)?;
    let mut plaintext = Zeroizing::new(*key);
    let tag = ChaCha20Poly1305::new((&*kek).into())
        .encrypt_in_place_detached(Nonce::from_slice(&env.nonce), &binding, plaintext.as_mut())
        .map_err(|_| VaultError::UnwrapFailed)?;
    for (dst, src) in env
        .wrapped
        .iter_mut()
        .zip(plaintext.iter().chain(tag.iter()))
    {
        *dst = *src;
    }
    Ok(env)
}
fn check_hw(env: &Envelope, hw: &dyn HardwareStep) -> Result<(), VaultError> {
    env.validate()?;
    if hw.level() != env.level || hw.alias_id() != env.alias_id {
        return Err(VaultError::UnwrapFailed);
    }
    Ok(())
}

/// Unwrap a key, exposing no separate password verification result.
pub fn unwrap(
    env: &Envelope,
    pw: &[u8],
    hw: &dyn HardwareStep,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    check_hw(env, hw)?;
    let a = argon(env, pw)?;
    open_with_a(env, &a, hw)
}

/// Test hook for the attacker model with a precomputed Argon2 output.
#[cfg(feature = "soft-hw")]
pub fn unwrap_with_a(
    env: &Envelope,
    a: &[u8; 32],
    hw: &dyn HardwareStep,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    open_with_a(env, a, hw)
}
fn open_with_a(
    env: &Envelope,
    a: &[u8; 32],
    hw: &dyn HardwareStep,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    check_hw(env, hw)?;
    authenticate_with_a(env, a, hw)
}

// Kept separate so unit tests can isolate authentication of validation-constrained fields.
fn authenticate_with_a(
    env: &Envelope,
    a: &[u8; 32],
    hw: &dyn HardwareStep,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let binding = env.binding()?;
    let kek = kek(a, hw, &binding, env.params.k)?;
    let mut plaintext = Zeroizing::new([0; 32]);
    let (ciphertext, tag) = env
        .wrapped
        .split_at_checked(32)
        .ok_or(VaultError::Malformed)?;
    plaintext.copy_from_slice(ciphertext);
    ChaCha20Poly1305::new((&*kek).into())
        .decrypt_in_place_detached(
            Nonce::from_slice(&env.nonce),
            &binding,
            plaintext.as_mut(),
            Tag::from_slice(tag),
        )
        .map_err(|_| VaultError::UnwrapFailed)?;
    Ok(plaintext)
}

/// Test authentication and immediately zeroize the derived key.
pub fn trial_unwrap(env: &Envelope, pw: &[u8], hw: &dyn HardwareStep) -> Result<bool, VaultError> {
    match unwrap(env, pw, hw) {
        Ok(_) => Ok(true),
        Err(VaultError::UnwrapFailed) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(all(test, not(feature = "soft-hw")))]
mod tests {
    use super::*;
    #[test]
    fn software_wire_level_rejected() {
        let env = Envelope {
            version: 2,
            level: SecurityLevel::StrongBox,
            context: vec![1],
            salt: [0; 16],
            alias_id: vec![1],
            params: KdfParams {
                m_kib: M_KIB_MIN,
                t: T_MIN,
                p: P,
                k: 8,
            },
            nonce: [0; 12],
            wrapped: [0; 48],
        };
        let mut bytes = env.to_bytes().unwrap();
        bytes[5] = 0;
        assert_eq!(Envelope::parse(&bytes), Err(VaultError::Malformed));
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    fn env(level: SecurityLevel) -> Envelope {
        Envelope {
            version: 2,
            level,
            context: vec![1; 64],
            salt: [0; 16],
            alias_id: vec![2; 64],
            params: KdfParams {
                m_kib: M_KIB_MIN,
                t: T_MIN,
                p: P,
                k: level.floor(),
            },
            nonce: [0; 12],
            wrapped: [0; 48],
        }
    }
    #[test]
    fn production_bounds_and_floors() {
        for level in [
            SecurityLevel::StrongBox,
            SecurityLevel::Tee,
            SecurityLevel::SecureEnclave,
        ] {
            let base = env(level);
            assert_eq!(Envelope::parse(&base.to_bytes().unwrap()), Ok(base.clone()));
            let mut upper = base.clone();
            upper.params = KdfParams {
                m_kib: M_KIB_MAX,
                t: T_MAX,
                p: P,
                k: level.ceiling(),
            };
            assert_eq!(Envelope::parse(&upper.to_bytes().unwrap()), Ok(upper));
            for params in [
                KdfParams {
                    m_kib: M_KIB_MIN - 1,
                    ..base.params
                },
                KdfParams {
                    m_kib: M_KIB_MAX + 1,
                    ..base.params
                },
                KdfParams {
                    t: T_MIN - 1,
                    ..base.params
                },
                KdfParams {
                    t: T_MAX + 1,
                    ..base.params
                },
                KdfParams {
                    k: level.floor() - 1,
                    ..base.params
                },
                KdfParams {
                    k: level.ceiling() + 1,
                    ..base.params
                },
                KdfParams {
                    p: 2,
                    ..base.params
                },
            ] {
                let mut bad = base.clone();
                bad.params = params;
                assert_eq!(bad.validate(), Err(VaultError::Malformed));
                assert_eq!(bad.to_bytes(), Err(VaultError::Malformed));
                let mut wire = base.to_bytes().unwrap();
                for (chunk, n) in wire[152..168].as_chunks_mut::<4>().0.iter_mut().zip([
                    params.m_kib,
                    params.t,
                    params.p,
                    params.k,
                ]) {
                    chunk.copy_from_slice(&n.to_be_bytes());
                }
                assert_eq!(Envelope::parse(&wire), Err(VaultError::Malformed));
            }
        }
    }
    #[test]
    fn hardware_identity_checked_before_derivation() {
        struct NoWork;
        impl HardwareStep for NoWork {
            fn alias_id(&self) -> &[u8] {
                &[2; 64]
            }
            fn level(&self) -> SecurityLevel {
                SecurityLevel::Tee
            }
            fn step(&self, _: &[u8; 36], _: &mut [u8; 32]) -> Result<(), HwError> {
                panic!("identity mismatch must not reach hardware")
            }
        }
        let mut envelope = env(SecurityLevel::StrongBox);
        assert_eq!(
            unwrap(&envelope, b"pw", &NoWork),
            Err(VaultError::UnwrapFailed)
        );
        envelope.params.m_kib = u32::MAX;
        assert_eq!(
            unwrap(&envelope, b"pw", &NoWork),
            Err(VaultError::Malformed)
        );
        envelope.params.m_kib = M_KIB_MIN;
        envelope.version = 1;
        assert_eq!(
            unwrap(&envelope, b"pw", &NoWork),
            Err(VaultError::Malformed)
        );
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;

    struct FixedHardware {
        level: SecurityLevel,
        alias: Vec<u8>,
    }
    impl HardwareStep for FixedHardware {
        fn level(&self) -> SecurityLevel {
            self.level
        }
        fn alias_id(&self) -> &[u8] {
            &self.alias
        }
        fn step(&self, _: &[u8; 36], out: &mut [u8; 32]) -> Result<(), HwError> {
            // Constant final chain output even when k changes.
            out.fill(0x44);
            Ok(())
        }
    }

    #[test]
    fn binding_fields_independently_authenticated() {
        let a = [0x11; 32];
        let mut env = Envelope {
            version: 2,
            level: SecurityLevel::Tee,
            context: b"vault".to_vec(),
            salt: [0x22; 16],
            alias_id: b"alias".to_vec(),
            params: KdfParams {
                m_kib: M_KIB_MIN,
                t: T_MIN,
                p: P,
                k: 60,
            },
            nonce: [0x33; 12],
            wrapped: [0; 48],
        };
        let hardware = |env: &Envelope| FixedHardware {
            level: env.level,
            alias: env.alias_id.clone(),
        };
        let binding = env.binding().unwrap();
        let key = kek(&a, &hardware(&env), &binding, env.params.k).unwrap();
        let mut plaintext = [0x55; 32];
        let tag = ChaCha20Poly1305::new((&*key).into())
            .encrypt_in_place_detached(Nonce::from_slice(&env.nonce), &binding, &mut plaintext)
            .unwrap();
        env.wrapped[..32].copy_from_slice(&plaintext);
        env.wrapped[32..].copy_from_slice(&tag);
        assert_eq!(*open_with_a(&env, &a, &hardware(&env)).unwrap(), [0x55; 32]);

        for field in [
            "version", "level", "context", "salt", "alias", "m", "t", "p", "k",
        ] {
            let mut changed = env.clone();
            match field {
                "version" => changed.version += 1,
                "level" => changed.level = SecurityLevel::SecureEnclave,
                "context" => changed.context[0] ^= 1,
                "salt" => changed.salt[0] ^= 1,
                "alias" => changed.alias_id[0] ^= 1,
                "m" => changed.params.m_kib += 1,
                "t" => changed.params.t += 1,
                "p" => changed.params.p += 1,
                "k" => changed.params.k += 1,
                _ => unreachable!(),
            }
            // Version and p have only one valid value: bypass validation solely
            // to prove their authentication, independently of parser rejection.
            let result = if matches!(field, "version" | "p") {
                authenticate_with_a(&changed, &a, &hardware(&changed))
            } else {
                open_with_a(&changed, &a, &hardware(&changed))
            };
            assert_eq!(result, Err(VaultError::UnwrapFailed), "{field}");
        }
    }
}
