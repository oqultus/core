//! Suite guard, end to end in a group chat: a member drives OpenMLS directly and
//! sends a Commit (or a standalone proposal) that adds a validly signed KeyPackage on another suite (P-256 / ECDSA).
//! An honest member whose provider is wrapped in `ProfileCrypto` (as the store's is) refuses it, its stored group is
//! unchanged, and no non-Ed25519 signature verification ever reaches the inner crypto provider.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::type_complexity,
    missing_docs
)]

use std::sync::atomic::{AtomicUsize, Ordering};

use openmls::prelude::tls_codec::{SecretVLBytes, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{OpenMlsRustCrypto, RustCrypto};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{
    AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKeyPair,
    KemOutput,
};
use openmls_traits::OpenMlsProvider;
use securecore_core::verify_guard::ProfileCrypto;
use securecore_core::{
    group, group_epoch, group_epoch_authenticator, new_key_package, process_incoming,
    DeviceIdentity, Error, Incoming,
};

/// RustCrypto that counts every signature verification it is asked to run under a scheme other than Ed25519.
struct Counting {
    inner: RustCrypto,
    foreign_verifies: AtomicUsize,
}

impl OpenMlsCrypto for Counting {
    fn supports(&self, c: Ciphersuite) -> Result<(), CryptoError> {
        self.inner.supports(c)
    }
    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.inner.supported_ciphersuites()
    }
    fn hkdf_extract(&self, h: HashType, s: &[u8], i: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_extract(h, s, i)
    }
    fn hmac(&self, h: HashType, k: &[u8], m: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hmac(h, k, m)
    }
    fn hkdf_expand(
        &self,
        h: HashType,
        p: &[u8],
        i: &[u8],
        l: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_expand(h, p, i, l)
    }
    fn hash(&self, h: HashType, d: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.hash(h, d)
    }
    fn aead_encrypt(
        &self,
        a: AeadType,
        k: &[u8],
        d: &[u8],
        n: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.aead_encrypt(a, k, d, n, aad)
    }
    fn aead_decrypt(
        &self,
        a: AeadType,
        k: &[u8],
        c: &[u8],
        n: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.aead_decrypt(a, k, c, n, aad)
    }
    fn signature_key_gen(&self, a: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.inner.signature_key_gen(a)
    }
    fn verify_signature(
        &self,
        a: SignatureScheme,
        d: &[u8],
        pk: &[u8],
        s: &[u8],
    ) -> Result<(), CryptoError> {
        if a != SignatureScheme::ED25519 {
            self.foreign_verifies.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.verify_signature(a, d, pk, s)
    }
    fn sign(&self, a: SignatureScheme, d: &[u8], k: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.sign(a, d, k)
    }
    fn hpke_seal(
        &self,
        c: HpkeConfig,
        pk: &[u8],
        i: &[u8],
        aad: &[u8],
        p: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.inner.hpke_seal(c, pk, i, aad, p)
    }
    fn hpke_open(
        &self,
        c: HpkeConfig,
        x: &HpkeCiphertext,
        sk: &[u8],
        i: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.hpke_open(c, x, sk, i, aad)
    }
    fn hpke_setup_sender_and_export(
        &self,
        c: HpkeConfig,
        pk: &[u8],
        i: &[u8],
        ctx: &[u8],
        l: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        self.inner.hpke_setup_sender_and_export(c, pk, i, ctx, l)
    }
    fn hpke_setup_receiver_and_export(
        &self,
        c: HpkeConfig,
        enc: &[u8],
        sk: &[u8],
        i: &[u8],
        ctx: &[u8],
        l: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        self.inner
            .hpke_setup_receiver_and_export(c, enc, sk, i, ctx, l)
    }
    fn derive_hpke_keypair(&self, c: HpkeConfig, ikm: &[u8]) -> Result<HpkeKeyPair, CryptoError> {
        self.inner.derive_hpke_keypair(c, ikm)
    }
}

/// The store's shape: `ProfileCrypto` around the real crypto, with ordinary rand and storage.
struct Guarded {
    crypto: ProfileCrypto<'static, Counting>,
    counting: &'static Counting,
    base: OpenMlsRustCrypto,
}

impl OpenMlsProvider for Guarded {
    type CryptoProvider = ProfileCrypto<'static, Counting>;
    type RandProvider = RustCrypto;
    type StorageProvider = <OpenMlsRustCrypto as OpenMlsProvider>::StorageProvider;
    fn storage(&self) -> &Self::StorageProvider {
        self.base.storage()
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        self.base.rand()
    }
}

/// The same counting crypto WITHOUT the guard: the control showing the attack reaches ECDSA on an unguarded member.
struct Plain {
    counting: &'static Counting,
    base: OpenMlsRustCrypto,
}

impl OpenMlsProvider for Plain {
    type CryptoProvider = Counting;
    type RandProvider = RustCrypto;
    type StorageProvider = <OpenMlsRustCrypto as OpenMlsProvider>::StorageProvider;
    fn storage(&self) -> &Self::StorageProvider {
        self.base.storage()
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        self.counting
    }
    fn rand(&self) -> &Self::RandProvider {
        self.base.rand()
    }
}

fn counting() -> &'static Counting {
    Box::leak(Box::new(Counting {
        inner: RustCrypto::default(),
        foreign_verifies: AtomicUsize::new(0),
    }))
}

fn plain() -> Plain {
    Plain {
        counting: counting(),
        base: OpenMlsRustCrypto::default(),
    }
}

fn guarded() -> Guarded {
    let counting = counting();
    Guarded {
        crypto: ProfileCrypto(counting),
        counting,
        base: OpenMlsRustCrypto::default(),
    }
}

fn ser(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().unwrap()
}

/// A validly signed KeyPackage on the classical P-256 suite, built with an unguarded provider.
fn p256_key_package() -> KeyPackage {
    let p = OpenMlsRustCrypto::default();
    let suite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    KeyPackage::builder()
        .leaf_node_capabilities(securecore_core::profile::capabilities())
        .build(
            suite,
            &p,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(signer.to_public_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone()
}

/// Admin A (plain provider, so it can drive OpenMLS directly) creates a group chat with B (counting, unguarded: the
/// control) and V (counting inside `ProfileCrypto`, the store's shape).
fn setup() -> (
    (OpenMlsRustCrypto, DeviceIdentity),
    (Plain, DeviceIdentity),
    (Guarded, DeviceIdentity),
    Vec<u8>,
) {
    let a = (
        OpenMlsRustCrypto::default(),
        DeviceIdentity::generate().unwrap(),
    );
    let b = (plain(), DeviceIdentity::generate().unwrap());
    let v = (guarded(), DeviceIdentity::generate().unwrap());
    let invites = vec![
        (
            new_key_package(&b.0, &b.1).unwrap(),
            b.1.public_key().to_vec(),
        ),
        (
            new_key_package(&v.0, &v.1).unwrap(),
            v.1.public_key().to_vec(),
        ),
    ];
    let created = group::create_group_chat(&a.0, &a.1, &invites).unwrap();
    let ak = vec![a.1.public_key().to_vec()];
    assert!(matches!(
        process_incoming(&b.0, &b.1, &created.welcome, &ak).unwrap(),
        Incoming::Joined {
            group_chat: true,
            ..
        }
    ));
    assert!(matches!(
        process_incoming(&v.0, &v.1, &created.welcome, &ak).unwrap(),
        Incoming::Joined {
            group_chat: true,
            ..
        }
    ));
    (a, b, v, created.group_id)
}

fn state<P: OpenMlsProvider>(p: &P, g: &[u8]) -> (u64, Vec<u8>) {
    (
        group_epoch(p, g).unwrap(),
        group_epoch_authenticator(p, g).unwrap(),
    )
}

fn raw(p: &OpenMlsRustCrypto, g: &[u8]) -> MlsGroup {
    MlsGroup::load(p.storage(), &GroupId::from_slice(g))
        .unwrap()
        .unwrap()
}

fn kp_bytes(kp: &KeyPackage) -> Vec<u8> {
    ser(&MlsMessageOut::from(kp.clone()))
}

/// Control for the harness: the guarded member processes honest group traffic (an admin Commit adding a 0x004E
/// member) normally, so a refusal below is not the guard breaking groups.
#[test]
fn guarded_member_follows_an_honest_add() {
    let (a, _b, v, g) = setup();
    let c = (
        OpenMlsRustCrypto::default(),
        DeviceIdentity::generate().unwrap(),
    );
    let invite = (
        new_key_package(&c.0, &c.1).unwrap(),
        c.1.public_key().to_vec(),
    );
    let own = group::add_members(&a.0, &a.1, &g, &[invite]).unwrap();
    group::confirm_commit(&a.0, &a.1, &g).unwrap();
    let before = state(&v.0, &g).0;
    process_incoming(&v.0, &v.1, &own.commit, &[]).unwrap();
    assert_eq!(state(&v.0, &g).0, before + 1);
    assert_eq!(v.0.counting.foreign_verifies.load(Ordering::SeqCst), 0);
}

/// An admin whose provider is guarded (every store device) is handed a validly signed P-256 KeyPackage to add:
/// refused with the typed suite error, nothing staged, and no ECDSA verification reaches the inner crypto. Note: on
/// this path the wire-suite pre-check of `validate_peer_key_package` refuses first, so this proves the pre-check;
/// the guard itself is proven by the receive-path test below (it fails without `ProfileCrypto`).
#[test]
fn guarded_admin_refuses_to_add_a_p256_key_package() {
    let v = (guarded(), DeviceIdentity::generate().unwrap());
    let invites: Vec<_> = (0..2)
        .map(|_| {
            let x = (
                OpenMlsRustCrypto::default(),
                DeviceIdentity::generate().unwrap(),
            );
            (
                new_key_package(&x.0, &x.1).unwrap(),
                x.1.public_key().to_vec(),
            )
        })
        .collect();
    let created = group::create_group_chat(&v.0, &v.1, &invites).unwrap();
    let g = created.group_id;
    let kp = p256_key_package();
    let key = kp.leaf_node().signature_key().as_slice().to_vec();
    let before = state(&v.0, &g);
    assert_eq!(
        group::add_members(&v.0, &v.1, &g, &[(kp_bytes(&kp), key)]).unwrap_err(),
        Error::WrongCiphersuite
    );
    assert_eq!(state(&v.0, &g), before);
    assert_eq!(v.0.counting.foreign_verifies.load(Ordering::SeqCst), 0);
}

/// The receive path. Stock OpenMLS lets a member (here the admin, the most privileged sender) build a standalone Add
/// proposal carrying a validly signed P-256 KeyPackage (it will not commit it). A guarded member refuses it,
/// keeps its group unchanged, and no ECDSA verification ever reaches the inner crypto (OpenMLS verifies an added
/// KeyPackage under its own suite, so without the guard this is exactly where RustCrypto's ECDSA would run).
#[test]
fn guarded_member_refuses_a_p256_add_proposal_without_ecdsa() {
    let (a, b, v, g) = setup();
    let mut ga = raw(&a.0, &g);
    let (proposal, _) = ga
        .propose_add_member(&a.0, a.1.key_pair(), &p256_key_package())
        .unwrap();
    let proposal = ser(&proposal);
    let before = state(&v.0, &g);
    // The guard is what refuses it: verification of the P-256 leaf signature fails inside OpenMLS (an earlier,
    // unrelated refusal would leave this path unexercised).
    let err = process_incoming(&v.0, &v.1, &proposal, &[]).unwrap_err();
    assert!(
        matches!(&err, Error::Mls(m) if m.contains("KeyPackageVerifyError(InvalidLeafNodeSignature)")),
        "{err:?}"
    );
    assert_eq!(state(&v.0, &g), before);
    // A standalone proposal never moves the epoch, so also prove nothing was queued.
    let gv = MlsGroup::load(v.0.storage(), &GroupId::from_slice(&g))
        .unwrap()
        .unwrap();
    assert_eq!(gv.pending_proposals().count(), 0);
    assert_eq!(v.0.counting.foreign_verifies.load(Ordering::SeqCst), 0);
    // Control: the same proposal on an unguarded member does reach ECDSA verification (whatever its profile checks
    // decide afterwards), so the zero above is the guard's doing.
    // OpenMLS itself refuses the suite only AFTER it has run ECDSA on the KeyPackage.
    let err = process_incoming(&b.0, &b.1, &proposal, &[]).unwrap_err();
    assert!(
        matches!(&err, Error::Mls(m) if m.contains("InvalidAddProposalCiphersuite")),
        "{err:?}"
    );
    assert!(b.0.counting.foreign_verifies.load(Ordering::SeqCst) > 0);
    // The sender cannot commit its own stored proposal with stock OpenMLS (tripwire, see below).
    assert!(matches!(
        ga.commit_to_pending_proposals(&a.0, a.1.key_pair()),
        Err(CommitToPendingProposalsError::CreateCommitError(
            CreateCommitError::ProposalValidationError(
                ProposalValidationError::InvalidAddProposalCiphersuiteOrVersion
            )
        ))
    ));
}

/// Tripwire. A Commit that adds a P-256 KeyPackage cannot be produced with stock OpenMLS 0.9.2: its sender-side
/// proposal validation refuses it. A hostile member therefore needs a modified OpenMLS; the receive path is held by
/// `ProfileCrypto` (the standalone-proposal test above exercises it end to end). If this test ever fails, OpenMLS
/// started building such Commits: replace it with a receive-side test that feeds that Commit to a guarded member and
/// asserts refusal, an unchanged group and zero foreign verifications.
#[test]
fn stock_openmls_will_not_build_a_commit_adding_a_p256_key_package() {
    let (a, _b, _v, g) = setup();
    let mut ga = raw(&a.0, &g);
    let r = ga.add_members(&a.0, a.1.key_pair(), &[p256_key_package()]);
    assert!(
        matches!(
            r,
            Err(AddMembersError::CreateCommitError(
                CreateCommitError::ProposalValidationError(
                    ProposalValidationError::InvalidAddProposalCiphersuiteOrVersion
                )
            ))
        ),
        "{:?}",
        r.map(|_| ())
    );
}
