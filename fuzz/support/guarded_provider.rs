//! The provider shape the store ships: RustCrypto wrapped in `ProfileCrypto`, so the MLS fuzz targets
//! exercise the same Ed25519-only, 0x004E-only crypto as production instead of the unguarded provider.
//! Included by the MLS targets with `#[path]`; not a target itself. It lives outside `fuzz_targets/` because
//! `scripts/fuzz-campaign.sh` requires that directory to hold exactly the `cargo fuzz list` targets.

use std::sync::OnceLock;

use openmls_rust_crypto::{OpenMlsRustCrypto, RustCrypto};
use openmls_traits::OpenMlsProvider;
use securecore_core::verify_guard::ProfileCrypto;

static CRYPTO: OnceLock<RustCrypto> = OnceLock::new();

pub struct Guarded {
    crypto: ProfileCrypto<'static, RustCrypto>,
    base: OpenMlsRustCrypto,
}

impl Guarded {
    pub fn new() -> Self {
        Self {
            crypto: ProfileCrypto(CRYPTO.get_or_init(RustCrypto::default)),
            base: OpenMlsRustCrypto::default(),
        }
    }
}

impl OpenMlsProvider for Guarded {
    type CryptoProvider = ProfileCrypto<'static, RustCrypto>;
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
