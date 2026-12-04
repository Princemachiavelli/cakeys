//! The software TPM of this crate's own tests: the tests named `swtpm_*` run against a swtpm with
//! tpm2-pkcs11's token `kmtest` (user PIN 1234) on it, which nix/test-tokens.sh starts for them
//! (nix/tpm2-test-env.sh), and against the modules of `CAKEYS_TPM_MODULE` (nixpkgs' tpm2-pkcs11,
//! the store path) and `CAKEYS_TPM_VENDOR_MODULE` (with the vendor mechanisms). Under nextest each
//! test has a TPM of its own; under cargo test the tests of the binary share one, one at a time,
//! so each test uses Attestation Key handles and key labels of its own. Without
//! `CAKEYS_TPM_MODULE` the tests skip (`crates/test-skip.rs`), unless `CAKEYS_TPM_REQUIRE` is set.

use super::{AttestCtx, parse_tcti};
use crate::test_skip::skip;
use cakeys_core::config::{ObjectCfg, TokenCfg, parse_config_with};
use cakeys_core::id::Curve;
use cakeys_core::types::{KeyType, ObjectClass};
use cakeys_pkcs11::ChainTime;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The DER of the curve OID of NIST P-256, as `CKA_EC_PARAMS`.
const P256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// The tests of one process take the TPM in turn.
static TURN: Mutex<()> = Mutex::new(());

/// One test's turn on the software TPM.
pub(crate) struct Tpm {
    _turn: MutexGuard<'static, ()>,
}

/// Returns the TPM for test `test`, or `None` when the test skips: without `CAKEYS_TPM_MODULE`,
/// or, with `vendor`, without `CAKEYS_TPM_VENDOR_MODULE`.
///
/// # Panics
///
/// When the module is set but this test has no swtpm: nix/test-tokens.sh did not route it to one.
pub(crate) fn tpm(test: &str, vendor: bool) -> Option<Tpm> {
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    for (module, require) in
        [("CAKEYS_TPM_MODULE", "CAKEYS_TPM_REQUIRE"), ("CAKEYS_TPM_VENDOR_MODULE", "CAKEYS_TPM_VENDOR_REQUIRE")]
            .into_iter()
            .take(if vendor { 2 } else { 1 })
    {
        if std::env::var_os(module).is_none() {
            skip(test, require, &format!("{module} is not set"));
            return None;
        }
    }
    assert!(
        std::env::var_os("CAKEYS_TPM_SWTPM").is_some() && std::env::var_os("TPM2_PKCS11_TCTI").is_some(),
        "{test}: CAKEYS_TPM_MODULE is set, but this test has no swtpm (nix/test-tokens.sh routes cakeys_tpm2_pkcs11/*::swtpm_*)"
    );
    Some(Tpm { _turn: turn })
}

/// A module, loaded once per process, and the slot of the token `kmtest`.
#[derive(Clone, Copy)]
pub(crate) struct Module {
    pub(crate) pkcs11: &'static Pkcs11,
    pub(crate) slot: Slot,
}

impl Module {
    /// Returns whether the module answers `C_GetMechanismInfo` for `m`, as cakeys asks it
    /// (`AttestCtx::has_mechanism`).
    pub(crate) fn has(&self, m: MechanismType) -> bool {
        self.pkcs11.get_mechanism_info(self.slot, m).is_ok()
    }

    /// Opens a session on `kmtest`, logged in as the user.
    pub(crate) fn session(&self) -> Session {
        let session = self.pkcs11.open_rw_session(self.slot).unwrap();
        match session.login(UserType::User, Some(&AuthPin::new("1234".to_owned().into()))) {
            Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => session,
            Err(e) => panic!("C_Login: {e}"),
        }
    }
}

#[expect(clippy::unused_self, reason = "a method of the turn: only a test that holds it reaches the TPM")]
impl Tpm {
    /// Returns an ESAPI context on the TPM that the modules use (`TPM2_PKCS11_TCTI`).
    pub(crate) fn esys(&self) -> tss_esapi::Context {
        // The TCTI loader opens the TCTI by its library name (`normalize_tcti`), which only the
        // module, loaded by its path, has loaded into the process; so it is loaded first, as it
        // always is when cakeys attests.
        let _ = self.module("CAKEYS_TPM_MODULE");
        let tcti = std::env::var("TPM2_PKCS11_TCTI").unwrap();
        super::esys::context(&parse_tcti("$TPM2_PKCS11_TCTI", &tcti).unwrap()).unwrap()
    }

    /// Returns the module of `var` (`CAKEYS_TPM_MODULE` or `CAKEYS_TPM_VENDOR_MODULE`).
    pub(crate) fn module(&self, var: &str) -> Module {
        static LOADED: Mutex<Vec<(PathBuf, &'static Pkcs11)>> = Mutex::new(Vec::new());
        let path = PathBuf::from(std::env::var_os(var).unwrap());
        let mut loaded = LOADED.lock().unwrap_or_else(PoisonError::into_inner);
        let pkcs11 = if let Some((_, pkcs11)) = loaded.iter().find(|(p, _)| *p == path) {
            *pkcs11
        } else {
            let pkcs11 = load(&path);
            loaded.push((path, pkcs11));
            pkcs11
        };
        Module { pkcs11, slot: kmtest(pkcs11) }
    }

    /// Returns a new instance of the store path's module (`CAKEYS_TPM_MODULE`), loaded from a copy
    /// of its file, which reads the store as it is now. The instance that [`Tpm::module`] loaded
    /// keeps what it read when it was initialised.
    pub(crate) fn fresh_module(&self, dir: &Path) -> Module {
        let copy = dir.join("libtpm2_pkcs11-fresh.so");
        std::fs::copy(std::env::var_os("CAKEYS_TPM_MODULE").unwrap(), &copy).unwrap();
        let pkcs11 = load(&copy);
        Module { pkcs11, slot: kmtest(pkcs11) }
    }

    /// Generates a P-256 key pair on the token, labelled `label` (its `CKA_ID` too), and returns
    /// the private key and the public key's SPKI.
    pub(crate) fn p256(&self, session: &Session, label: &str) -> (ObjectHandle, Vec<u8>) {
        let common = |extra: Attribute| {
            vec![Attribute::Token(true), Attribute::Label(label.into()), Attribute::Id(label.into()), extra]
        };
        let (public, private) = session
            .generate_key_pair(
                &Mechanism::EccKeyPairGen,
                &[common(Attribute::Verify(true)), vec![Attribute::EcParams(P256.to_vec())]].concat(),
                &[common(Attribute::Sign(true)), vec![Attribute::Private(true)]].concat(),
            )
            .unwrap();
        let point = match session.get_attributes(public, &[AttributeType::EcPoint]).unwrap().as_slice() {
            [Attribute::EcPoint(point)] => point.clone(),
            other => panic!("the public key's CKA_EC_POINT: {other:?}"),
        };
        (private, Curve::P256.spki_from_point(&point).unwrap())
    }
}

fn load(path: &Path) -> &'static Pkcs11 {
    let pkcs11 = Pkcs11::new(path).unwrap();
    pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)).unwrap();
    Box::leak(Box::new(pkcs11))
}

fn kmtest(pkcs11: &Pkcs11) -> Slot {
    pkcs11
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| pkcs11.get_token_info(*s).unwrap().label() == "kmtest")
        .expect("the token kmtest (nix/tpm2-test-env.sh)")
}

/// Returns the token `tpm` on `kmtest` with the `options` lines (`[tokens.tpm.options]`).
pub(crate) fn token(options: &str) -> TokenCfg {
    let text = format!("[tokens.tpm]\ntokenLabel = \"kmtest\"\n[tokens.tpm.options]\n{options}\n");
    parse_config_with(&text, Path::new("keys.toml"), &|_| None).unwrap().tokens()["tpm"].clone()
}

/// A P-256 private key, as keys.toml describes it.
pub(crate) fn p256_object() -> ObjectCfg {
    ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::Ec))
}

/// Returns the context of an attestation of `key` (with the SPKI `spki`) on `session`, logged in
/// with the PIN; `provision` as under `lock`.
pub(crate) fn ctx<'a>(
    session: &'a Session,
    cfg: &'a TokenCfg,
    object: &'a ObjectCfg,
    has_mechanism: &'a dyn Fn(MechanismType) -> bool,
    (key, spki): (ObjectHandle, &'a [u8]),
    provision: bool,
) -> AttestCtx<'a> {
    AttestCtx {
        session,
        cfg,
        module_version: "1.10",
        has_mechanism,
        token_name: "tpm",
        key,
        object,
        spki: Some(spki),
        commitments: &[],
        pin: Some("1234"),
        provision,
        chain_time: ChainTime::Unchecked,
    }
}
