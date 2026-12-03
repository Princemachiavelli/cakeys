//! The token's own steps on the reference token, in-process: a module's own generation, the
//! destroys, the repairs of a read, the checks of a key's type and of a certificate's `CKA_ID`,
//! what a delete says it left, and the order in which `create` opens tokens and saves the lock.
//! The tests are skipped without `CAKEYS_TEST_MODULE`.

#[path = "../../test-skip.rs"]
mod test_skip;

use cakeys_core::config::{Binding, Config, Locator, Lock, ModuleInfo, Object, SpecCfg};
use cakeys_core::{Check, KmError};
use cakeys_pkcs11::ops::{self, Action, Deleted, LockWrite, Notes, Planned, Target};
use cakeys_pkcs11::provider::AttestCtx;
use cakeys_pkcs11::token::Access;
use cakeys_pkcs11::{
    Attributes, ChainTime, Checked, Destroy, Generation, Provider, Registry, SessionKey, Template, Token,
};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The tests of one process share the token, so each takes it in turn.
static TOKEN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Returns the reference module and the turn on its token, or `None` (with a note) when the
/// harness sets none.
fn softhsm(test: &str) -> Option<(String, std::sync::MutexGuard<'static, ()>)> {
    let Ok(module) = std::env::var("CAKEYS_TEST_MODULE") else {
        test_skip::skip(test, "CAKEYS_TEST_REQUIRE", "CAKEYS_TEST_MODULE is not set");
        return None;
    };
    cakeys_profile::Set::activate_embedded().unwrap();
    Some((module, TOKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner)))
}

/// Returns keys.toml for the token `t` (the harness's `kmtest` through `module`, under the
/// provider `provider`) with the objects and specs of `rest`.
fn config(test: &str, module: &str, provider: &str, rest: &str) -> Config {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cakeys-token-steps-{test}"));
    std::fs::create_dir_all(&dir).unwrap();
    let pin = dir.join("pin");
    std::fs::write(&pin, "1234\n").unwrap();
    cakeys_core::testing::config(&format!(
        "[tokens.t]\nmodule = \"{module}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\nprovider = \"{provider}\"\n\n{rest}",
        pin.display()
    ))
}

/// An EC P-256 key of the spec `s`, made by `origin` under the label `label`.
fn ec_spec(label: &str, origin: &str) -> String {
    format!(
        "[objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.s]\nobject = \"k\"\nattributes = {{ CKA_SIGN = true }}\n\
         tokens.t = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"{origin}\" }}\n"
    )
}

fn open(cfg: &Config, registry: &Registry, access: Access) -> cakeys_core::Result<Token> {
    Token::open("t", &cfg.tokens()["t"], None, registry, access, ChainTime::Unchecked)
}

/// The DER of a named curve's OID.
fn curve(oid: &[u8]) -> Vec<u8> {
    [&[0x06, u8::try_from(oid.len()).unwrap()][..], oid].concat()
}

const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// Generates an EC key pair on `curve_oid` under `label` (with `id`, and with `CKA_DERIVE` as
/// `derive`), and returns the private key.
fn ec_pair(s: &Session, curve_oid: &[u8], label: &str, id: &[u8], derive: bool) -> ObjectHandle {
    let common = |extra: Vec<Attribute>| {
        let mut t = vec![Attribute::Token(true), Attribute::Label(label.into()), Attribute::Id(id.to_vec())];
        t.extend(extra);
        t
    };
    let public = common(vec![Attribute::EcParams(curve(curve_oid)), Attribute::Verify(true)]);
    let private = common(vec![Attribute::Private(true), Attribute::Sign(true), Attribute::Derive(derive)]);
    s.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &private).unwrap().1
}

/// Generates an RSA 2048 key pair under `label` with `CKA_DERIVE = false`, and returns the
/// private key.
fn rsa_pair(s: &Session, label: &str) -> ObjectHandle {
    let common = vec![Attribute::Token(true), Attribute::Label(label.into())];
    let public = [common.clone(), vec![Attribute::ModulusBits(2048.into()), Attribute::Verify(true)]].concat();
    let private = [common, vec![Attribute::Private(true), Attribute::Sign(true), Attribute::Derive(false)]].concat();
    s.generate_key_pair(&Mechanism::RsaPkcsKeyPairGen, &public, &private).unwrap().1
}

/// A provider with the default behaviour, except as its fields say: it generates AES keys from
/// its own template (`own`), it destroys the first or the later handles itself before the
/// default destroy (`gone`), it repairs `CKA_DERIVE` of EC keys to true (`repairs`), and it
/// records each session key that it is asked about (`sessions`).
struct Probe {
    name: &'static str,
    own: bool,
    gone: Option<Gone>,
    repairs: bool,
    sessions: Arc<Mutex<Vec<SessionKey>>>,
}

#[derive(Clone, Copy)]
enum Gone {
    First,
    Later,
}

impl Probe {
    fn named(name: &'static str) -> Probe {
        Probe { name, own: false, gone: None, repairs: false, sessions: Arc::default() }
    }
}

impl Provider for Probe {
    fn name(&self) -> &'static str {
        self.name
    }
    fn matches(&self, _: &ModuleInfo) -> bool {
        false
    }
    fn generation(
        &self,
        _: Object<'_>,
        _: &SpecCfg,
        loc: &Locator,
        _: Option<Binding>,
    ) -> cakeys_core::Result<Option<Generation>> {
        let Locator::Label(label) = loc else { return Ok(None) };
        Ok(self.own.then(|| Generation {
            keygen: MechanismType::AES_KEY_GEN,
            template: vec![
                Attribute::Token(true),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::ValueLen(32.into()),
                Attribute::Sign(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
            ],
        }))
    }
    fn destroy(&self, tok: &Token, req: &Checked<Destroy<'_>>) -> cakeys_core::Result<usize> {
        let gone = match self.gone {
            Some(Gone::First) => &req.handles[..1],
            Some(Gone::Later) => &req.handles[1..],
            None => &[],
        };
        for h in gone {
            tok.raw().destroy_object(*h).unwrap();
        }
        tok.destroy_plain(req)
    }
    fn template(&self, req: &Template<'_>, _: &mut Attributes) -> cakeys_core::Result<()> {
        if let Template::Session(key) = req {
            self.sessions.lock().unwrap().push(*key);
        }
        Ok(())
    }
    fn repairs(&self) -> &'static [(AttributeType, KeyType)] {
        if self.repairs { &[(AttributeType::Derive, KeyType::EC)] } else { &[] }
    }
    fn policy_flag(&self, _: AttributeType, reported: bool, _: &dyn Fn() -> Option<KeyType>) -> bool {
        reported || self.repairs
    }
}

/// A module that generates only from its own template gets the key that the template makes.
#[test]
fn a_modules_own_generation_makes_its_key() {
    let Some((module, _turn)) = softhsm("a_modules_own_generation_makes_its_key") else { return };
    let cfg = config(
        "own",
        &module,
        "own",
        "[objects.k]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
         [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
         tokens.t = { locator = { CKA_LABEL = \"own-aes\" }, origin = \"create\" }\n",
    );
    let tok = open(&cfg, &Registry::new().with(Probe { own: true, ..Probe::named("own") }), Access::Write).unwrap();
    let t = Target::new(&cfg, "s", "t").unwrap();
    assert!(tok.find_key(t.object.cfg(), &t.on_token.locator, false).unwrap().is_none());
    tok.create(t.object, t.spec, &t.on_token.locator, None).unwrap();
    assert!(tok.find_key(t.object.cfg(), &t.on_token.locator, false).unwrap().is_some(), "the module's own key");
}

/// A destroy counts an object that is already gone as destroyed only after the first handle: a
/// module may remove a key's public half together with the key (libkmsp11), but the first
/// handle was just identified, so its absence is a failure.
#[test]
fn only_a_later_handle_may_be_gone_before_its_destroy() {
    let Some((module, _turn)) = softhsm("only_a_later_handle_may_be_gone_before_its_destroy") else { return };
    for (gone, name) in [(Gone::Later, "gone-later"), (Gone::First, "gone-first")] {
        let cfg = config(name, &module, name, &ec_spec(name, "adopt"));
        let registry = Registry::new().with(Probe { gone: Some(gone), ..Probe::named(name) });
        let tok = open(&cfg, &registry, Access::Write).unwrap();
        let t = Target::new(&cfg, "s", "t").unwrap();
        let loc = &t.on_token.locator;
        let private = ec_pair(tok.raw(), P256, name, b"", false);
        let public = tok.find(ObjectClass::PUBLIC_KEY, loc).unwrap();
        let destroyed = tok.destroy_handles(t.object.cfg(), loc, &[vec![private], public].concat());
        match gone {
            Gone::Later => assert_eq!((destroyed.unwrap(), tok.find_any(loc).unwrap().len()), (2, 0)),
            Gone::First => {
                assert!(matches!(destroyed, Err(KmError::Unavailable(_))), "{destroyed:?}");
                assert_eq!(tok.find_any(loc).unwrap().len(), 1, "the public half, not reached");
            }
        }
    }
}

/// A provider's repair applies only to the key type that it declares: an RSA key's `CKA_DERIVE`
/// reads as the module reports it.
#[test]
fn a_repair_applies_only_to_its_key_type() {
    let Some((module, _turn)) = softhsm("a_repair_applies_only_to_its_key_type") else { return };
    let cfg = config("repairs", &module, "repairs", &ec_spec("unused", "adopt"));
    let registry = Registry::new().with(Probe { repairs: true, ..Probe::named("repairs") });
    let tok = open(&cfg, &registry, Access::Write).unwrap();
    let derive = |h| tok.policy(h).unwrap().get("CKA_DERIVE").map(ToString::to_string);
    let ec = ec_pair(tok.raw(), P256, "repaired-ec", b"", false);
    let rsa = rsa_pair(tok.raw(), "repaired-rsa");
    assert_eq!(derive(ec).as_deref(), Some("true"), "the declared repair");
    assert_eq!(derive(rsa).as_deref(), Some("false"), "no repair declared for RSA");
}

/// The type check refuses a key on another curve than the object's (13), and a key's immutable
/// facts name its generation mechanism only when the key was generated: `CKM_RSA_PKCS_KEY_PAIR_GEN`
/// is 0, and an imported key reports `CK_UNAVAILABLE_INFORMATION`.
#[test]
fn a_key_is_checked_by_its_curve_and_reads_its_generation() {
    let Some((module, _turn)) = softhsm("a_key_is_checked_by_its_curve_and_reads_its_generation") else { return };
    let cfg = config("kinds", &module, "generic", &ec_spec("p384", "adopt"));
    let tok = open(&cfg, &Registry::new(), Access::Write).unwrap();
    let t = Target::new(&cfg, "s", "t").unwrap();
    let p384 = ec_pair(tok.raw(), P384, "p384", b"", false);
    let e = tok.check(p384, t.object, t.spec).unwrap_err();
    assert!(matches!(&e, KmError::Conflict(_)) && e.check() == Some(Check::ObjectType), "{e:?}");
    let p256 = ec_pair(tok.raw(), P256, "p256", b"", false);
    tok.check(p256, t.object, t.spec).unwrap();
    let rsa = rsa_pair(tok.raw(), "generated-rsa");
    assert_eq!(tok.immutables(rsa).unwrap().key_gen_mechanism.as_deref(), Some("CKM_RSA_PKCS_KEY_PAIR_GEN"));
    let imported = tok
        .raw()
        .create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::Token(true),
            Attribute::Label(b"imported".to_vec()),
            Attribute::Value(vec![7; 32]),
        ])
        .unwrap();
    assert_eq!(tok.immutables(imported).unwrap().key_gen_mechanism, None);
}

/// A certificate whose `CKA_ID` two private keys share is ambiguous (12), as a private key's
/// would be: a consumer that selects the key by the certificate's ID may get the other key.
#[test]
fn a_certificates_id_names_one_private_key() {
    let Some((module, _turn)) = softhsm("a_certificates_id_names_one_private_key") else { return };
    let cfg = config(
        "cert-id",
        &module,
        "generic",
        "[objects.c]\nclass = \"CKO_CERTIFICATE\"\ncertificateType = \"CKC_X_509\"\n\n\
         [specs.s]\nobject = \"c\"\ntokens.t = { locator = { CKA_LABEL = \"cert\" }, origin = \"adopt\" }\n",
    );
    let tok = open(&cfg, &Registry::new(), Access::Write).unwrap();
    let t = Target::new(&cfg, "s", "t").unwrap();
    let der = include_bytes!("../../cli/tests/fixtures/adopt-cert.der").to_vec();
    tok.raw()
        .create_object(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(cryptoki::object::CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Label(b"cert".to_vec()),
            Attribute::Id(vec![0x42]),
            // SoftHSM requires a subject; nothing here reads it.
            Attribute::Subject(vec![0x30, 0x00]),
            Attribute::Value(der),
        ])
        .unwrap();
    let resolve = || ops::resolve(&t, &tok, &Lock::default(), &mut Notes::default());
    assert!(resolve().unwrap().is_some(), "one certificate and no private key");
    for label in ["first", "second"] {
        ec_pair(tok.raw(), P256, label, &[0x42], false);
    }
    let e = resolve().unwrap_err();
    assert!(matches!(&e, KmError::Ambiguous(_)) && e.check() == Some(Check::CkaIdUnique), "{e:?}");
}

/// A delete says that it left public key objects under the locator only when it left some: one
/// that holds another key is left and named, and the key's own public half goes with it.
#[test]
fn a_delete_names_only_what_it_left() {
    let Some((module, _turn)) = softhsm("a_delete_names_only_what_it_left") else { return };
    // An RSA key: its private key holds its public key, so a second public key object under the
    // locator is told apart from its own.
    let rsa = "[objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048\n\n\
               [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
               tokens.t = { locator = { CKA_LABEL = \"deleted\" }, origin = \"create\" }\n";
    let cfg = config("delete", &module, "generic", rsa);
    let tok = open(&cfg, &Registry::new(), Access::Write).unwrap();
    let t = Target::new(&cfg, "s", "t").unwrap();
    let left = |other: bool| {
        let mut lock = Lock::default();
        ops::create(&t, &tok, &mut lock, LockWrite::Record, &mut Notes::default()).unwrap();
        if other {
            let stray = rsa_pair(tok.raw(), "deleted");
            tok.raw().destroy_object(stray).unwrap();
        }
        let mut notes = Notes::default();
        let (deleted, _) = ops::delete(&t, &tok, &mut lock, None, false, &mut notes).unwrap();
        assert_eq!(deleted, Deleted::Deleted);
        let lines: Vec<&String> = notes.lines().iter().filter(|l| l.contains("left")).collect();
        tok.destroy(t.object.cfg(), &t.on_token.locator).unwrap();
        lines.len()
    };
    assert_eq!(left(false), 0, "nothing left");
    assert_eq!(left(true), 1, "the other key's public half");
}

/// `create` opens each token once for the pairs on it, in the dry run as in the run. A lock that
/// cannot be saved ends the run at the pair that it records, and the run reports no change.
#[test]
fn create_opens_a_token_once_and_reports_only_what_it_saved() {
    let Some((module, _turn)) = softhsm("create_opens_a_token_once_and_reports_only_what_it_saved") else { return };
    let rest = "[objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
                [objects.b]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
                [specs.sa]\nobject = \"a\"\nattributes = { CKA_SIGN = true }\n\
                tokens.t = { locator = { CKA_LABEL = \"made-a\" }, origin = \"create\" }\n\n\
                [specs.sb]\nobject = \"b\"\nattributes = { CKA_SIGN = true }\n\
                tokens.t = { locator = { CKA_LABEL = \"made-b\" }, origin = \"create\" }\n";
    let cfg = config("create", &module, "generic", rest);
    let registry = Registry::new();
    let planned = |spec| Planned {
        spec,
        token: "t",
        object: if spec == "sa" { "a" } else { "b" },
        action: Action::Create,
        refusals: vec![],
        deferred: vec![],
        notes: vec![],
        on_token: false,
        failed: None,
    };
    let count = std::cell::Cell::new(0);
    let (opened, cfg, registry) = (&count, &cfg, &registry);
    let open_as = |access| {
        move |_: &str, _: &mut Notes| {
            opened.set(opened.get() + 1);
            open(cfg, registry, access)
        }
    };
    let mut plan = [planned("sa"), planned("sb")];
    ops::plan_on_tokens(cfg, &mut plan, &open_as(Access::DryWrite), &Lock::default(), &mut Notes::default());
    assert!(plan.iter().all(|p| p.failed.is_none() && p.action == Action::Create), "both ready");
    assert_eq!(opened.get(), 1, "the dry run");
    let ready: Vec<_> = plan.iter().filter_map(Planned::ready).collect();
    let mut lock = Lock::default();
    let mut persist =
        |_: &Lock| -> cakeys_core::Result<()> { Err(KmError::Unavailable("the lock is read-only".into())) };
    let done = ops::create_selected(
        cfg,
        &ready,
        &open_as(Access::Write),
        &mut lock,
        LockWrite::Record,
        &mut persist,
        &mut Notes::default(),
    );
    assert!(!done.changed, "nothing was saved");
    assert_eq!(done.reached.len(), 1);
    assert!(matches!(done.failed(), Some(KmError::Unavailable(_))));
}

/// A module profile that says the module makes no public key objects, and derives only into an
/// extractable secret (as ykcs11's does), is what the open token answers: an import makes only
/// the private key, and the `pop-ecdh` proof's secret that the import checks is the readable one.
#[test]
fn the_open_token_answers_as_its_module_profile_says() {
    let Some((module, _turn)) = softhsm("the_open_token_answers_as_its_module_profile_says") else { return };
    let cfg = config(
        "profiled",
        &module,
        "profiled",
        "[objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.s]\nobject = \"k\"\nattributes = { CKA_DERIVE = true }\n\
         tokens.t = { locator = { CKA_LABEL = \"profiled\" }, origin = \"import\", binding = \"pop-ecdh\" }\n",
    );
    let probe = Probe::named("profiled");
    let sessions = Arc::clone(&probe.sessions);
    let mut tok = open(&cfg, &Registry::new().with(probe), Access::Write).unwrap();
    let t = Target::new(&cfg, "s", "t").unwrap();
    let proof = |sealed| SessionKey::ProofSecret { binding: Binding::PopEcdh, sealed };
    let asked = |tok: &Token| {
        sessions.lock().unwrap().clear();
        ops::check_import(&t, tok).unwrap();
        sessions.lock().unwrap().clone()
    };
    assert!(tok.accepts_public_key_objects(), "SoftHSM's own profile");
    assert_eq!(asked(&tok), [proof(true)]);
    tok.profiles.module = Some(
        cakeys_profile::Profile::from_toml(
            "profile = \"m/1\"\nmode = \"observed\"\n\
             [capabilities]\n\"derive.ecdh.sealed\" = { answer = \"no\" }\n\
             [[migration.public-accepts]]\nclass = \"CKO_CERTIFICATE\"\n",
        )
        .unwrap(),
    );
    assert!(!tok.accepts_public_key_objects());
    assert_eq!(asked(&tok), [proof(false)]);
}

/// A provider's attestation of a private key must name the key's SPKI to cross-check against:
/// without one, it is refused (15) instead of attesting unknown material.
#[test]
fn an_attestation_of_a_private_key_needs_its_spki() {
    let Some((module, _turn)) = softhsm("an_attestation_of_a_private_key_needs_its_spki") else { return };
    let cfg = config("attest", &module, "generic", &ec_spec("attested", "adopt"));
    let tok = open(&cfg, &Registry::new(), Access::Write).unwrap();
    let t = Target::new(&cfg, "s", "t").unwrap();
    let key = ec_pair(tok.raw(), P256, "attested", b"", false);
    let spki = tok.spki(key, &t.on_token.locator).unwrap();
    let ctx = |spki| AttestCtx {
        session: tok.raw(),
        cfg: &cfg.tokens()["t"],
        module_version: "2.6",
        has_mechanism: &|_| true,
        token_name: "t",
        key,
        object: t.object.cfg(),
        spki,
        commitments: &[],
        pin: None,
        provision: false,
        chain_time: ChainTime::Unchecked,
    };
    assert_eq!(ctx(Some(spki.as_slice())).required_spki().unwrap(), Some(spki.as_slice()));
    let e = ctx(None).required_spki().unwrap_err();
    assert_eq!(e.exit_code(), 15, "{e}");
}
