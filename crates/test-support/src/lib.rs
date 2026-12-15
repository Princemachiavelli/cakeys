//! Shared host oracles, independent DER fixtures, and process-shared PKCS#11 session helpers
//! compiled once for every integration test binary across `cakeys`, `caprobe`, and `camigrate`.

#![allow(clippy::missing_panics_doc, reason = "test helpers panic on fixture or token errors")]

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use std::path::PathBuf;

/// Returns the SHA-256 SRI digest (`sha256-...`) of `bytes`.
#[must_use]
pub fn sri(bytes: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    format!("sha256-{}", base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(bytes)))
}

/// A minimal DER writer for the test oracle, which is independent of the crates that the tool
/// uses.
#[must_use]
pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    if n < 0x80 {
        v.push(u8::try_from(n).unwrap());
    } else {
        let len: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        v.push(0x80 | u8::try_from(len.len()).unwrap());
        v.extend(len);
    }
    v.extend_from_slice(body);
    v
}

/// Parses one DER element and returns (tag, contents, rest). It is independent of the crates that
/// cakeys uses.
#[must_use]
pub fn der(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let (tag, first) = (input[0], input[1]);
    let (len, off) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        (input[2..2 + n].iter().fold(0, |acc, b| (acc << 8) | usize::from(*b)), 2 + n)
    };
    (tag, &input[off..off + len], &input[off + len..])
}

/// Returns the DER inside a PEM file.
#[must_use]
pub fn pem_der(path: &str) -> Vec<u8> {
    use base64::Engine;
    let text = std::fs::read_to_string(path).unwrap();
    let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(b64).unwrap()
}

/// Parses a PKCS#8 EC key and returns (curve OID as DER, private scalar, uncompressed public
/// point).
#[must_use]
pub fn ec_fixture(pkcs8: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, info, _) = der(pkcs8);
    let (_, _, rest) = der(info); // version
    let (_, alg, rest) = der(rest);
    let (_, _, curve) = der(alg); // id-ecPublicKey
    let curve_len = curve.len() - der(curve).2.len();
    let (_, inner, _) = der(rest); // OCTET STRING { ECPrivateKey }
    let (_, ec, _) = der(inner);
    let (_, _, rest) = der(ec); // version
    let (_, scalar, mut rest) = der(rest);
    loop {
        let (tag, body, next) = der(rest);
        if tag == 0xa1 {
            let (_, bits, _) = der(body);
            return (curve[..curve_len].to_vec(), scalar.to_vec(), bits[1..].to_vec());
        }
        rest = next;
    }
}

/// Returns the 32-byte seed of a PKCS#8 Ed25519 key (RFC 8410).
#[must_use]
pub fn ed25519_fixture(pkcs8: &[u8]) -> Vec<u8> {
    let (_, info, _) = der(pkcs8);
    let (_, _, rest) = der(info); // version
    let (_, _, rest) = der(rest); // algorithm
    let (_, inner, _) = der(rest); // OCTET STRING { CurvePrivateKey }
    der(inner).1.to_vec()
}

/// Parses a PKCS#8 RSA key and returns the modulus, the public and private exponents, the primes,
/// the CRT exponents and the coefficient.
#[must_use]
pub fn rsa_fixture(pkcs8: &[u8]) -> Vec<Vec<u8>> {
    let (_, info, _) = der(pkcs8);
    let (_, _, rest) = der(info); // version
    let (_, _, rest) = der(rest); // algorithm
    let (_, inner, _) = der(rest);
    let (_, key, _) = der(inner);
    let (_, _, mut rest) = der(key); // version
    let mut ints = Vec::new();
    while !rest.is_empty() {
        let (_, int, next) = der(rest);
        ints.push(int.iter().copied().skip_while(|b| *b == 0).collect());
        rest = next;
    }
    ints
}

/// Returns the token object template for a fixture certificate (`SoftHSM` requires
/// `CKA_SUBJECT`).
#[must_use]
pub fn cert_object(der: &[u8], label: &[u8], id: Option<u8>) -> Vec<Attribute> {
    let der = der.to_vec();
    let cert = <x509_cert::Certificate as x509_cert::der::Decode>::from_der(&der).unwrap();
    let subject = x509_cert::der::Encode::to_der(cert.tbs_certificate().subject()).unwrap();
    let mut t = vec![
        Attribute::Class(ObjectClass::CERTIFICATE),
        Attribute::CertificateType(cryptoki::object::CertificateType::X_509),
        Attribute::Token(true),
        Attribute::Label(label.to_vec()),
        Attribute::Subject(subject),
        Attribute::Value(der),
    ];
    t.extend(id.map(|i| Attribute::Id(vec![i])));
    t
}

/// Encodes an unsigned big-endian integer as a DER `INTEGER`.
#[must_use]
pub fn der_uint(b: &[u8]) -> Vec<u8> {
    let b: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
    let mut body = if b[0] & 0x80 != 0 { vec![0] } else { vec![] };
    body.extend(b);
    tlv(0x02, &body)
}

/// Encodes a DER `SubjectPublicKeyInfo` from its algorithm identifier body and raw public key
/// bytes.
#[must_use]
pub fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0];
    bits.extend_from_slice(key);
    tlv(0x30, &[tlv(0x30, algorithm), tlv(0x03, &bits)].concat())
}

/// Returns the point inside a `CKA_EC_POINT` value, which is a DER OCTET STRING around the point.
#[must_use]
pub fn unwrap_octets(v: &[u8]) -> Vec<u8> {
    assert_eq!(v[0], 0x04);
    let (len, off) = match v[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (v[2] as usize, 3),
        n => panic!("length form {n:#x}"),
    };
    assert_eq!(v.len(), off + len, "{v:02x?}");
    v[off..].to_vec()
}

/// The DER OID of an EC public key (`id-ecPublicKey`).
pub const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// The `CKA_EC_PARAMS` DER OID of `secp256r1` (P-256).
pub const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// The `CKA_EC_PARAMS` DER OID of `secp384r1` (P-384).
pub const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// The `CKA_EC_PARAMS` DER OID of `secp521r1` (P-521).
pub const P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
/// The `CKA_EC_PARAMS` DER OID of `edwards25519` (Ed25519).
pub const ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// The `CKA_EC_PARAMS` DER OID of `edwards448` (Ed448).
pub const ED448: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x71];

/// Replaces the private key under `label` with another key of the same kind, as a token that
/// swapped the key would hold. The function generates a pair with `mechanism` from `public` (the
/// curve or modulus) and `private` (usage and policy). The new public half is a session object, so
/// the public key object under the label is still the original's. The original private key is
/// destroyed, and the new private key takes the label, together with `extra` (for example, a
/// forged `CKA_PUBLIC_KEY_INFO`).
pub fn swap_private_key(
    s: &Session,
    label: &str,
    mechanism: &Mechanism,
    public: &[Attribute],
    private: &[Attribute],
    extra: &[Attribute],
) {
    let labelled = Attribute::Label(label.as_bytes().to_vec());
    let original = s.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), labelled.clone()]).unwrap();
    assert_eq!(original.len(), 1, "one private key under {label}");
    let public = [&[Attribute::Token(false)], public].concat();
    let private = [&[Attribute::Token(true)], private].concat();
    let (_, other) = s.generate_key_pair(mechanism, &public, &private).unwrap();
    s.destroy_object(original[0]).unwrap();
    s.update_attributes(other, &[&[labelled], extra].concat()).unwrap();
}

/// Returns the SPKI of the public key object under `label`, built from its raw PKCS#11
/// attributes.
#[must_use]
pub fn oracle_spki(s: &Session, label: &str) -> Vec<u8> {
    oracle_spki_with(s, label, unwrap_octets)
}

/// Works like [`oracle_spki`], with a custom `CKA_EC_POINT` unwrapper (for a known bug of a
/// module).
#[must_use]
#[expect(
    clippy::many_single_char_names,
    reason = "the DER-oracle bindings mirror the names in the specs they hand-roll"
)]
pub fn oracle_spki_with(s: &Session, label: &str, unwrap: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let h = s
        .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), Attribute::Label(label.as_bytes().to_vec())])
        .unwrap()[0];
    let a = s.get_attributes(h, &[AttributeType::KeyType]).unwrap();
    if let Attribute::KeyType(cryptoki::object::KeyType::RSA) = a[0] {
        let a = s.get_attributes(h, &[AttributeType::Modulus, AttributeType::PublicExponent]).unwrap();
        let (Attribute::Modulus(n), Attribute::PublicExponent(e)) = (&a[0], &a[1]) else { panic!() };
        let rsa = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
        spki(&rsa, &tlv(0x30, &[der_uint(n), der_uint(e)].concat()))
    } else {
        let a = s.get_attributes(h, &[AttributeType::EcParams, AttributeType::EcPoint]).unwrap();
        let (Attribute::EcParams(p), Attribute::EcPoint(q)) = (&a[0], &a[1]) else { panic!() };
        // PKCS#11 3.2 stores Edwards points raw (kryoptic's default), and earlier modules wrap
        // them in an OCTET STRING. The raw form has the exact point length, which is two bytes
        // shorter than the wrapped form.
        let raw = match p.as_slice() {
            ED25519 => Some(32),
            ED448 => Some(57),
            _ => None,
        };
        let point = if raw == Some(q.len()) { q.clone() } else { unwrap(q) };
        match p.as_slice() {
            ED25519 | ED448 => spki(p, &point),
            _ => spki(&[EC_PUBLIC_KEY, p.as_slice()].concat(), &point),
        }
    }
}

/// The host oracle for the AES commitments (`cmac`, `kcv-ecb`, `kcv-ecb-dec`, `kw`) of a known
/// AES-128/192/256 key.
#[must_use]
pub fn aes_commitment(key: &[u8], scheme: &str) -> String {
    use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
    use cmac::Mac;
    let label = format!("key-management/v1/{scheme}/CKK_AES/{}", key.len() * 8);
    let digest = <sha2::Sha256 as sha2::Digest>::digest(label.as_bytes());
    let mut block = aes::Block::default();
    block.copy_from_slice(&digest[..16]);
    macro_rules! with_cipher {
        ($aes:ty, $kw:ty) => {
            match scheme {
                "cmac" => {
                    let mut m = <cmac::Cmac<$aes> as KeyInit>::new_from_slice(key).unwrap();
                    m.update(label.as_bytes());
                    m.finalize().into_bytes().to_vec()
                }
                "kcv-ecb" => {
                    <$aes>::new_from_slice(key).unwrap().encrypt_block(&mut block);
                    block.to_vec()
                }
                "kcv-ecb-dec" => {
                    <$aes>::new_from_slice(key).unwrap().decrypt_block(&mut block);
                    block.to_vec()
                }
                "kw" => {
                    let mut buf = [0u8; 40];
                    <$kw>::new_from_slice(key).unwrap().wrap_key(&digest, &mut buf).unwrap().to_vec()
                }
                s => panic!("{s}"),
            }
        };
    }
    let out = match key.len() {
        16 => with_cipher!(aes::Aes128, aes_kw::KwAes128),
        24 => with_cipher!(aes::Aes192, aes_kw::KwAes192),
        32 => with_cipher!(aes::Aes256, aes_kw::KwAes256),
        n => panic!("AES key of {n} bytes"),
    };
    sri(&out)
}

/// The test process's one initialized context for a module file, which every current holder
/// shares. (Sessions on several test threads each initialized and finalized the module, and one
/// thread finalized it under another thread's session, which caused a SIGSEGV under a plain
/// parallel `cargo test`.) The last holder to drop it finalizes it, under the same lock that
/// initializes it, so a later holder initializes the module again. This matters because
/// `tpm2-pkcs11` sees objects that other processes made only after a new `C_Initialize`
/// (`cryptoki >= 0.11` no longer finalizes on drop).
pub struct Module {
    path: PathBuf,
    ctx: Pkcs11,
}

/// The contexts that are held now, by module file (its canonical path), with the number of
/// holders of each.
static MODULES: std::sync::Mutex<std::collections::BTreeMap<PathBuf, (Pkcs11, usize)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

impl Module {
    /// Holds `path`'s context, and initializes the module if nothing holds it. The key is the file,
    /// not the name, because a module named in two ways (a symlink, a relative path) is one library
    /// in the process, and a second `C_Initialize` of it fails.
    #[must_use]
    pub fn open(path: &str) -> Module {
        let file = std::fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
        let mut held = MODULES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (ctx, count) = held.entry(file.clone()).or_insert_with(|| {
            let ctx = Pkcs11::new(&file).unwrap();
            ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)).unwrap();
            (ctx, 0)
        });
        *count += 1;
        Module { path: file, ctx: ctx.clone() }
    }
}

impl std::ops::Deref for Module {
    type Target = Pkcs11;
    fn deref(&self) -> &Pkcs11 {
        &self.ctx
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        let mut held = MODULES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((ctx, count)) = held.get_mut(&self.path) {
            *count -= 1;
            if *count == 0 {
                let _ = ctx.clone().finalize();
                held.remove(&self.path);
            }
        }
    }
}

/// A logged-in session on the token `label`, on its module's shared context ([`Module`]).
pub struct TestSession {
    session: Option<Session>,
    ctx: Option<Module>,
}

impl std::ops::Deref for TestSession {
    type Target = Session;
    fn deref(&self) -> &Session {
        self.session.as_ref().unwrap()
    }
}

impl TestSession {
    /// Returns every object labelled `label`.
    #[must_use]
    pub fn labelled(&self, label: &str) -> Vec<cryptoki::object::ObjectHandle> {
        self.find_objects(&[Attribute::Label(label.as_bytes().to_vec())]).unwrap()
    }

    /// Destroys every object labelled with one of `labels`.
    pub fn clear(&self, labels: &[&str]) {
        for h in labels.iter().flat_map(|l| self.labelled(l)) {
            self.destroy_object(h).unwrap();
        }
    }
}

impl Drop for TestSession {
    fn drop(&mut self) {
        // Drop the session before the context on which it was opened.
        drop(self.session.take());
        drop(self.ctx.take());
    }
}

/// Opens a User session on the token `label`, sharing the process's initialized [`Module`].
#[must_use]
pub fn open_session(module: &str, label: &str, pin: &str) -> TestSession {
    let ctx = Module::open(module);
    let slot = ctx
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| ctx.get_token_info(*s).unwrap().label() == label)
        .unwrap();
    let session = ctx.open_rw_session(slot).unwrap();
    // The login state belongs to the application (PKCS#11 §5.6), so another thread's session on
    // the shared context may have logged in already.
    match session.login(UserType::User, Some(&AuthPin::new(pin.into()))) {
        Ok(()) | Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)) => {}
        Err(e) => panic!("login to '{label}': {e}"),
    }
    TestSession { session: Some(session), ctx: Some(ctx) }
}

/// Opens a Security Officer session on the token `label` (SO PIN `so_pin`), on its module's shared
/// context ([`Module`]). It is for a test that plants an object that only the SO may make (a
/// `CKA_TRUSTED` key), without initializing and finalizing the module under another holder. No user
/// session of the process may be logged in on the token while this session is open (PKCS#11 §5.6).
#[must_use]
pub fn open_so_session(module: &str, label: &str, so_pin: &str) -> TestSession {
    let ctx = Module::open(module);
    let slot = ctx
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| ctx.get_token_info(*s).unwrap().label() == label)
        .unwrap();
    let session = ctx.open_rw_session(slot).unwrap();
    if let Err(e) = session.login(UserType::So, Some(&AuthPin::new(so_pin.into()))) {
        panic!("SO login to '{label}': {e}");
    }
    TestSession { session: Some(session), ctx: Some(ctx) }
}
