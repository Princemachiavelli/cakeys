//! Shared fixtures and helpers for `camigrate`'s cross-reference test binaries (`dry_run` and
//! `moves`).
#![allow(dead_code, reason = "each test binary uses a subset of the shared helpers")]

use crate::common::open_session;
use crate::common::xref::{Env, Ref};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use x509_cert::der::{Decode as _, Encode as _};

/// The `extra` arguments of [`Env::spec`]: `CREATE` for a pair that `cakeys create` makes (a
/// source or a transport key), and `IMPORT` for a pair on which a move lands. A pair with neither
/// is adopted.
pub(crate) const CREATE: &str = ", origin = \"create\"";
pub(crate) const IMPORT: &str = ", origin = \"import\"";

pub(crate) const CERT_RSA: &[u8] = include_bytes!("../../../cli/tests/fixtures/adopt-cert.der");
pub(crate) const CERT_P384: &[u8] = include_bytes!("../../../cli/tests/fixtures/adopt-cert-p384.der");

/// Returns a certificate's SPKI from its DER (`common::spki` builds one from its parts).
pub(crate) fn cert_spki(cert: &[u8]) -> Vec<u8> {
    x509_cert::Certificate::from_der(cert).unwrap().tbs_certificate().subject_public_key_info().to_der().unwrap()
}

/// Returns a certificate's subject key as the attributes of a public key object: an EC or Edwards
/// point as a DER OCTET STRING, together with the curve's parameters.
pub(crate) fn point_key(cert: &[u8], kt: KeyType, params: &[u8]) -> Vec<Attribute> {
    let spki = cert_spki(cert);
    let info = x509_cert::spki::SubjectPublicKeyInfoRef::from_der(&spki).unwrap();
    let point = x509_cert::der::asn1::OctetStringRef::new(info.subject_public_key.as_bytes().unwrap()).unwrap();
    vec![
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(kt),
        Attribute::EcParams(params.to_vec()),
        Attribute::EcPoint(point.to_der().unwrap()),
    ]
}

/// RSA key that only unwraps and never leaves the token, and that proves possession by unwrapping
/// (`pop-unwrap`). Its token names it with [`names_transport`].
pub(crate) fn transport_key(r: &Ref) -> String {
    format!("[objects.tk-{0}]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 3072\n\n", r.name)
        + &Env::spec(
            &format!("tk-{}", r.name),
            &format!("tk-{}", r.name),
            "attributes = { CKA_UNWRAP = true, CKA_EXTRACTABLE = false }\n",
            &[r],
            &format!("tk-{}", r.name),
            ", origin = \"create\", binding = \"pop-unwrap\"",
        )
}

/// Writes keys.toml with `body`. Each reference that `holds` selects names its [`transport_key`]
/// (`transportWith`).
pub(crate) fn names_transport(e: &Env, body: &str, holds: impl Fn(&Ref) -> bool) {
    e.config_with(body, &|r| {
        if holds(r) { format!("migrate = {{ transportWith = \"tk-{}\" }}\n", r.name) } else { String::new() }
    });
}

/// Returns `(CKA_VERIFY, CKA_PRIVATE)` of the unique `CKO_PUBLIC_KEY` object labelled `label` on
/// `r`'s token.
pub(crate) fn public_half(r: &Ref, label: &str) -> (bool, bool) {
    let session = open_session(&r.module, r.token_label, "1234");
    let found = session
        .find_objects(&[Attribute::Label(label.as_bytes().to_vec()), Attribute::Class(ObjectClass::PUBLIC_KEY)])
        .unwrap();
    let [public] = found.as_slice() else { panic!("{} public key objects labelled {label}", found.len()) };
    let attrs = session.get_attributes(*public, &[AttributeType::Verify, AttributeType::Private]).unwrap();
    match attrs.as_slice() {
        [Attribute::Verify(verify), Attribute::Private(private)] => (*verify, *private),
        other => panic!("{label}: {other:?}"),
    }
}
