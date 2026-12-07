//! The libkmsp11 provider, which manages Google Cloud KMS keys through PKCS#11
//! (`docs/CLOUD_HSM.md`). Every key is bound at creation to one Cloud KMS algorithm
//! (`CKA_KMS_ALGORITHM`). The algorithm fixes the key's curve or size, its purpose and the
//! mechanisms that it serves. libkmsp11 takes no other attribute and no public template.
//!
//! The table (`keys.json`, from libkmsp11 1.9's `algorithm_details.cc` and `kmsp11.h`) holds
//! every algorithm. [`Kmsp11::generation`] chooses one algorithm for a key spec. The table's
//! `probe` rows are the keys of [`Kmsp11::bound_keys`], which the write probe generates. These
//! rows are shared with `scripts/cloud/gcp/main.tf`, which creates each key in advance with a
//! short duration for scheduled destruction and with no version, so that the probe only adds
//! versions (libkmsp11's `experimental_create_multiple_versions`). A key that libkmsp11 creates
//! itself gets Cloud KMS's 30-day default, and its label (the `CryptoKey` ID) can never be used
//! again.

use cakeys_core::config::{AttrValue, Binding, Locator, ModuleInfo, Object, SpecCfg};
use cakeys_core::types::{KeyType as Kt, ObjectClass as Class};
use cakeys_core::{KmError, Result};
use cakeys_pkcs11::{BoundKey, Generation, Provider, Topic};
use cakeys_profile::{KeyKind, On};
use cryptoki::mechanism::MechanismType;
use cryptoki::object::{Attribute, AttributeType};
use serde::Deserialize;

/// `CKA_KMS_ALGORITHM` (kmsp11.h: `CKA_VENDOR_DEFINED | 0x1E100 | 0x01`), a `CK_ULONG`.
pub const CKA_KMS_ALGORITHM: u64 = 0x8001_E101;

/// The prefix of every bound key's label. It is not the probe's `cakeys-probe-` prefix, because
/// these labels are the `CryptoKey` IDs that `scripts/cloud/gcp/main.tf` has already created.
/// Cloud KMS never deletes a key, so a rename would leave the old set of keys behind.
pub const LABEL_PREFIX: &str = "caprobe-";

/// The mechanisms that the table names, which are looked up by their PKCS#11 names.
const MECHANISMS: [MechanismType; 22] = [
    MechanismType::ECC_KEY_PAIR_GEN,
    MechanismType::RSA_PKCS_KEY_PAIR_GEN,
    MechanismType::AES_KEY_GEN,
    MechanismType::GENERIC_SECRET_KEY_GEN,
    MechanismType::ECDSA,
    MechanismType::ECDSA_SHA256,
    MechanismType::ECDSA_SHA384,
    MechanismType::RSA_PKCS,
    MechanismType::SHA256_RSA_PKCS,
    MechanismType::SHA512_RSA_PKCS,
    MechanismType::RSA_PKCS_PSS,
    MechanismType::SHA256_RSA_PKCS_PSS,
    MechanismType::SHA512_RSA_PKCS_PSS,
    MechanismType::RSA_PKCS_OAEP,
    MechanismType::SHA1_HMAC,
    MechanismType::SHA224_HMAC,
    MechanismType::SHA256_HMAC,
    MechanismType::SHA384_HMAC,
    MechanismType::SHA512_HMAC,
    MechanismType::AES_CBC,
    MechanismType::AES_CBC_PAD,
    MechanismType::AES_CTR,
];

/// A mechanism of the table, read from its PKCS#11 name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
struct Mechanism(MechanismType);

impl TryFrom<String> for Mechanism {
    type Error = String;

    fn try_from(name: String) -> std::result::Result<Self, String> {
        MECHANISMS
            .iter()
            .find(|m| m.to_string() == name)
            .map(|m| Mechanism(*m))
            .ok_or(format!("unknown mechanism {name}"))
    }
}

/// The purpose to which Cloud KMS binds a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Purpose {
    AsymmetricSign,
    AsymmetricDecrypt,
    Mac,
    RawEncryptDecrypt,
}

impl Purpose {
    /// Returns the Cloud KMS name of the purpose.
    fn name(self) -> &'static str {
        match self {
            Purpose::AsymmetricSign => "ASYMMETRIC_SIGN",
            Purpose::AsymmetricDecrypt => "ASYMMETRIC_DECRYPT",
            Purpose::Mac => "MAC",
            Purpose::RawEncryptDecrypt => "RAW_ENCRYPT_DECRYPT",
        }
    }
}

/// One Cloud KMS algorithm of the table.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    algorithm: String,
    id: u64,
    purpose: Purpose,
    kind: Kt,
    /// The curve, or the size in bits.
    on: String,
    keygen: Mechanism,
    mechanisms: Vec<Mechanism>,
    probe: bool,
}

impl Row {
    fn template(&self, label: &str) -> Vec<Attribute> {
        vec![
            Attribute::Label(label.as_bytes().to_vec()),
            // The value is a `CK_ULONG`, which is 64 bits on every platform that this crate builds
            // for (LP64).
            Attribute::VendorDefined((AttributeType::VendorDefined(CKA_KMS_ALGORITHM), self.id.to_ne_bytes().to_vec())),
        ]
    }

    fn signs(&self) -> bool {
        matches!(self.purpose, Purpose::AsymmetricSign | Purpose::Mac)
    }

    fn decrypts(&self) -> bool {
        matches!(self.purpose, Purpose::AsymmetricDecrypt | Purpose::RawEncryptDecrypt)
    }

    /// Returns the PKCS#11 names of the mechanisms that the key serves, sorted.
    fn mechanism_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.mechanisms.iter().map(|m| m.0.to_string()).collect();
        names.sort();
        names
    }
}

/// Returns the table in the order of its file. The first row for a kind, size and purpose is the
/// default. The table is parsed once. The file belongs to this crate, so a row that cannot be
/// parsed is a bug in the build, which the test `the_table_parses_and_its_probe_labels_are_ids`
/// detects.
fn rows() -> &'static [Row] {
    static ROWS: std::sync::LazyLock<Vec<Row>> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("keys.json")).unwrap_or_else(|e| panic!("keys.json: {e}"))
    });
    &ROWS
}

/// Returns whether `s` is a Cloud KMS `CryptoKey` ID, which is what libkmsp11 takes as
/// `CKA_LABEL` (session.cc).
fn is_crypto_key_id(s: &str) -> bool {
    (1..=63).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns what libkmsp11 reports for each attribute of a key of `row` (object.cc), for the
/// private or secret half or, when `public` is true, for the public half. A spec that declares
/// anything else would fail cakeys' own check of the key after the key is created, so such a
/// spec is refused before the creation.
fn reported(row: &Row, public: bool) -> Vec<(&'static str, bool)> {
    let (signs, decrypts) = (row.signs(), row.decrypts());
    let mut v = vec![
        ("CKA_TOKEN", true),
        ("CKA_PRIVATE", false),
        ("CKA_MODIFIABLE", false),
        ("CKA_COPYABLE", false),
        ("CKA_DERIVE", false),
    ];
    if public {
        v.extend([
            ("CKA_DESTROYABLE", false),
            ("CKA_ENCRYPT", decrypts),
            ("CKA_VERIFY", signs),
            ("CKA_VERIFY_RECOVER", false),
            ("CKA_WRAP", false),
            ("CKA_TRUSTED", false),
        ]);
        return v;
    }
    v.extend([
        ("CKA_DESTROYABLE", true),
        ("CKA_SENSITIVE", true),
        ("CKA_EXTRACTABLE", false),
        ("CKA_ALWAYS_SENSITIVE", true),
        ("CKA_NEVER_EXTRACTABLE", true),
        ("CKA_SIGN", signs),
        ("CKA_DECRYPT", decrypts),
        ("CKA_UNWRAP", false),
        ("CKA_WRAP_WITH_TRUSTED", false),
    ]);
    if row.kind == Kt::Aes || row.kind.is_hash_bound_hmac() {
        v.extend([("CKA_ENCRYPT", decrypts), ("CKA_VERIFY", signs), ("CKA_WRAP", false), ("CKA_TRUSTED", false)]);
    } else {
        v.extend([("CKA_SIGN_RECOVER", false), ("CKA_ALWAYS_AUTHENTICATE", false)]);
    }
    v
}

/// Refuses a declared attribute that libkmsp11 would report with another value or would not
/// report at all. A key's `CKA_ALLOWED_MECHANISMS` is its algorithm's set of mechanisms. On the
/// private key, the declared set has already chosen the row ([`algorithm_for`]), so it is that
/// set. On the public key, the declared set must be that same set, and it is never skipped.
fn check_reported(row: &Row, declared: &std::collections::BTreeMap<String, AttrValue>, public: bool) -> Result<()> {
    let reported = reported(row, public);
    for (name, value) in declared {
        let want = match value {
            AttrValue::Bool(want) => want,
            AttrValue::Mechanisms(declared) if name == "CKA_ALLOWED_MECHANISMS" => {
                let allowed = row.mechanism_names();
                if *declared == allowed {
                    continue;
                }
                return Err(KmError::Unsupported(
                    format!(
                        "Cloud KMS {} keys allow [{}], on the public key as on the private: not \
                         CKA_ALLOWED_MECHANISMS = [{}]",
                        row.algorithm,
                        allowed.join(", "),
                        declared.join(", ")
                    )
                    .into(),
                ));
            }
            AttrValue::Mechanisms(_) => {
                return Err(KmError::Unsupported(
                    format!("Cloud KMS keys do not report {name}: libkmsp11 could not show it as declared").into(),
                ));
            }
        };
        match reported.iter().find(|(n, _)| n == name) {
            Some((_, has)) if has == want => {}
            Some((_, has)) => {
                return Err(KmError::Unsupported(
                    format!(
                        "Cloud KMS {} keys report {name} = {has}{}, not {want}",
                        row.algorithm,
                        if public { " on the public key" } else { "" }
                    )
                    .into(),
                ));
            }
            None => {
                return Err(KmError::Unsupported(
                    format!(
                        "Cloud KMS keys do not report {name}{}: libkmsp11 could not show it as declared",
                        if public { " on the public key" } else { "" }
                    )
                    .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Returns the Cloud KMS algorithm for `object` as `spec` declares it and as `binding` proves
/// it, or an error that says why no algorithm fits. When libkmsp11 would make a key that cakeys
/// then could not identify, show as declared or prove, the request is refused here, before a
/// label is used up.
///
/// The row is chosen by the object's kind and size or curve, then by the purpose (`CKA_SIGN` or
/// `CKA_DECRYPT`, never both, because a Cloud KMS key serves one purpose), and then by the spec's
/// `CKA_ALLOWED_MECHANISMS`, which must equal one algorithm's set. Without
/// `CKA_ALLOWED_MECHANISMS`, the row is the table's first row of that purpose (PKCS#1 v1.5 with
/// SHA-256 for RSA signing, and OAEP with SHA-256 for decryption).
fn algorithm_for(object: Object<'_>, spec: &SpecCfg, binding: Option<Binding>) -> Result<&'static Row> {
    let kt =
        object.key_type().ok_or_else(|| KmError::Unsupported(format!("{} on Cloud KMS", object.class()).into()))?;
    let unsupported = |why: String| Err(KmError::Unsupported(why.into()));
    let on = match kt {
        Kt::Ec => object.curve().map_or("", cakeys_core::id::Curve::name).to_owned(),
        Kt::Rsa => object.cfg().modulus_bits.unwrap_or_default().to_string(),
        Kt::Aes => {
            return unsupported(
                "Cloud KMS AES keys serve only GCM, CBC and CTR: cakeys identifies an AES key by CMAC, an \
                 ECB check value or key wrap, none of which they offer"
                    .into(),
            );
        }
        Kt::Sha1Hmac | Kt::Sha224Hmac | Kt::Sha256Hmac | Kt::Sha384Hmac | Kt::Sha512Hmac => {
            (object.cfg().value_len.unwrap_or_default() * 8).to_string()
        }
        Kt::Des3 => return unsupported("Cloud KMS has no Triple DES keys".into()),
        Kt::EcEdwards | Kt::GenericSecret => {
            return unsupported(format!(
                "Cloud KMS has no {} keys (HMAC keys are typed: CKK_SHA256_HMAC and the like)",
                kt.name()
            ));
        }
    };
    let (sign, decrypt) = (spec.flag("CKA_SIGN") == Some(true), spec.flag("CKA_DECRYPT") == Some(true));
    let purpose = match (kt, sign, decrypt) {
        (_, true, true) => {
            return unsupported(
                "Cloud KMS keys serve one purpose: CKA_SIGN and CKA_DECRYPT cannot both be true".into(),
            );
        }
        (Kt::Ec, _, true) => return unsupported("Cloud KMS EC keys only sign".into()),
        (Kt::Ec, _, false) | (Kt::Rsa, true, false) => Purpose::AsymmetricSign,
        (Kt::Rsa, false, true) => Purpose::AsymmetricDecrypt,
        (Kt::Rsa, false, false) => {
            return unsupported(
                "a Cloud KMS RSA key is bound to signing or to decryption for good: declare CKA_SIGN = true \
                 or CKA_DECRYPT = true"
                    .into(),
            );
        }
        _ => Purpose::Mac,
    };
    let of_purpose = || rows().iter().filter(|r| r.kind == kt && r.purpose == purpose);
    let candidates: Vec<&'static Row> = of_purpose().filter(|r| r.on == on).collect();
    if candidates.is_empty() {
        let offered: Vec<&str> = of_purpose().map(|r| r.on.as_str()).collect();
        return unsupported(format!(
            "Cloud KMS has no {} {} key of {on} (offers: {})",
            kt.name(),
            purpose.name(),
            if offered.is_empty() { "none".into() } else { offered.join(", ") }
        ));
    }
    let row = match spec.attributes.get("CKA_ALLOWED_MECHANISMS") {
        Some(AttrValue::Mechanisms(declared)) => {
            let fits = |r: &&Row| r.mechanism_names() == *declared;
            let names: Vec<String> = candidates
                .iter()
                .map(|r| {
                    let listed: Vec<String> = r.mechanisms.iter().map(|m| m.0.to_string()).collect();
                    format!("{} [{}]", r.algorithm, listed.join(", "))
                })
                .collect();
            // When two algorithms share a set (OAEP with SHA-256 or with SHA-512 at 4096 bits),
            // the table's first algorithm, the SHA-256 one, is chosen.
            candidates.into_iter().find(fits).ok_or_else(|| {
                KmError::Unsupported(
                    format!(
                        "no Cloud KMS algorithm serves exactly CKA_ALLOWED_MECHANISMS = [{}] (offered: {})",
                        declared.join(", "),
                        names.join("; ")
                    )
                    .into(),
                )
            })?
        }
        _ => candidates[0],
    };
    check_reported(row, &spec.attributes, false)?;
    check_reported(row, &spec.public_attributes, true)?;
    // cakeys runs the binding's proof on the new key, and only that key's own mechanisms may
    // serve the proof. A signature and a decryption are proven within those mechanisms
    // (`pop-sign` uses whichever RSA signature the key allows, and `pop-decrypt` uses OAEP with
    // the key's hash, in cakeys-pkcs11's possession proofs). No key here unwraps or derives.
    // Still to be tested on Cloud KMS: `create` of a PSS key, a SHA-512 key and an OAEP key with
    // their pop-* bindings (ISSUES.md B11). The proofs were written for these keys and replaced
    // the refusal that was here before, but this change has never run against Cloud KMS.
    match binding {
        Some(Binding::PopUnwrap) => {
            unsupported("Cloud KMS keys do not unwrap: binding = \"pop-unwrap\" cannot prove them".into())
        }
        Some(Binding::PopEcdh) => {
            unsupported("Cloud KMS keys do not derive: binding = \"pop-ecdh\" cannot prove them".into())
        }
        _ => Ok(row),
    }
}

/// The libkmsp11 provider, which recognizes the module by the manufacturer in `C_GetInfo`.
pub struct Kmsp11;

impl Provider for Kmsp11 {
    fn name(&self) -> &'static str {
        "kmsp11"
    }

    fn matches(&self, module: &ModuleInfo) -> bool {
        module.manufacturer == "Google"
    }

    fn hint(&self, about: Topic) -> Option<&'static str> {
        // The hint describes what the creation of a key commits to, so only a refused generation
        // or creation carries it.
        matches!(about, Topic::Generate | Topic::Create).then_some(
            "Cloud KMS: a key libkmsp11 creates keeps its versions 30 days scheduled for destruction once \
             deleted, and its label (the CryptoKey ID) can never be used again, unless the key was \
             created beforehand with a shorter duration and libkmsp11 runs with \
             experimental_create_multiple_versions",
        )
    }

    fn generation(
        &self,
        object: Object<'_>,
        spec: &SpecCfg,
        loc: &Locator,
        binding: Option<Binding>,
    ) -> Result<Option<Generation>> {
        if !matches!(object.class(), Class::PrivateKey | Class::SecretKey) {
            return Ok(None);
        }
        let label = match loc {
            Locator::Label(label) if is_crypto_key_id(label) => label,
            Locator::Id(_) | Locator::Both { .. } | Locator::File(_) => {
                return Err(KmError::Validation(
                    "Cloud KMS assigns CKA_ID (the CryptoKeyVersion's name): locate the key by CKA_LABEL alone".into(),
                ));
            }
            Locator::Label(_) => {
                return Err(KmError::Validation(
                    "Cloud KMS keys are created under a CKA_LABEL that is a CryptoKey ID: 1 to 63 of \
                     [a-zA-Z0-9_-]"
                        .into(),
                ));
            }
        };
        let row = algorithm_for(object, spec, binding)?;
        Ok(Some(Generation { keygen: row.keygen.0, template: row.template(label) }))
    }

    fn bound_keys(&self) -> Vec<BoundKey> {
        rows()
            .iter()
            .filter(|r| r.probe)
            .map(|r| {
                let label = format!("{LABEL_PREFIX}{}", r.algorithm.to_lowercase().replace('_', "-"));
                let kind = KeyKind::from(r.kind.name());
                BoundKey {
                    template: r.template(&label),
                    keygen: r.keygen.0,
                    mechanisms: r.mechanisms.iter().map(|m| m.0).collect(),
                    name: r.algorithm.clone(),
                    label,
                    // The table gives an AES key's size in bits, but a profile row counts the size
                    // in bytes.
                    on: match (&kind, r.on.parse::<u32>()) {
                        (KeyKind::Aes, Ok(bits)) => On::Bytes(bits / 8),
                        _ => On::parse(&kind, &r.on),
                    },
                    kind,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cakeys_core::config::{CkaId, ObjectCfg};
    use std::collections::BTreeMap;

    /// The note about destruction concerns the creation of a key, so only a refused generation or
    /// creation carries it, and a missing mechanism never does.
    #[test]
    fn the_hint_goes_only_where_it_applies() {
        assert!(Kmsp11.hint(Topic::Generate).is_some_and(|h| h.contains("30 days")));
        assert!(Kmsp11.hint(Topic::Create).is_some());
        assert_eq!(Kmsp11.hint(Topic::Mechanism), None);
    }

    fn object(kt: Kt, curve: Option<&str>, bits: Option<u64>, len: Option<u64>) -> ObjectCfg {
        let class = if matches!(kt, Kt::Ec | Kt::Rsa) { Class::PrivateKey } else { Class::SecretKey };
        let mut o = ObjectCfg::new(class, Some(kt));
        o.curve = curve.map(Into::into);
        o.modulus_bits = bits;
        o.value_len = len;
        o
    }

    fn spec(attrs: &[(&str, AttrValue)], public: &[(&str, AttrValue)]) -> SpecCfg {
        let map = |a: &[(&str, AttrValue)]| a.iter().map(|(n, v)| ((*n).to_owned(), v.clone())).collect();
        SpecCfg {
            object: "k".into(),
            attributes: map(attrs),
            public_attributes: map(public),
            migrate: cakeys_core::config::SpecMigrateCfg::default(),
            tokens: BTreeMap::new(),
        }
    }

    fn yes(name: &str) -> (&str, AttrValue) {
        (name, AttrValue::Bool(true))
    }

    fn no(name: &str) -> (&str, AttrValue) {
        (name, AttrValue::Bool(false))
    }

    fn pick(o: &ObjectCfg, s: &SpecCfg, b: Option<Binding>) -> std::result::Result<String, String> {
        Object::parse(o).and_then(|o| algorithm_for(o, s, b)).map(|r| r.algorithm.clone()).map_err(|e| e.to_string())
    }

    #[test]
    fn the_table_parses_and_its_probe_labels_are_ids() {
        let keys = Kmsp11.bound_keys();
        assert!(!rows().is_empty());
        let mut labels: Vec<_> = keys.iter().map(|k| k.label.clone()).collect();
        for l in &labels {
            assert!(is_crypto_key_id(l), "{l}");
        }
        labels.sort();
        labels.dedup();
        assert_eq!(labels.len(), keys.len(), "two algorithms share a label");
        assert_eq!(keys[0].label, "caprobe-ec-sign-p256-sha256");
        assert_eq!(keys[0].keygen, MechanismType::ECC_KEY_PAIR_GEN);
        // Each key's size is in its profile row's unit: a curve, an RSA modulus in bits, and an
        // AES key in bytes although the table gives it in bits.
        let on = |name: &str| keys.iter().find(|k| k.name == name).map(|k| k.on.clone());
        assert_eq!(on("EC_SIGN_P256_SHA256"), Some(On::Item("secp256r1".into())));
        assert_eq!(on("AES_256_GCM"), Some(On::Bytes(32)));
        assert_eq!(on("AES_256_CBC"), Some(On::Bytes(32)));
    }

    /// The provider's name is the family of the libkmsp11 profiles that cakeys ships, so a token
    /// with one of those profiles is served by this code, and the registry knows the family.
    #[test]
    fn the_provider_serves_the_shipped_kmsp11_profiles() {
        let set = cakeys_profile::Set::embedded().unwrap();
        assert!(set.all().iter().any(|p| p.family() == Kmsp11.name()));
        assert!(cakeys_pkcs11::CODE_FAMILIES.contains(&Kmsp11.name()));
    }

    /// Every MAC row serves its key type's HMAC (libkmsp11's `algorithm_details.cc`), so a spec
    /// that declares that mechanism finds the row.
    #[test]
    fn every_mac_row_serves_its_hmac() {
        for r in rows().iter().filter(|r| r.purpose == Purpose::Mac) {
            let hmac = r.kind.name().replacen("CKK_", "CKM_", 1);
            assert_eq!(r.mechanism_names(), [hmac], "{}", r.algorithm);
        }
        let declared = spec(
            &[yes("CKA_SIGN"), ("CKA_ALLOWED_MECHANISMS", AttrValue::mechanisms(["CKM_SHA256_HMAC".into()]))],
            &[],
        );
        assert_eq!(pick(&object(Kt::Sha256Hmac, None, None, Some(32)), &declared, None), Ok("HMAC_SHA256".into()));
    }

    #[test]
    fn only_google_is_libkmsp11() {
        let module = |m: &str| ModuleInfo {
            path: String::new(),
            hash: None,
            description: String::new(),
            manufacturer: m.into(),
            version: String::new(),
            cryptoki: String::new(),
        };
        // `token::module_info` removes the padding, so the manufacturer is compared exactly.
        assert!(Kmsp11.matches(&module("Google")));
        assert!(!Kmsp11.matches(&module("Google LLC")));
        assert!(!Kmsp11.matches(&module("SoftHSM")));
    }

    #[test]
    fn defaults_follow_the_purpose() {
        let sign = spec(&[yes("CKA_SIGN")], &[]);
        let pop = Some(Binding::PopSign);
        assert_eq!(pick(&object(Kt::Ec, Some("secp256r1"), None, None), &sign, pop), Ok("EC_SIGN_P256_SHA256".into()));
        assert_eq!(
            pick(&object(Kt::Ec, Some("secp384r1"), None, None), &spec(&[], &[]), pop),
            Ok("EC_SIGN_P384_SHA384".into())
        );
        assert_eq!(pick(&object(Kt::Rsa, None, Some(3072), None), &sign, pop), Ok("RSA_SIGN_PKCS1_3072_SHA256".into()));
        let decrypt = spec(&[yes("CKA_DECRYPT")], &[]);
        let asserted = Some(Binding::TokenAsserted);
        // At 4096 bits, OAEP with SHA-256 and OAEP with SHA-512 serve the same set, so the first
        // one, SHA-256, is chosen.
        assert_eq!(
            pick(&object(Kt::Rsa, None, Some(4096), None), &decrypt, asserted),
            Ok("RSA_DECRYPT_OAEP_4096_SHA256".into())
        );
        assert_eq!(pick(&object(Kt::Sha256Hmac, None, None, Some(32)), &sign, None), Ok("HMAC_SHA256".into()));
    }

    #[test]
    fn allowed_mechanisms_choose_exactly() {
        let pss = spec(
            &[
                yes("CKA_SIGN"),
                (
                    "CKA_ALLOWED_MECHANISMS",
                    AttrValue::mechanisms(["CKM_RSA_PKCS_PSS".into(), "CKM_SHA256_RSA_PKCS_PSS".into()]),
                ),
            ],
            &[],
        );
        let rsa = object(Kt::Rsa, None, Some(2048), None);
        assert_eq!(pick(&rsa, &pss, Some(Binding::TokenAsserted)), Ok("RSA_SIGN_PSS_2048_SHA256".into()));
        // pop-sign proves an RSA key with a signature that the key allows, so it proves a PSS key
        // with PSS.
        assert_eq!(pick(&rsa, &pss, Some(Binding::PopSign)), Ok("RSA_SIGN_PSS_2048_SHA256".into()));
        let raw = spec(
            &[
                yes("CKA_SIGN"),
                (
                    "CKA_ALLOWED_MECHANISMS",
                    AttrValue::mechanisms([
                        "CKM_RSA_PKCS".into(),
                        "CKM_SHA256_RSA_PKCS".into(),
                        "CKM_SHA512_RSA_PKCS".into(),
                    ]),
                ),
            ],
            &[],
        );
        assert_eq!(pick(&rsa, &raw, Some(Binding::PopSign)), Ok("RSA_SIGN_RAW_PKCS1_2048".into()));
        let none =
            spec(&[yes("CKA_SIGN"), ("CKA_ALLOWED_MECHANISMS", AttrValue::mechanisms(["CKM_RSA_PKCS".into()]))], &[]);
        assert!(pick(&rsa, &none, None).unwrap_err().contains("serves exactly"));
    }

    #[test]
    fn what_could_not_be_proven_or_shown_is_refused_before_creating() {
        let rsa = object(Kt::Rsa, None, Some(2048), None);
        let ec = object(Kt::Ec, Some("secp256r1"), None, None);
        let refused = |o: &ObjectCfg, s: &SpecCfg, b: Option<Binding>, why: &str| {
            let e = pick(o, s, b).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        refused(&rsa, &spec(&[yes("CKA_SIGN"), yes("CKA_DECRYPT")], &[]), None, "one purpose");
        refused(&rsa, &spec(&[], &[]), None, "for good");
        refused(&ec, &spec(&[yes("CKA_DECRYPT")], &[]), None, "only sign");
        refused(&object(Kt::Ec, Some("secp521r1"), None, None), &spec(&[], &[]), None, "offers: secp256r1, secp384r1");
        refused(
            &object(Kt::Rsa, None, Some(1024), None),
            &spec(&[yes("CKA_SIGN")], &[]),
            None,
            "no CKK_RSA ASYMMETRIC_SIGN key of 1024",
        );
        // pop-decrypt is proven with the key's own OAEP hash, and no key unwraps.
        let decrypt = spec(&[yes("CKA_DECRYPT")], &[]);
        assert_eq!(pick(&rsa, &decrypt, Some(Binding::PopDecrypt)), Ok("RSA_DECRYPT_OAEP_2048_SHA256".into()));
        refused(&rsa, &decrypt, Some(Binding::PopUnwrap), "do not unwrap");
        refused(&ec, &spec(&[yes("CKA_DERIVE")], &[]), None, "CKA_DERIVE = false");
        refused(&ec, &spec(&[yes("CKA_SIGN"), yes("CKA_EXTRACTABLE")], &[]), None, "CKA_EXTRACTABLE = false");
        refused(&ec, &spec(&[yes("CKA_SIGN")], &[yes("CKA_PRIVATE")]), None, "on the public key");
        // The public key's allowed mechanisms are its algorithm's mechanisms, as the private
        // key's are. Another set is refused and is not skipped.
        let allowed =
            |names: &[&str]| ("CKA_ALLOWED_MECHANISMS", AttrValue::mechanisms(names.iter().map(|n| (*n).into())));
        let public = |names: &[&str]| spec(&[yes("CKA_SIGN")], &[allowed(names)]);
        assert_eq!(pick(&ec, &public(&["CKM_ECDSA_SHA256", "CKM_ECDSA"]), None), Ok("EC_SIGN_P256_SHA256".into()));
        refused(&ec, &public(&["CKM_ECDSA"]), None, "on the public key as on the private");
        let both = spec(&[yes("CKA_SIGN"), allowed(&["CKM_ECDSA", "CKM_ECDSA_SHA256"])], &[allowed(&["CKM_ECDSA"])]);
        refused(&ec, &both, None, "not CKA_ALLOWED_MECHANISMS = [CKM_ECDSA]");
        refused(&ec, &spec(&[yes("CKA_SIGN")], &[]), Some(Binding::PopEcdh), "do not derive");
        refused(&object(Kt::Aes, None, None, Some(32)), &spec(&[], &[]), None, "CMAC");
        refused(&object(Kt::GenericSecret, None, None, Some(32)), &spec(&[], &[]), None, "typed");
        refused(&object(Kt::Sha256Hmac, None, None, Some(16)), &spec(&[yes("CKA_SIGN")], &[]), None, "of 128");
    }

    /// A purpose is named as Cloud KMS and the table name it, so a refusal names the purpose that
    /// the table lacks.
    #[test]
    fn a_purpose_is_named_as_the_table_names_it() {
        for p in [Purpose::AsymmetricSign, Purpose::AsymmetricDecrypt, Purpose::Mac, Purpose::RawEncryptDecrypt] {
            assert_eq!(serde_json::from_value::<Purpose>(p.name().into()).ok(), Some(p), "{}", p.name());
        }
        let e = pick(&object(Kt::Rsa, None, Some(1024), None), &spec(&[yes("CKA_DECRYPT")], &[]), None).unwrap_err();
        assert!(e.contains("no CKK_RSA ASYMMETRIC_DECRYPT key of 1024"), "{e}");
    }

    /// A key reports the operations of its one purpose and no other: a signing key and its
    /// public key sign and verify, a decryption key and its public key decrypt and encrypt. A
    /// spec that declares an operation of the other purpose is refused.
    #[test]
    fn a_key_reports_the_operations_of_its_purpose_alone() {
        let rsa = object(Kt::Rsa, None, Some(2048), None);
        let sign = |public: &[(&str, AttrValue)]| spec(&[yes("CKA_SIGN"), no("CKA_DECRYPT")], public);
        let decrypt = |public: &[(&str, AttrValue)]| spec(&[yes("CKA_DECRYPT"), no("CKA_SIGN")], public);
        let signer = Ok("RSA_SIGN_PKCS1_2048_SHA256".into());
        assert_eq!(pick(&rsa, &sign(&[yes("CKA_VERIFY"), no("CKA_ENCRYPT")]), None), signer);
        let decrypter = Ok("RSA_DECRYPT_OAEP_2048_SHA256".into());
        assert_eq!(pick(&rsa, &decrypt(&[yes("CKA_ENCRYPT"), no("CKA_VERIFY")]), None), decrypter);
        let e = pick(&rsa, &sign(&[yes("CKA_ENCRYPT")]), None).unwrap_err();
        assert!(e.contains("report CKA_ENCRYPT = false on the public key"), "{e}");
        let e = pick(&rsa, &decrypt(&[yes("CKA_VERIFY")]), None).unwrap_err();
        assert!(e.contains("report CKA_VERIFY = false on the public key"), "{e}");
        for r in rows() {
            assert!(!(r.signs() && r.decrypts()), "{} serves two purposes", r.algorithm);
            assert!(r.signs() || r.decrypts(), "{} serves none", r.algorithm);
        }
    }

    /// An HMAC key is a secret key, so it reports what libkmsp11 reports for one: the operations
    /// of both halves (`CKA_VERIFY` with `CKA_SIGN`) and none of an asymmetric private key's
    /// (`CKA_SIGN_RECOVER`). An EC private key reports the reverse.
    #[test]
    fn a_secret_key_reports_both_halves_and_a_private_key_one() {
        let hmac = object(Kt::Sha256Hmac, None, None, Some(32));
        let ec = object(Kt::Ec, Some("secp256r1"), None, None);
        assert_eq!(pick(&hmac, &spec(&[yes("CKA_SIGN"), yes("CKA_VERIFY")], &[]), None), Ok("HMAC_SHA256".into()));
        let e = pick(&hmac, &spec(&[yes("CKA_SIGN"), no("CKA_SIGN_RECOVER")], &[]), None).unwrap_err();
        assert!(e.contains("do not report CKA_SIGN_RECOVER"), "{e}");
        assert_eq!(
            pick(&ec, &spec(&[yes("CKA_SIGN"), no("CKA_SIGN_RECOVER")], &[]), None),
            Ok("EC_SIGN_P256_SHA256".into())
        );
        let e = pick(&ec, &spec(&[yes("CKA_SIGN"), yes("CKA_VERIFY")], &[]), None).unwrap_err();
        assert!(e.contains("do not report CKA_VERIFY"), "{e}");
    }

    /// Only `CKA_ALLOWED_MECHANISMS` is a set of mechanisms that a key reports. A set under any
    /// other name is refused on either half, even when it is the key's own set.
    #[test]
    fn a_mechanism_set_is_reported_only_as_the_allowed_mechanisms() {
        let ec = object(Kt::Ec, Some("secp256r1"), None, None);
        let own = ("CKA_X", AttrValue::mechanisms(["CKM_ECDSA".into(), "CKM_ECDSA_SHA256".into()]));
        for s in [spec(&[yes("CKA_SIGN"), own.clone()], &[]), spec(&[yes("CKA_SIGN")], std::slice::from_ref(&own))] {
            let e = pick(&ec, &s, None).unwrap_err();
            assert!(e.contains("do not report CKA_X"), "{e}");
        }
    }

    #[test]
    fn keys_are_placed_by_a_crypto_key_id_label_alone() {
        let ec = object(Kt::Ec, Some("secp256r1"), None, None);
        let s = spec(&[yes("CKA_SIGN")], &[]);
        let at = |label: &str| Locator::Label(label.into());
        let g = Kmsp11
            .generation(Object::parse(&ec).unwrap(), &s, &at("signing-1"), Some(Binding::PopSign))
            .unwrap()
            .unwrap();
        assert_eq!(g.keygen, MechanismType::ECC_KEY_PAIR_GEN);
        assert_eq!(g.template[0], Attribute::Label(b"signing-1".to_vec()));
        assert!(Kmsp11.generation(Object::parse(&ec).unwrap(), &s, &at("a b"), None).is_err());
        let with_id = Locator::Both { label: "x".into(), id: CkaId::new(vec![1]) };
        assert!(Kmsp11.generation(Object::parse(&ec).unwrap(), &s, &with_id, None).is_err());
    }
}
