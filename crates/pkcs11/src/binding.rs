//! The cryptoki binding layer (docs/CAPROBE.md D3). It is the one layer that sits between cakeys
//! and every module, it is named `cryptoki/0.12`, and it is applied automatically. What it
//! subtracts is decided at run time. A binding with the key-type fix (from the Nix patches, or
//! from the upstream PRs once they are merged and released) subtracts only the mechanisms that no
//! build of the binding names. So the layer records the fix as soon as the implementation has it,
//! and it needs no change when upstream releases the fix.

use cakeys_profile::Profile;
use cryptoki::mechanism::rsa::PkcsOaepParams;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::KeyType;
use std::os::raw::c_ulong;

/// The profile name of the binding layer, which is the one layer in every stack.
pub const NAME: &str = "cryptoki/0.12";

/// The mechanisms that no build of the pinned `cryptoki` names or has a parameter type for.
/// `profiles/layers/cryptoki.toml` and `PATCHED` subtract these, and `caprobe` marks them
/// `untested` for the same reason.
pub const UNNAMED_MECHANISMS: [&str; 2] = ["CKM_AES_CFB128", "CKM_XEDDSA"];

/// The layer for a patched binding. It subtracts only the two mechanisms that no build of the
/// pinned cryptoki names (`CKM_AES_CFB128` and `CKM_XEDDSA`), and its notes say why.
const PATCHED: &str = r#"
profile = "cryptoki/0.12"
mode = "delta"

[subtract]
mechanisms = ["CKM_AES_CFB128", "CKM_XEDDSA"]
note = "the pinned cryptoki has no name or parameter type for these, in any build"

[notes]
binding = "this build's cryptoki maps the SHA-2 HMAC key types correctly (fixed on rust-cryptoki main): the layer subtracts only what no build names"
CKM_AES_CFB128 = "the pinned cryptoki has no constant or parameter type for it; a module that lists it is recorded advertised and untested"
CKM_XEDDSA = "the pinned cryptoki has no constant or parameter type for it; a module that lists it is recorded advertised and untested"
"#;

/// Returns whether this build's cryptoki maps the SHA-2 HMAC key types correctly. cryptoki
/// 0.12.1 gives `SHA224/384/512_HMAC` the value of `CKK_SHA256_HMAC`, so such keys can be neither
/// created nor told apart (`token::key_type_of` refuses them in such a build). rust-cryptoki main
/// fixes this. KWP mechanism support is checked separately via [`HAS_KWP`].
#[must_use]
pub fn patched() -> bool {
    c_ulong::from(KeyType::SHA224_HMAC) == 0x2e
        && c_ulong::from(KeyType::SHA384_HMAC) == 0x2c
        && c_ulong::from(KeyType::SHA512_HMAC) == 0x2d
}

/// Whether this build was compiled with the `kwp` feature (the Nix patches'
/// `CKM_AES_KEY_WRAP_KWP` and `CKM_RSA_AES_KEY_WRAP` mechanisms).
pub const HAS_KWP: bool = cfg!(feature = "kwp");

/// Returns `(Mechanism::AesKeyWrapKwp, MechanismType::AES_KEY_WRAP_KWP)` when this build has the
/// `kwp` feature, and `None` otherwise.
#[must_use]
#[allow(clippy::unnecessary_wraps, reason = "returns None when built without the kwp feature")]
pub fn aes_key_wrap_kwp() -> Option<(Mechanism<'static>, MechanismType)> {
    #[cfg(feature = "kwp")]
    return Some((Mechanism::AesKeyWrapKwp, MechanismType::AES_KEY_WRAP_KWP));
    #[cfg(not(feature = "kwp"))]
    None
}

/// Returns `MechanismType::RSA_AES_KEY_WRAP` when this build has the `kwp` feature, and `None`
/// otherwise.
#[must_use]
#[allow(clippy::unnecessary_wraps, reason = "returns None when built without the kwp feature")]
pub fn rsa_aes_key_wrap_type() -> Option<MechanismType> {
    #[cfg(feature = "kwp")]
    return Some(MechanismType::RSA_AES_KEY_WRAP);
    #[cfg(not(feature = "kwp"))]
    None
}

/// Returns `CKM_RSA_AES_KEY_WRAP` with a 256-bit AES key and the OAEP parameters `oaep` when this
/// build has the `kwp` feature, and `None` otherwise.
#[must_use]
#[allow(clippy::unnecessary_wraps, reason = "returns None when built without the kwp feature")]
pub fn rsa_aes_key_wrap<'a>(oaep: &'a PkcsOaepParams<'a>) -> Option<Mechanism<'a>> {
    #[cfg(feature = "kwp")]
    return Some(Mechanism::RsaAesKeyWrap(cryptoki::mechanism::rsa::RsaAesKeyWrapParams::new(256.into(), oaep)));
    #[cfg(not(feature = "kwp"))]
    {
        let _ = oaep;
        None
    }
}

/// Returns the cryptoki binding layer. For an unpatched binding, this starts from the committed
/// list of subtractions (profiles/layers/cryptoki.toml). When [`patched`] says that the HMAC
/// key-type fix is present, it starts from `PATCHED` (only the mechanisms no build names). When
/// [`HAS_KWP`] is false, `CKM_AES_KEY_WRAP_KWP` and `CKM_RSA_AES_KEY_WRAP` are also subtracted.
///
/// # Errors
///
/// The parse error of [`cakeys_profile::Set::embedded`] for the committed rows. An embedded
/// profile that no longer parses is a bug in the commit, and not a condition at run time.
pub fn layer() -> Result<Profile, String> {
    let mut p = if patched() {
        Profile::from_toml(PATCHED)?
    } else {
        cakeys_profile::Set::active()?.find(NAME).cloned()?
    };
    if !HAS_KWP {
        for m in ["CKM_AES_KEY_WRAP_KWP", "CKM_RSA_AES_KEY_WRAP"] {
            p.subtract.mechanisms.insert(m.to_owned());
            p.notes.entry(m.to_owned()).or_insert_with(|| {
                "this build does not enable the `kwp` feature (patched cryptoki); the mechanism is subtracted".into()
            });
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The layer matches the binding against which it runs. With a patched binding and `kwp`, it
    /// subtracts only the two mechanisms that no build names. Without `kwp`, it also subtracts
    /// `CKM_AES_KEY_WRAP_KWP` and `CKM_RSA_AES_KEY_WRAP`.
    #[test]
    fn layer_records_the_binding_it_runs_on() {
        cakeys_profile::Set::activate_embedded().unwrap();
        let layer = layer().unwrap();
        assert_eq!(layer.profile, "cryptoki/0.12");
        // The mechanisms that no build of the binding names are subtracted in both cases.
        for m in ["CKM_AES_CFB128", "CKM_XEDDSA"] {
            assert!(layer.subtract.mechanisms.contains(m), "{m}");
        }
        for m in ["CKM_AES_KEY_WRAP_KWP", "CKM_RSA_AES_KEY_WRAP"] {
            assert_eq!(layer.subtract.mechanisms.contains(m), !HAS_KWP, "{m}");
        }
        if patched() {
            assert_eq!(layer.subtract.key_types.len(), 0);
            assert_eq!(layer.subtract.mechanisms.len(), if HAS_KWP { 2 } else { 4 });
        } else {
            assert_eq!(layer.subtract.key_types.len(), 3);
        }
    }
}
