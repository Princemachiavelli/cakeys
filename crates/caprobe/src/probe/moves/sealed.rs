//! Sealed export and unwrap round-trip probes (`export.sealed.*`, `unwrap.*`) and host decoding
//! of wrapped blobs.

use super::{Transport, export_host, host_wraps};
use crate::probe::checked::Checked;
use crate::probe::{Draft, Made, ckr, evidence, worst};
use cakeys_core::config::CkaId;
use cakeys_core::migrate::{Method, OaepHash};
use cakeys_core::{KmError, Result};
use cakeys_pkcs11::SessionKey;
use cakeys_pkcs11::token::{self, SessionObject};
use cakeys_profile::{Capability, KeyKind, On, Way};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, ObjectHandle};

/// One sealed way to export a key. Each way is one of the ways in which camigrate moves a key to
/// another token (docs/CAMIGRATE.md D2).
#[derive(Clone, Copy)]
enum Sealed {
    /// The key is wrapped directly under the transport key with RSA-OAEP. Only a secret key is
    /// exported this way.
    Direct(OaepHash),
    /// A new AES KEK is wrapped under the transport key with RSA-OAEP, and the key is wrapped
    /// under the KEK with RFC 5649.
    Composed(OaepHash),
    /// The same two wraps in one `CKM_RSA_AES_KEY_WRAP` call, for a module that has no RFC 5649
    /// mechanism (AWS `CloudHSM` \[run\]).
    RsaAes(OaepHash),
}

impl Sealed {
    /// Returns the row's `via` value: camigrate's name for the method, followed by
    /// `CKM_RSA_AES_KEY_WRAP` when that mechanism performs the composed method.
    fn via(self) -> String {
        match self {
            Sealed::Direct(h) => Method::RsaOaep(h).name(),
            Sealed::Composed(h) => Method::RsaOaepAesKwp(h).name(),
            Sealed::RsaAes(h) => format!("{} by CKM_RSA_AES_KEY_WRAP", Method::RsaOaepAesKwp(h).name()),
        }
    }
}

/// Returns the sealed ways in camigrate's order: the direct RSA-OAEP wrap (for a secret key
/// only), then the composed method, and then `CKM_RSA_AES_KEY_WRAP`. The direct and the composed
/// ways use only the OAEP hashes with which a wrap completed a round trip in
/// [`super::super::wraps::probe_wrapping`].
fn sealed_ways(profile: &Draft, secret: bool) -> Vec<Sealed> {
    let oaep: Vec<OaepHash> = OaepHash::PREFERRED
        .into_iter()
        .filter(|h| profile.wrap_oaep.as_deref().is_some_and(|w| w.contains(h)))
        .collect();
    let direct = oaep.iter().filter(|_| secret).map(|h| Sealed::Direct(*h));
    let composed = oaep.iter().map(|h| Sealed::Composed(*h));
    direct.chain(composed).chain(OaepHash::PREFERRED.map(Sealed::RsaAes)).collect()
}

/// The outcome of one sealed round trip.
enum Trip {
    /// The wrap failed, so the key did not leave the token: the reason, and the return value.
    WrapRefused(String, Option<u64>),
    /// The key left the token as this [`Wrapped`] value. The result is the handle of the
    /// unwrapped copy, or the reason and the return value when the unwrap failed.
    Wrapped(Wrapped, std::result::Result<ObjectHandle, (String, Option<u64>)>),
}

/// What left the token in one sealed way. `key` is the wrapped key: the RSA-OAEP blob, the single
/// `CKM_RSA_AES_KEY_WRAP` blob, or, in the composed method, the RFC 5649 blob under the KEK. `kek`
/// is the KEK wrapped with RSA-OAEP, and it is set in the composed method only.
struct Wrapped {
    kek: Option<Vec<u8>>,
    key: Vec<u8>,
}

/// Wraps `h` toward the transport key `t` in the way `way`, and then unwraps the blob on the same
/// token under `template`.
fn trip(made: &Made, way: Sealed, t: &Transport, h: ObjectHandle, template: &[Attribute]) -> Trip {
    let session = made.session;
    let one = |mech: &Mechanism| match session.wrap_key(mech, t.public, h) {
        Ok(blob) => {
            let back = session
                .unwrap_key(mech, t.private, &blob, template)
                .map_err(|e| (format!("C_UnwrapKey: {}", ckr(&e)), token::rv_of(&e)));
            Trip::Wrapped(Wrapped { kek: None, key: blob }, back)
        }
        Err(e) => Trip::WrapRefused(format!("C_WrapKey: {}", ckr(&e)), token::rv_of(&e)),
    };
    match way {
        Sealed::Direct(hash) => one(&Mechanism::RsaPkcsOaep(token::oaep_of(hash).0)),
        Sealed::RsaAes(hash) => {
            let oaep = token::oaep_of(hash).0;
            match cakeys_pkcs11::binding::rsa_aes_key_wrap(&oaep) {
                Some(mech) => one(&mech),
                None => Trip::WrapRefused("this build cannot name CKM_RSA_AES_KEY_WRAP".into(), None),
            }
        }
        Sealed::Composed(hash) => composed(made, hash, t, h, template),
    }
}

/// Runs camigrate's composed method. The function generates a new AES-256 KEK, wraps the key under
/// the KEK with RFC 5649, and wraps the KEK under the transport key with RSA-OAEP. It then unwraps
/// the KEK and the key in the same way. Both KEKs (the generated one and the unwrapped one) are
/// session objects.
fn composed(made: &Made, hash: OaepHash, t: &Transport, h: ObjectHandle, template: &[Attribute]) -> Trip {
    let session = made.session;
    // camigrate's own KEK templates (`templates::session`), as the provider adjusts them.
    let kek = match made.tok.session_template(SessionKey::ExportKek) {
        Ok(kek) => kek,
        Err(e) => return Trip::WrapRefused(format!("the KEK: {}", evidence(made.tok, &e)), e.rv()),
    };
    let kek = match session.generate_key(&Mechanism::AesKeyGen, &kek) {
        Ok(k) => SessionObject::new(session, k),
        Err(e) => return Trip::WrapRefused(format!("the KEK: C_GenerateKey: {}", ckr(&e)), token::rv_of(&e)),
    };
    let oaep = Mechanism::RsaPkcsOaep(token::oaep_of(hash).0);
    let (mut refusals, mut rvs) = (Vec::new(), Vec::new());
    for (kwp, name) in host_wraps() {
        let blob = match session.wrap_key(&kwp, kek.handle(), h) {
            Ok(blob) => blob,
            Err(e) => {
                refusals.push(format!("{name}: C_WrapKey: {}", ckr(&e)));
                rvs.push(token::rv_of(&e));
                continue;
            }
        };
        let kek_blob = match session.wrap_key(&oaep, t.public, kek.handle()) {
            Ok(blob) => blob,
            Err(e) => return Trip::WrapRefused(format!("the KEK: C_WrapKey: {}", ckr(&e)), token::rv_of(&e)),
        };
        let back = made
            .tok
            .session_template(SessionKey::ImportKek)
            .map_err(|e| (format!("the KEK: {}", evidence(made.tok, &e)), e.rv()))
            .and_then(|back| {
                session
                    .unwrap_key(&oaep, t.private, &kek_blob, &back)
                    .map(|k| SessionObject::new(session, k))
                    .map_err(|e| (format!("the KEK: C_UnwrapKey: {}", ckr(&e)), token::rv_of(&e)))
            })
            .and_then(|back| {
                session
                    .unwrap_key(&kwp, back.handle(), &blob, template)
                    .map_err(|e| (format!("{name}: C_UnwrapKey: {}", ckr(&e)), token::rv_of(&e)))
            });
        return Trip::Wrapped(Wrapped { kek: Some(kek_blob), key: blob }, back);
    }
    Trip::WrapRefused(refusals.join("; "), worst(&rvs))
}

/// Writes the `export.sealed.*` and `unwrap.*` rows of the test key `key.h`, which was imported
/// as extractable. The function tries each sealed way until the host decodes the wrapped blob to
/// the test key (`host_same`) and the unwrapped copy is the test key (`same`).
///
/// The export row is a yes only when the host recovers the key from a blob. It is a no by the
/// host's finding when the host recovers the key from none of the blobs, because another token
/// reads only the standard encoding. The unwrap row is a yes checked by the host only for a blob
/// that the host decoded. A yes that rests only on a round trip, or on the generated transport key
/// that the host cannot decode with, is unverified: only the module says that it worked. Only a
/// round trip shows that a blob can be unwrapped again, so a key that leaves the token but never
/// comes back makes the unwrap row a no.
///
/// The function does not read the `CKA_VALUE_LEN` of an unwrapped secret key. Stock `SoftHSM`
/// leaves it at 0, and the `SoftHSM` of the reference suites carries the fix (upstream #925), so
/// a row based on it would describe only one build. The hand-written claim `move.secret-unwrap`
/// still records that defect.
fn export_sealed(made: &mut Made, profile: &mut Draft, key: &TestKey, transport: Option<&Transport>) {
    let export = Capability::Export { way: Way::Sealed, key_type: key.key_type.clone(), on: key.on.clone() };
    let unwrap = Capability::Unwrap { key_type: key.key_type.clone(), on: key.on.clone() };
    let Some(transport) = transport else {
        made.undetermined.push(format!("no {export} or {unwrap} row: no RSA transport key"));
        return;
    };
    let mut ways = Ways::default();
    for way in sealed_ways(profile, key.secret) {
        let (label, id) = made.scratch.next_label_id();
        // When the provider refuses the unwrap template, that is not the module's answer,
        // because nothing was sent to C_WrapKey or C_UnwrapKey.
        let template = match (key.template)(&label, &id) {
            Ok(t) => t,
            Err(e) => {
                ways.untried.push(format!("{}: {}", way.via(), evidence(made.tok, &e)));
                continue;
            }
        };
        let (wrapped, unwrapped) = match trip(made, way, transport, key.h, &template) {
            Trip::WrapRefused(why, rv) => {
                ways.wrap_refused.push(format!("{}: {why}", way.via()));
                ways.wrap_rvs.push(rv);
                continue;
            }
            Trip::Wrapped(wrapped, unwrapped) => (wrapped, unwrapped),
        };
        let host = transport.host.as_ref().map(|k| host_decode(way, &wrapped, k).and_then(|p| (key.host_same)(&p)));
        match host {
            Some(Some(checked)) => {
                ways.decoded.get_or_insert_with(|| (way.via(), checked));
            }
            Some(None) => ways.undecoded.push(way.via()),
            None => {}
        }
        match unwrapped {
            Err((why, rv)) => {
                ways.unwrap_refused.push(format!("{}: {why}", way.via()));
                ways.unwrap_rvs.push(rv);
            }
            Ok(h2) => {
                made.scratch.track(&[h2], &label, Some(&id));
                match (key.same)(made, h2) {
                    // When the host decoded the blob, the key check decides the row. When only
                    // the module's round trip shows the unwrap, the yes is unverified.
                    Ok(checked) if matches!(host, Some(Some(_))) => {
                        ways.back = Some((way.via(), checked));
                        break;
                    }
                    Ok(_) => {
                        ways.back.get_or_insert_with(|| (way.via(), Checked::unverified()));
                    }
                    Err(e) => {
                        ways.unwrap_refused.push(format!(
                            "{}: not the key wrapped: {}",
                            way.via(),
                            evidence(made.tok, &e)
                        ));
                        // A `Conflict` means that the copy is another key, which is the host's
                        // finding. Any other error means that the check itself failed, which is
                        // not a finding.
                        if matches!(e, KmError::Conflict(_)) {
                            ways.wrong = true;
                        } else {
                            ways.unwrap_rvs.push(e.rv());
                        }
                    }
                }
            }
        }
    }
    sealed_rows(made, profile, (export, unwrap), ways, transport.host.is_some());
}

/// Writes the rows from what [`export_sealed`] found in `ways`. `host` is true when the host held
/// the transport key's private key.
fn sealed_rows(
    made: &mut Made,
    profile: &mut Draft,
    (export, unwrap): (Capability, Capability),
    ways: Ways,
    host: bool,
) {
    // The export row is the host's yes, the host's no, or, when the host has no transport
    // private key, an unverified yes from the module's round trip.
    let exported = ways.decoded.is_some() || !ways.undecoded.is_empty();
    match (&ways.decoded, &ways.back) {
        (Some((via, checked)), _) => profile.yes(export.clone(), *checked, Some(via.clone())),
        (None, Some((via, _))) if !host => {
            profile.yes(export.clone(), Checked::unverified(), Some(via.clone()));
        }
        (None, _) if !ways.undecoded.is_empty() => profile.wrong(
            export.clone(),
            format!("the host decodes none of what it wraps to the key: {}", ways.undecoded.join("; ")),
        ),
        (None, _) => (),
    }
    // The unwrap row is a yes as the key check decides when the host decoded the blob, and an
    // unverified yes when only the module's round trip shows the unwrap. It is the module's no
    // only when the module refused every way. It is the host's no when no way failed with a
    // return value and one way came back as another key.
    if let Some((via, checked)) = ways.back {
        return profile.yes(unwrap, checked, Some(via));
    }
    match ways.rows() {
        SealedRows::UnwrapNo(why) => {
            if ways.unwrap_rvs.is_empty() && ways.wrong {
                profile.wrong(unwrap, why);
            } else {
                profile.refused(&mut made.undetermined, unwrap, worst(&ways.unwrap_rvs), why);
            }
            if !exported {
                made.undetermined.push(format!("no {export} row: it leaves, but never comes back in here"));
            }
        }
        SealedRows::ExportNo(why) => {
            profile.refused(&mut made.undetermined, export, worst(&ways.wrap_rvs), why);
        }
        SealedRows::Undetermined(why) => {
            made.undetermined
                .push(format!("no {export} or {unwrap} row: the provider refuses the unwrap template: {why}"));
        }
    }
}

/// Decodes on the host, with the transport private key `key`, what the module wrapped in the way
/// `way`. Returns the key's encoding (a secret key's value, or a private key's PKCS#8), or `None`
/// when the blob is not in the standard encoding (RFC 8017 OAEP, and RFC 5649 under the KEK) that
/// camigrate and another token read.
fn host_decode(way: Sealed, wrapped: &Wrapped, key: &rsa::PrivateKey) -> Option<Vec<u8>> {
    use aes_kw::cipher::KeyInit as _;
    let oaep = |hash, blob: &[u8]| match hash {
        OaepHash::Sha1 => key.decrypt(rsa::Oaep::<sha1::Sha1>::new(), blob).ok(),
        OaepHash::Sha256 => key.decrypt(rsa::Oaep::<sha2::Sha256>::new(), blob).ok(),
        OaepHash::Sha384 => key.decrypt(rsa::Oaep::<sha2::Sha384>::new(), blob).ok(),
        OaepHash::Sha512 => key.decrypt(rsa::Oaep::<sha2::Sha512>::new(), blob).ok(),
    };
    let kwp = |kek: &[u8], blob: &[u8]| {
        let mut out = vec![0u8; blob.len()];
        let n = match kek.len() {
            16 => aes_kw::KwpAes128::new_from_slice(kek).ok()?.unwrap_key(blob, &mut out).ok()?.len(),
            24 => aes_kw::KwpAes192::new_from_slice(kek).ok()?.unwrap_key(blob, &mut out).ok()?.len(),
            32 => aes_kw::KwpAes256::new_from_slice(kek).ok()?.unwrap_key(blob, &mut out).ok()?.len(),
            _ => return None,
        };
        out.truncate(n);
        Some(out)
    };
    match (way, &wrapped.kek) {
        (Sealed::Direct(hash), None) => oaep(hash, &wrapped.key),
        (Sealed::Composed(hash), Some(kek)) => kwp(&oaep(hash, kek)?, &wrapped.key),
        // PKCS#11 §2.1.21: the blob is the KEK wrapped with RSA-OAEP, which is as long as the
        // modulus, followed by the key wrapped under the KEK.
        (Sealed::RsaAes(hash), None) => {
            let k = rsa::traits::PublicKeyParts::size(key);
            let (kek, blob) = wrapped.key.split_at_checked(k)?;
            kwp(&oaep(hash, kek)?, blob)
        }
        _ => None,
    }
}

/// One test key on the token, with what its export rows need: its key type and its size or curve,
/// its handle, and whether it is a secret key (only a secret key uses the direct RSA-OAEP way).
/// `template` returns the provider's template for an unwrapped copy under a label. `same` checks
/// whether an unwrapped copy is the test key, and its result says whether the host or only the
/// module's commitment checked it. `host_same` checks whether what the host decoded is the test
/// key.
pub(super) struct TestKey<'a> {
    pub(super) key_type: &'a KeyKind,
    pub(super) on: &'a On,
    pub(super) h: ObjectHandle,
    pub(super) secret: bool,
    pub(super) template: &'a dyn Fn(&str, &CkaId) -> Result<Vec<Attribute>>,
    pub(super) same: &'a dyn Fn(&Made, ObjectHandle) -> Result<Checked>,
    pub(super) host_same: &'a dyn Fn(&[u8]) -> Option<Checked>,
}

/// Exports `key` to the host (the `export.host.*` row, which `host_same` checks on what arrives),
/// and then in each sealed way (the `export.sealed.*` and `unwrap.*` rows).
pub(super) fn exports(made: &mut Made, profile: &mut Draft, key: &TestKey, transport: Option<&Transport>) {
    export_host(made, profile, (key.key_type, key.on), key.h, key.host_same);
    export_sealed(made, profile, key, transport);
}

/// The outcomes of the sealed ways of one key: how each way failed, and what the host decoded.
#[derive(Default)]
struct Ways {
    /// The ways in which the key did not leave the token: the module's `C_WrapKey` refusals.
    wrap_refused: Vec<String>,
    /// The ways in which the key left the token but did not come back, or came back as another
    /// key.
    unwrap_refused: Vec<String>,
    /// The ways that the probe did not try, because the provider refused the unwrap template.
    untried: Vec<String>,
    /// The return values of the wrap refusals, for [`worst`].
    wrap_rvs: Vec<Option<u64>>,
    /// The return values of the unwrap refusals, for [`worst`].
    unwrap_rvs: Vec<Option<u64>>,
    /// Whether a way came back as another key, which is the host's finding.
    wrong: bool,
    /// The first way whose blob the host decoded to the test key, and how the host checked it.
    decoded: Option<(String, Checked)>,
    /// The ways whose blob the host decoded to no key or to another key.
    undecoded: Vec<String>,
    /// The first way whose unwrapped copy is the test key, and what checked that: the key check
    /// when the host decoded the blob, and nothing outside the module otherwise.
    back: Option<(String, Checked)>,
}

/// The rows that the failed ways in [`Ways`] produce.
#[derive(Debug, PartialEq)]
enum SealedRows {
    /// `unwrap.* = no`: a way left the token and failed to come back. The export row is
    /// undetermined.
    UnwrapNo(String),
    /// `export.sealed.* = no`: the probe tried every way, and the key left the token in none of
    /// them.
    ExportNo(String),
    /// Neither row: the probe never tried a way, because the provider refused its template.
    Undetermined(String),
}

impl Ways {
    fn rows(&self) -> SealedRows {
        if !self.unwrap_refused.is_empty() {
            SealedRows::UnwrapNo(self.unwrap_refused.join("; "))
        } else if self.untried.is_empty() {
            SealedRows::ExportNo(self.wrap_refused.join("; "))
        } else {
            SealedRows::Undetermined(self.untried.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AES_KEYS, TRANSPORT_KEY, secret_value};
    use super::*;

    /// A way whose template the provider refuses was never sent to the module. That way produces
    /// no `no` row, and the export row is not `no` while a way is untried. An unwrap that
    /// produces the wrong key is an unwrap `no`.
    #[test]
    fn untried_ways_decide_no_row() {
        let ways = |wrap: &[&str], unwrap: &[&str], untried: &[&str]| Ways {
            wrap_refused: wrap.iter().map(|s| (*s).to_owned()).collect(),
            unwrap_refused: unwrap.iter().map(|s| (*s).to_owned()).collect(),
            untried: untried.iter().map(|s| (*s).to_owned()).collect(),
            ..Ways::default()
        };
        assert_eq!(ways(&[], &[], &["a: refused"]).rows(), SealedRows::Undetermined("a: refused".into()));
        assert_eq!(ways(&["b: C_WrapKey"], &[], &["a: refused"]).rows(), SealedRows::Undetermined("a: refused".into()));
        assert_eq!(ways(&["b: C_WrapKey"], &[], &[]).rows(), SealedRows::ExportNo("b: C_WrapKey".into()));
        let wrong = "b: not the key wrapped: another key";
        assert_eq!(ways(&[], &[wrong], &["a: refused"]).rows(), SealedRows::UnwrapNo(wrong.into()));
    }

    /// The host decodes a blob in each sealed way, under a KEK of each AES size, when the blob is
    /// in the standard encoding that another token reads.
    #[test]
    fn the_host_decodes_each_sealed_way() {
        use aes_kw::cipher::KeyInit as _;
        use rsa::pkcs8::DecodePrivateKey as _;
        let key = rsa::PrivateKey::from_pkcs8_der(TRANSPORT_KEY).unwrap();
        let public = key.to_public_key();
        let oaep = |hash, m: &[u8]| match hash {
            OaepHash::Sha1 => public.encrypt(&mut getrandom::SysRng, rsa::Oaep::<sha1::Sha1>::new(), m).unwrap(),
            OaepHash::Sha256 => public.encrypt(&mut getrandom::SysRng, rsa::Oaep::<sha2::Sha256>::new(), m).unwrap(),
            OaepHash::Sha384 => public.encrypt(&mut getrandom::SysRng, rsa::Oaep::<sha2::Sha384>::new(), m).unwrap(),
            OaepHash::Sha512 => public.encrypt(&mut getrandom::SysRng, rsa::Oaep::<sha2::Sha512>::new(), m).unwrap(),
        };
        let kwp = |kek: &[u8], m: &[u8]| {
            let mut out = vec![0u8; m.len() + 16];
            let n = match kek.len() {
                16 => aes_kw::KwpAes128::new_from_slice(kek).unwrap().wrap_key(m, &mut out).unwrap().len(),
                24 => aes_kw::KwpAes192::new_from_slice(kek).unwrap().wrap_key(m, &mut out).unwrap().len(),
                _ => aes_kw::KwpAes256::new_from_slice(kek).unwrap().wrap_key(m, &mut out).unwrap().len(),
            };
            out.truncate(n);
            out
        };
        let value = secret_value(32);
        let decode = |way, kek, blob| host_decode(way, &Wrapped { kek, key: blob }, &key);
        for hash in OaepHash::ALL {
            assert_eq!(decode(Sealed::Direct(hash), None, oaep(hash, &value)), Some(value.clone()));
            for kek in AES_KEYS {
                let composed = decode(Sealed::Composed(hash), Some(oaep(hash, kek)), kwp(kek, &value));
                assert_eq!(composed, Some(value.clone()), "{} bytes", kek.len());
                let rsa_aes = decode(Sealed::RsaAes(hash), None, [oaep(hash, kek), kwp(kek, &value)].concat());
                assert_eq!(rsa_aes, Some(value.clone()), "{} bytes", kek.len());
            }
        }
    }
}
