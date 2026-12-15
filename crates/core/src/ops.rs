//! Backend-agnostic helpers shared by PKCS#11 and file-token check verbs.

use crate::config::{Config, Lock};
use crate::id::Scheme;
use crate::plan::Target;
use crate::reconcile::Resolved;
use crate::{KmError, Result};

/// Splits a `check` reference into the object name and, for a reference of the form
/// `<object>.id.<scheme>`, the scheme name.
#[must_use]
pub fn split_reference(reference: &str) -> (&str, Option<&str>) {
    match reference.split_once(".id.") {
        Some((object, scheme)) => (object, Some(scheme)),
        None => (reference, None),
    }
}

/// Checks that the lock records the scheme `s` that a reference requested of `t`, which `r`
/// verified. It is not enough that `s` was computed while another scheme matched. The lock
/// records an attestation on the realisation (docs/DESIGN.md §3.7), not on the object, so an
/// attestation scheme is looked up in the realisation.
///
/// # Errors
///
/// `FirstUse` (18) when the lock does not record `s`. Its `got:` shows the computed ID.
pub fn scheme_locked(t: &Target, lock: &Lock, s: Scheme, r: &Resolved) -> Result<()> {
    let (locked, got) = if s.is_attestation() {
        let locked = lock
            .realisation(t.spec_name, t.token_name)
            .and_then(|r| r.attestation.as_ref())
            .is_some_and(|a| Some(a.kind.as_str()) == s.attestation_kind());
        let got = r
            .attestation
            .as_ref()
            .filter(|a| Some(a.kind.as_str()) == s.attestation_kind())
            .map(|a| a.id.to_string());
        (locked, got)
    } else {
        (
            lock.objects.get(t.object_name).is_some_and(|o| o.ids.contains_key(s.name())),
            r.ids.get(s.name()).map(ToString::to_string),
        )
    };
    if !locked {
        return Err(KmError::FirstUse {
            what: format!("'{}' (scheme {s})", t.object_name),
            got: got.unwrap_or_default(),
        });
    }
    Ok(())
}

/// Returns the scheme `name` that a reference of the form `<object>.id.<scheme>` requests of `t`.
/// Before the token is opened, `on_token` is `None`, and the allowed schemes are the spec's own
/// schemes and, when the spec opts in, any attestation scheme, because only the provider decides
/// which attestation scheme applies. After the token is opened, `on_token` holds the schemes that
/// the token computes. A refusal (exit 15) has the same wording in both cases, so that the same
/// mistake always gives the same message.
///
/// # Errors
///
/// `Unsupported` (15) for a scheme that the spec does not compute there, or for a name that is
/// not a scheme.
pub fn requested_scheme(t: &Target, name: &str, on_token: Option<&[Scheme]>) -> Result<Scheme> {
    let scheme = Scheme::from_input(name);
    let attests = t.on_token.attestation && on_token.is_none();
    let computes = match on_token {
        Some(s) => std::borrow::Cow::Borrowed(s),
        None => std::borrow::Cow::Owned(t.schemes()),
    };
    match scheme {
        Some(s) if computes.contains(&s) || (attests && s.is_attestation()) => Ok(s),
        _ => Err(KmError::Unsupported(
            format!(
                "scheme '{}' for spec '{}' on '{}'; it computes {:?}{}",
                scheme.map_or(name, |s| s.name()),
                t.spec_name,
                t.token_name,
                computes.iter().map(|s| s.name()).collect::<Vec<_>>(),
                if attests { " plus its token's attestation scheme" } else { "" }
            )
            .into(),
        )),
    }
}

/// One (spec, token) pair that `check_token` verified, and the result.
pub struct PairCheck {
    /// The spec that realises the object.
    pub spec: String,
    /// The object that the spec realises.
    pub object: String,
    /// The result of verification for this pair.
    pub result: Result<Resolved>,
}

/// Selects every `(spec, token)` pair that `cfg` places on `token`, failing when none exists.
///
/// # Errors
///
/// `Validation` (17) when `token` is unknown or has no specs placed on it.
pub fn token_pairs<'a>(cfg: &'a Config, token: &str) -> Result<Vec<(&'a str, &'a str)>> {
    let pairs = cfg.select(None, None, Some(token))?;
    if pairs.is_empty() {
        return Err(KmError::Validation(format!("no spec places an object on token '{token}'").into()));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AttestationRecord, Binding, Immutables, LockObject, LockRealisation, Mode};
    use crate::id;
    use crate::plan::Assurance;
    use std::collections::BTreeMap;

    /// A scheme that a reference requests is refused with the same wording before the token is
    /// opened and after it is opened. Before the open, the allowed schemes are the spec's schemes
    /// and, when the spec opts in, any attestation scheme. After the open, the allowed schemes are
    /// those that the token computes.
    #[test]
    fn a_requested_scheme_is_refused_alike_before_and_after_the_open() {
        let cfg = crate::testing::config(
            "[tokens.t]\ntokenLabel = \"t\"\n\n\
             [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
             tokens.t = { locator = { CKA_LABEL = \"k\" }, origin = \"adopt\", attestation = true }\n",
        );
        let t = Target::new(&cfg, "s", "t").unwrap();
        let refused = |name: &str, on_token: Option<&[Scheme]>| match requested_scheme(&t, name, on_token) {
            Err(KmError::Unsupported(m)) => m.into_text(),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(requested_scheme(&t, "rfc7093m4", None).unwrap(), Scheme::Rfc7093m4);
        assert_eq!(requested_scheme(&t, "piv-attestation", None).unwrap(), Scheme::PivAttestation);
        let before = refused("cmac", None);
        assert!(before.starts_with("scheme 'cmac' for spec 's' on 't'; it computes [\"rfc7093m4\""), "{before}");
        assert!(before.ends_with(" plus its token's attestation scheme"), "{before}");
        assert!(refused("nope", None).starts_with("scheme 'nope' for spec 's' on 't'; it computes"));
        let on_token = [Scheme::Rfc7093m4];
        assert_eq!(requested_scheme(&t, "rfc7093m4", Some(&on_token)).unwrap(), Scheme::Rfc7093m4);
        let after = refused("piv-attestation", Some(&on_token));
        assert_eq!(after, "scheme 'piv-attestation' for spec 's' on 't'; it computes [\"rfc7093m4\"]");
    }

    #[test]
    fn split_reference_and_scheme_locked_handle_object_and_attestation_schemes() {
        assert_eq!(split_reference("k"), ("k", None));
        assert_eq!(split_reference("k.id.rfc7093m4"), ("k", Some("rfc7093m4")));
        let cfg = crate::testing::config(
            "[tokens.t]\ntokenLabel = \"t\"\n\n\
             [tokens.empty]\ntokenLabel = \"empty\"\n\n\
             [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
             tokens.t = { locator = { CKA_LABEL = \"k\" }, origin = \"adopt\", attestation = true }\n",
        );
        assert_eq!(token_pairs(&cfg, "t").unwrap(), vec![("s", "t")]);
        assert!(matches!(token_pairs(&cfg, "empty"), Err(KmError::Validation(_))));

        let t = Target::new(&cfg, "s", "t").unwrap();
        let digest = id::sri(b"spki");
        let att_id = id::sri(b"att");
        let resolved = Resolved {
            object: "k".into(),
            spec: "s".into(),
            token: "t".into(),
            uri: "pkcs11:object=k".into(),
            mode: Mode::Direct,
            public_only: false,
            spec_digest: id::spec_digest(t.object.cfg(), t.spec),
            ids: BTreeMap::from([(Scheme::Rfc7093m4.into(), digest.clone())]),
            binding: Some(Binding::PopSign),
            assurance: Assurance::Proof,
            policy: BTreeMap::new(),
            immutables: Immutables::default(),
            commitment_label: None,
            attestation: Some(AttestationRecord {
                kind: Scheme::PivAttestation.attestation_kind().unwrap().into(),
                id: att_id.clone(),
                root: id::sri(b"root"),
            }),
            public_key: None,
        };
        let empty = Lock::default();
        match scheme_locked(&t, &empty, Scheme::Rfc7093m4, &resolved) {
            Err(KmError::FirstUse { what, got }) => {
                assert_eq!(what, "'k' (scheme rfc7093m4)");
                assert_eq!(got, digest.to_string());
            }
            other => panic!("{other:?}"),
        }
        match scheme_locked(&t, &empty, Scheme::PivAttestation, &resolved) {
            Err(KmError::FirstUse { what, got }) => {
                assert_eq!(what, "'k' (scheme piv-attestation)");
                assert_eq!(got, att_id.to_string());
            }
            other => panic!("{other:?}"),
        }

        let mut lock = Lock::default();
        lock.objects.insert(
            "k".into(),
            LockObject { ids: BTreeMap::from([(Scheme::Rfc7093m4.into(), digest)]), ..LockObject::default() },
        );
        lock.realisations.entry("s".into()).or_default().insert(
            "t".into(),
            LockRealisation {
                object: "k".into(),
                locator: t.on_token.locator.clone(),
                mode: Mode::Direct,
                spec_digest: resolved.spec_digest.clone(),
                schemes: [Scheme::Rfc7093m4.into()].into_iter().collect(),
                public_only: false,
                binding: Some(Binding::PopSign),
                attestation: resolved.attestation.clone(),
                policy: BTreeMap::new(),
                immutables: Immutables::default(),
                observation: None,
                observed: None,
                provenance: None,
            },
        );
        scheme_locked(&t, &lock, Scheme::Rfc7093m4, &resolved).unwrap();
        scheme_locked(&t, &lock, Scheme::PivAttestation, &resolved).unwrap();
        // A different attestation kind does not satisfy the requested scheme.
        assert!(matches!(scheme_locked(&t, &lock, Scheme::TpmCertify, &resolved), Err(KmError::FirstUse { .. })));
    }
}
