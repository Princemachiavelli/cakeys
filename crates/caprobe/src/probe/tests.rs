use super::asymmetric::{montgomery_templates, operates_on};
use super::scratch::delete_rows;
use super::*;
use cakeys_pkcs11::token::{is_policy_default, template_refusal};
use cakeys_profile::{Answer, By, Why};
use cryptoki::context::Function;

/// The Montgomery fallback template is never stricter than the first try: the first try also
/// names every attribute that the fallback names, with the same value. A fallback that added
/// `CKA_VERIFY` or `CKA_PRIVATE = false` to the public key would fail on modules that accept
/// the first try, and cakeys would then record a curve that it can generate as refused.
#[test]
fn a_montgomery_fallback_is_never_stricter_than_the_first_try() {
    let (public, with_usage, private) = montgomery_templates(montgomery()[0].1);
    let first: Vec<_> = public.iter().chain(&with_usage).collect();
    let fallback: Vec<_> = public.iter().chain(&private).collect();
    for attr in &fallback {
        assert!(
            first.iter().any(|f| f == attr),
            "the fallback names {:?}, which the first try does not",
            attr.attribute_type()
        );
    }
    assert!(!fallback.iter().any(|a| a.attribute_type() == AttributeType::Derive), "the fallback names no usage");
    assert!(with_usage.contains(&Attribute::Derive(true)), "the first try asks for deriving");
}

/// The probes generate every secret key type that cakeys manages at one or more lengths, and
/// only Triple DES without a `valueLen`, because its type fixes the length at 24 bytes. AES is
/// generated at the three lengths that it defines and at other lengths, and the types with a
/// free length are generated across the range that a module may accept.
#[test]
fn every_secret_key_type_has_lengths_to_generate_at() {
    for kt in Kt::ALL.iter().copied().filter(|k| !k.is_asymmetric()) {
        let sizes = secret_sizes(kt);
        assert!(!sizes.is_empty(), "{kt}");
        assert!(sizes.iter().all(|(len, bytes)| len.is_none_or(|l| l == *bytes)), "{kt}");
        assert_eq!(sizes.iter().all(|(len, _)| len.is_none()), kt == Kt::Des3, "{kt}");
    }
    assert_eq!(secret_sizes(Kt::Des3), [(None, 24)]);
    let aes: Vec<u32> = secret_sizes(Kt::Aes).into_iter().map(|(_, n)| n).collect();
    assert!([16, 24, 32].iter().all(|n| aes.contains(n)) && aes.iter().any(|n| ![16, 24, 32].contains(n)));
    assert!(secret_sizes(Kt::Sha256Hmac).len() > 3);
}

/// A probe writes or compares a profile only in a build with the patched binding and the
/// `kwp` feature. `build_lacks` names each missing item, and any one missing item makes
/// `generate` refuse.
#[test]
fn a_kept_profile_needs_every_patch_and_feature() {
    assert_eq!(build_lacks(true, true), Vec::<&str>::new());
    for (patched, kwp, named) in [(false, true, "lacks the Nix patches"), (true, false, "without `kwp`")] {
        let lacks = build_lacks(patched, kwp);
        assert!(lacks.len() == 1 && lacks[0].contains(named), "{lacks:?}");
    }
    assert_eq!(build_lacks(false, false).len(), 2);
}

/// The patched binding is linked only together with the features that use it (each tool's
/// `patched-cryptoki` feature), so the probe of the Nix build may write a profile.
#[test]
fn the_patched_binding_comes_with_its_features() {
    let (patched, kwp) = (cakeys_pkcs11::binding::patched(), cakeys_pkcs11::binding::HAS_KWP);
    assert!(
        !patched || build_lacks(patched, kwp).is_empty(),
        "the patched cryptoki is linked without caprobe's `patched-cryptoki` feature: {:?}",
        build_lacks(patched, kwp)
    );
}

/// The probe drops only its own policy defaults, and only after a template refusal. A type or
/// usage attribute stays, and a mechanism refusal is the module's answer.
#[test]
fn only_policy_defaults_are_dropped_and_only_for_template_refusals() {
    let refusal = |rv| CkError::Pkcs11(rv, Function::GenerateKeyPair);
    assert!(template_refusal(&refusal(RvError::AttributeValueInvalid)));
    assert!(template_refusal(&refusal(RvError::TemplateInconsistent)));
    assert!(!template_refusal(&refusal(RvError::MechanismInvalid)));
    assert!(!template_refusal(&refusal(RvError::FunctionFailed)));
    assert!(is_policy_default(&Attribute::Private(false)));
    assert!(is_policy_default(&Attribute::Extractable(false)));
    assert!(!is_policy_default(&Attribute::Sign(true)));
    assert!(!is_policy_default(&Attribute::KeyType(KeyType::EC)));
    assert_eq!(show(&Attribute::Private(false)), "CKA_PRIVATE = false");
}

#[test]
fn notes_name_the_return_value_not_the_prose() {
    // A regenerated profile is identical byte for byte only while these spellings stay the
    // same.
    let rv = |e| ckr(&CkError::Pkcs11(e, Function::WrapKey));
    assert_eq!(rv(RvError::GeneralError), "CKR_GENERAL_ERROR");
    assert_eq!(rv(RvError::AttributeReadOnly), "CKR_ATTRIBUTE_READ_ONLY");
    assert_eq!(rv(RvError::CurveNotSupported), "CKR_CURVE_NOT_SUPPORTED");
    assert_eq!(rv(RvError::FunctionNotSupported), "CKR_FUNCTION_NOT_SUPPORTED");
    assert_eq!(rv(RvError::VendorDefined(0x8000_0001)), "CKR 0x80000001");
}

#[test]
fn a_mechanism_is_subtracted_only_when_it_failed_everywhere() {
    let mut ops = Ops::default();
    ops.record(MechanismType::ECDSA_SHA1, "secp256r1", Err("CKR_MECHANISM_INVALID".into()));
    ops.record(MechanismType::ECDSA, "secp256r1", Ok(()));
    ops.record(MechanismType::RSA_PKCS_OAEP, "RSA-2048 decrypt SHA-1", Ok(()));
    ops.record(MechanismType::RSA_PKCS_OAEP, "RSA-2048 decrypt SHA-256", Err("CKR_ARGUMENTS_BAD".into()));
    let mut profile = Draft::new(Profile::from_toml("profile = \"t\"\nmode = \"observed\"\n").unwrap());
    ops.finish(&mut profile);
    assert_eq!(profile.out.subtract.mechanisms, BTreeSet::from(["CKM_ECDSA_SHA1".to_owned()]));
    assert_eq!(profile.out.notes["CKM_ECDSA_SHA1"], "secp256r1: CKR_MECHANISM_INVALID");
    // OAEP worked with one hash, so the mechanism is usable, and the other hash's failure is
    // only a note.
    assert_eq!(profile.out.notes["CKM_RSA_PKCS_OAEP"], "RSA-2048 decrypt SHA-256: CKR_ARGUMENTS_BAD");
    assert!(!profile.out.notes.contains_key("CKM_ECDSA"));
}

/// An unlisted mechanism becomes an `add` row only when the host verified one of its
/// signatures. A mechanism that signed only where the host has no verifier (SHA-1 here)
/// becomes a note. A mechanism whose signature the host verified once is added, even if it
/// also signed where the host could not check. Returned bytes alone never produce an `add`
/// row.
#[test]
fn only_a_verified_signature_adds_a_mechanism() {
    let mut ops = Ops::default();
    for m in [MechanismType::ECDSA_SHA224, MechanismType::SHA1_RSA_PKCS, MechanismType::SHA224_RSA_PKCS] {
        ops.unlisted.insert(m.to_string());
    }
    ops.record_signed(MechanismType::ECDSA_SHA224, "secp256r1", Ok(true));
    ops.record_signed(MechanismType::SHA1_RSA_PKCS, "RSA-2048", Ok(false));
    ops.record_signed(MechanismType::SHA224_RSA_PKCS, "RSA-2048", Ok(false));
    ops.record_signed(MechanismType::SHA224_RSA_PKCS, "RSA-3072", Ok(true));
    let mut profile = Draft::new(Profile::from_toml("profile = \"t\"\nmode = \"observed\"\n").unwrap());
    ops.finish(&mut profile);
    assert_eq!(profile.out.add, BTreeSet::from(["CKM_ECDSA_SHA224".to_owned(), "CKM_SHA224_RSA_PKCS".to_owned()]));
    assert!(profile.out.notes["CKM_SHA1_RSA_PKCS"].contains("cannot verify its signatures"));
    assert!(profile.out.subtract.mechanisms.is_empty());
}

/// One classifier decides every failure. A failure is the module's no only when its return
/// value is the module's own refusal. A device failure, a busy session and a refusal before the
/// module was asked write no row. A device failure and a refusal before the module was asked
/// each write an `[untested]` entry that names the reason. The test covers every function that
/// turns a failure into a row, and every device-failure value.
#[test]
fn only_the_modules_own_refusal_is_its_no() {
    let module_rv = 0x70; // CKR_MECHANISM_INVALID
    let busy = 0x90; // CKR_OPERATION_ACTIVE
    let device: Vec<u64> =
        (0..0x1000).filter(|v| cakeys_profile::DEVICE_FAILED_RV.contains(&token::rv_value_name(*v).as_str())).collect();
    assert_eq!(device.len(), cakeys_profile::DEVICE_FAILED_RV.len());
    let cases = device
        .iter()
        .map(|v| (Some(*v), Some(Why::Device)))
        .chain([(None, Some(Why::Cakeys)), (Some(busy), None)])
        .collect::<Vec<_>>();
    let cap = || Capability::WrapOaep("SHA-1".into());
    let generate = || Capability::Generate { key_type: KeyKind::Rsa, on: On::Bits(1536) };
    for (rv, why) in cases {
        let mut draft = Draft::new(Profile::new("t/1".into(), Mode::Observed));
        let mut undetermined = Vec::new();
        draft.refused(&mut undetermined, cap(), rv, format!("refused: {rv:?}"));
        let mut row = GenerateRow::default();
        draft.generation_refused(&mut undetermined, &mut row, (&KeyKind::Rsa, On::Bits(1536)), rv, "g".into());
        assert_eq!(row, GenerateRow::default(), "{rv:?}: a cannot from no refusal of the module's");
        draft.generate.insert(KeyKind::Rsa, row);
        let p = draft.finish();
        for c in [cap(), generate()] {
            assert!(!p.capabilities.contains_key(&c), "{rv:?}: {c} written as a row");
            assert_eq!(p.untested.capabilities.get(&c).map(|u| u.why), why, "{rv:?}: {c}");
        }
        assert_eq!(undetermined.len(), 2, "{rv:?}: {undetermined:?}");
        assert_eq!(p.untested_problems(), Vec::<String>::new());
    }
    // The module's own refusal is a no by the module.
    let mut draft = Draft::new(Profile::new("t/1".into(), Mode::Observed));
    let mut undetermined = Vec::new();
    draft.refused(&mut undetermined, cap(), Some(module_rv), "CKR_MECHANISM_INVALID".into());
    let mut row = GenerateRow::default();
    draft.generation_refused(&mut undetermined, &mut row, (&KeyKind::Rsa, On::Bits(1536)), Some(module_rv), "g".into());
    draft.generate.insert(KeyKind::Rsa, row);
    let p = draft.finish();
    for c in [cap(), generate()] {
        let r = &p.capabilities[&c];
        let rv = Some("CKR_MECHANISM_INVALID");
        assert_eq!((r.answer, r.by, r.rv.as_deref()), (Answer::No, Some(By::Module), rv), "{c}");
    }
    assert!(undetermined.is_empty() && p.untested.is_empty());
    // Of the failures of several ways, one failure that is not the module's own refusal
    // prevents a no by the module.
    assert_eq!(worst(&[Some(module_rv), Some(device[0]), Some(module_rv)]), Some(device[0]));
    assert_eq!(worst(&[Some(module_rv), None]), None);
    assert_eq!(worst(&[Some(module_rv), Some(0x91)]), Some(module_rv));
    // A yes from another try overrides an undecided result (for example, a size that was
    // tried under two bindings).
    let mut draft = Draft::new(Profile::new("t/1".into(), Mode::Observed));
    draft.refused(&mut Vec::new(), cap(), Some(device[0]), "device".into());
    draft.yes(cap(), Checked::same(&1, &1).unwrap(), None);
    let p = draft.finish();
    assert!(p.capabilities[&cap()].answer.yes() && !p.untested.capabilities.contains_key(&cap()));
}

/// A listed mechanism that worked only where the host has no verifier becomes an
/// `[untested]` entry with the reason `unverified`, and never a yes. A mechanism whose
/// signature the host verified once counts as measured.
#[test]
fn an_unchecked_signature_is_no_yes() {
    let mut ops = Ops::default();
    ops.record_signed(MechanismType::SHA1_RSA_PKCS, "RSA-2048", Ok(false));
    ops.record_signed(MechanismType::SHA256_RSA_PKCS, "RSA-2048", Ok(true));
    ops.record(MechanismType::ECDSA, "secp256r1", Err(Msg::from("CKR_DEVICE_ERROR").with_rv(Some(0x30))));
    let mut out = Profile::new("t/1".into(), Mode::Observed);
    out.advertise = ["CKM_SHA1_RSA_PKCS", "CKM_SHA256_RSA_PKCS", "CKM_ECDSA"].map(str::to_owned).into();
    let mut draft = Draft::new(out);
    draft.tried = Some(["CKM_SHA1_RSA_PKCS", "CKM_SHA256_RSA_PKCS", "CKM_ECDSA"].map(str::to_owned).into());
    let busy = ops.finish(&mut draft);
    // A device failure does not produce a `subtract` row, only an undetermined line.
    assert!(busy.iter().any(|b| b.contains("the device failed")), "{busy:?}");
    let p = draft.finish();
    assert!(p.subtract.mechanisms.is_empty(), "{:?}", p.subtract.mechanisms);
    assert_eq!(p.untested.mechanisms.get("CKM_SHA1_RSA_PKCS").map(|u| u.why), Some(Why::Unverified));
    assert!(!p.untested.mechanisms.contains_key("CKM_SHA256_RSA_PKCS"));
    assert_eq!(p.untested_problems(), Vec::<String>::new());
}

/// A provider's hint, including its own parentheses, is never part of the evidence, and the
/// text after the hint stays.
#[test]
fn evidence_leaves_out_a_provider_hint() {
    let said = "unsupported: refused (CKR_X) (hint for kmsp11: a key (the CryptoKey) stays 30 days); retry";
    assert_eq!(without_hint(said), "unsupported: refused (CKR_X); retry");
    assert_eq!(without_hint("no hint (here)"), "no hint (here)");
}

/// Evidence keeps the module's return value and drops cryptoki's prose and the token's
/// keys.toml name. It drops the name only in the token crate's own forms, so a quoted word
/// that equals the name stays.
#[test]
fn evidence_names_the_return_value_not_the_prose() {
    let mech_invalid = 0x70; // CKR_MECHANISM_INVALID
    for (said, rv, want) in [
        // The token crate's own message already names the value, so the evidence names it
        // once, not twice.
        (
            "unavailable: C_Sign on token 'probe': CKR_MECHANISM_INVALID: Function::SignInit: PKCS11 error: The mechanism is invalid.",
            Some(mech_invalid),
            "unavailable: C_Sign: CKR_MECHANISM_INVALID: Function::SignInit",
        ),
        (
            "unavailable: C_Sign on token 'probe': Function::SignInit: PKCS11 error: The mechanism is invalid.",
            Some(mech_invalid),
            "unavailable: C_Sign: CKR_MECHANISM_INVALID: Function::SignInit",
        ),
        (
            "unavailable: C_Sign on token 'probe': Function::SignInit: PKCS11 error: The mechanism is invalid.",
            None,
            "unavailable: C_Sign: Function::SignInit",
        ),
        (
            "unsupported: token 'probe' refused it (C_UnwrapKey: Function::UnwrapKey: PKCS11 error: Some (prose).); retry",
            Some(mech_invalid),
            "unsupported: the token refused it (C_UnwrapKey: CKR_MECHANISM_INVALID: Function::UnwrapKey); retry",
        ),
        ("no object 'probe' on token 'probe'", None, "no object 'probe'"),
        ("token 'probe': CKR_GENERAL_ERROR", None, "CKR_GENERAL_ERROR"),
    ] {
        assert_eq!(evidence_text("probe", said, rv), want, "{said}");
    }
}

/// When a count fails, before or after the objects are destroyed, the probe writes no
/// `delete` row, because an error does not show that the objects were deleted.
#[test]
fn a_failed_count_writes_no_delete_row() {
    let counts = |n: usize| Ok(BTreeMap::from([("CKO_PRIVATE_KEY".to_owned(), n)]));
    assert_eq!(delete_rows(true, counts(2), Ok(BTreeMap::new())).unwrap(), [("CKO_PRIVATE_KEY".into(), true, None)]);
    let left = delete_rows(true, counts(2), counts(1)).unwrap();
    assert_eq!(left, [("CKO_PRIVATE_KEY".into(), false, Some("C_DestroyObject leaves 1 of 2 behind".into()))]);
    assert_eq!(
        delete_rows(true, counts(2), Err("C_FindObjects: CKR_DEVICE_ERROR".into())).unwrap_err(),
        "C_FindObjects: CKR_DEVICE_ERROR"
    );
    assert!(delete_rows(true, Err("before".into()), Ok(BTreeMap::new())).is_err());
    // When objects were made but none were counted, the function returns an error instead of
    // staying silent. When nothing was made, it returns no row and no error.
    assert!(delete_rows(true, Ok(BTreeMap::new()), Ok(BTreeMap::new())).unwrap_err().contains("nothing found"));
    assert_eq!(delete_rows(false, Ok(BTreeMap::new()), Ok(BTreeMap::new())).unwrap(), []);
}

/// The default profile name spells a NUL-padded module version in the same way as the match key
/// does.
#[test]
fn the_default_name_cleans_the_version() {
    assert_eq!(default_name("softhsm", "2.7\0\0"), "softhsm/2.7");
}

/// The RSA operation probes run on the 2048-bit key, or on the next larger usable size when
/// the module refuses the 2048-bit key or that key is unusable. They never run twice and
/// never on a smaller key.
#[test]
fn rsa_operations_run_on_the_first_usable_key_from_2048() {
    let run = |made: &[(u32, bool)]| {
        let mut operated = None;
        for (bits, usable) in made {
            if operates_on(*bits, *usable, operated.is_some()) {
                operated = Some(*bits);
            }
        }
        operated
    };
    assert_eq!(run(&[(1024, true), (2048, true), (3072, true)]), Some(2048));
    assert_eq!(run(&[(1024, true), (3072, true), (4096, true)]), Some(3072), "2048 refused");
    assert_eq!(run(&[(2048, false), (3072, true)]), Some(3072), "2048 unusable");
    assert_eq!(run(&[(1024, true), (1536, true)]), None);
}

/// `--out` keeps an existing file's claims only when the file holds the profile that was just
/// probed. A file of another family is refused, another profile of the same family needs
/// `--name`, and the same profile keeps its `move.*` row.
#[test]
fn claims_are_kept_only_from_the_same_profile() {
    let file = |name: &str| {
        format!(
            "profile = \"{name}\"\nmode = \"observed\"\n[capabilities]\n\"move.secret-unwrap\" = {{ answer = \"no\" }}\n"
        )
    };
    let probed = || Profile::from_toml("profile = \"kryoptic/1.5\"\nmode = \"observed\"\n").unwrap();
    let keep = |existing: &str, renamed: bool| {
        let mut p = probed();
        keep_claims(&mut p, existing, "the file", true, renamed).map(|()| p)
    };
    for (existing, renamed, why) in
        [(file("softhsm/2.7"), true, "another module's"), (file("kryoptic/1.4"), false, "pass --name")]
    {
        let e = keep(&existing, renamed).unwrap_err();
        assert!(e.exit_code() == 17 && e.to_string().contains(why), "{e}");
    }
    for (existing, renamed) in [(file("kryoptic/1.5"), false), (file("kryoptic/1.4"), true)] {
        let p = keep(&existing, renamed).unwrap();
        assert_eq!(p.profile, "kryoptic/1.5");
        assert!(p.capabilities.keys().any(|c| c.to_string() == "move.secret-unwrap"), "{:?}", p.capabilities);
    }
}

/// An advertised mechanism gets an `unprobed` entry only when no operation probe tried it and
/// no row measured it: either one is enough. A mechanism whose signature the host verified
/// once is measured, also when it signed elsewhere where the host had no verifier.
#[test]
fn tried_or_measured_or_verified_once_is_no_untested_entry() {
    let mut ops = Ops::default();
    ops.record_signed(MechanismType::SHA256_RSA_PKCS, "RSA-2048", Ok(false));
    ops.record_signed(MechanismType::SHA256_RSA_PKCS, "RSA-3072", Ok(true));
    ops.record(MechanismType::ECDSA, "secp256r1", Ok(()));
    let mut out = Profile::new("t/1".into(), Mode::Observed);
    out.advertise = ["CKM_SHA256_RSA_PKCS", "CKM_ECDSA", "CKM_AES_GCM", "CKM_AES_CTR"].map(str::to_owned).into();
    let mut draft = Draft::new(out);
    draft.tried = Some(["CKM_SHA256_RSA_PKCS", "CKM_ECDSA"].map(str::to_owned).into());
    let crypt = Capability::Crypt { mechanism: "CKM_AES_GCM".into(), key_type: KeyKind::Aes, bytes: 32 };
    draft.yes(crypt, Checked::unverified(), None);
    assert_eq!(ops.finish(&mut draft), Vec::<String>::new());
    let p = draft.finish();
    let untested: Vec<(&str, Why)> = p.untested.mechanisms.iter().map(|(m, u)| (m.as_str(), u.why)).collect();
    assert_eq!(untested, [("CKM_AES_CTR", Why::Unprobed)]);
}
