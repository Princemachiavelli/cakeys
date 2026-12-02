//! The row that every per-object verb prints, one for each (spec, token) pair, whether the pair
//! passed or failed, and the typed fields that a verb adds to it: the realisation that `lock`
//! recorded or `create` made ([`Realisation`]), or the plan of a `create --dry-run` pair
//! ([`DryPlan`]).

use cakeys_core::reconcile::Resolved;
use cakeys_core::{Check, KmError, Rule};
use serde::{Deserialize, Serialize, Serializer};

/// The row of one pair, with the verb's own fields `X` after the row's fields. The process exit
/// code follows from the rows. It is 22 if the lock was written, even if a pair failed after the
/// write, and in that case the failed pair's row holds the failure's code. Otherwise, it is 0, the
/// code of the one failure, or 20 for several failures ([`refused`]).
///
/// A verb whose rows have no fields of their own uses [`NoFields`], the default. A verb whose
/// failed rows lack the fields that its passing rows hold uses an `Option`, which adds nothing to
/// the row when it is `None`. A reader that does not need the verb's fields reads any row as
/// `Outcome`, which ignores them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outcome<X = NoFields> {
    /// The object that the spec realises.
    pub object: String,
    /// The spec.
    pub spec: String,
    /// The token.
    pub token: String,
    /// What happened, in the verb's word (`created`, `verified`, `locked`, `compared`,
    /// `deleted`, `would-delete`, `absent`, and for a `create --dry-run` row `create`, `verify`,
    /// `skip`, `refuse`), or `failed`.
    pub outcome: String,
    /// The exit code with which the pair alone would end a run: 0, also when the pair recorded a
    /// write (the run's 22 says that the lock was written), or the code of its failure.
    pub exit: u8,
    /// The rule that refused the pair (`cakeys_core::Rule::name`), if a rule did. Otherwise, the
    /// check that refused the pair (`cakeys_core::Check::name`, a dotted name such as
    /// `identity.material`), if a check did. docs/CAKEYS.md lists both under "Rules and checks".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Whether the device caused the failure: the PKCS#11 return value means that the device, the
    /// token or the session failed ([`cakeys_pkcs11::token::device_failed_rv`]), which no dry run
    /// can predict.
    pub device: bool,
    /// The reason for the failure, as the run reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The rules that a dry run could not decide. The real run may differ from the dry run only
    /// in these rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred: Vec<DeferredRow>,
    /// The verb's own fields, next to these.
    #[serde(flatten)]
    pub more: X,
}

/// The fields of a row that has none of its verb's own (`delete`, and a failed row). As a row's
/// [`Outcome::more`], it adds nothing to the row and reads any row, ignoring its verb's fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoFields {}

/// A rule that a dry run deferred, in the dry run's row (`cakeys_pkcs11::ops::Deferred`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredRow {
    /// The rule's name.
    pub rule: String,
    /// The reason why only the real run can decide the rule.
    pub why: String,
}

/// The fields of the row of a pair that `lock` recorded or that `create` made: the realisation,
/// as `resolve` prints it, without its `object`, `spec` and `token`, which the row already holds.
/// The fields are in the order of a `serde_json::Map`, sorted by name at every depth, where
/// `resolve` prints them in the order of [`Resolved`].
#[derive(Debug)]
pub struct Realisation(pub Resolved);

impl Serialize for Realisation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        let serde_json::Value::Object(mut fields) = serde_json::to_value(&self.0).map_err(S::Error::custom)? else {
            return Err(S::Error::custom("a realisation serializes as an object"));
        };
        for own in ["object", "spec", "token"] {
            fields.remove(own);
        }
        fields.serialize(serializer)
    }
}

/// The fields of a `create --dry-run` row: what the run would do with the pair, why, and every
/// refusal that applies. The fields are declared in the order in which the row prints them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryPlan {
    /// What the run would do with the pair (`cakeys_pkcs11::ops::Action::name`): `create`,
    /// `verify`, `skip` or `refuse`.
    pub action: String,
    /// The reasons for the action (`cakeys_pkcs11::ops::Planned::reasons`).
    pub reasons: Vec<String>,
    /// Each refusal that applies to the pair, in order. The row's own `exit`, `rule` and `error`
    /// are the first refusal's, unless the pair's token failed.
    pub refusals: Vec<RefusalRow>,
}

/// A refusal in a [`DryPlan`] (`cakeys_pkcs11::ops::Refusal`). The fields are declared in the
/// order in which the row prints them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalRow {
    /// The refusal's message.
    pub error: String,
    /// The refusal's exit code.
    pub exit: u8,
    /// The rule that refuses (`cakeys_core::Rule::name`).
    pub rule: String,
}

impl Outcome {
    /// Returns the row of a pair (`object`, `spec`, `token`) that passed, with `outcome`.
    #[must_use]
    pub fn passed(object: &str, spec: &str, token: &str, outcome: &str) -> Outcome {
        Outcome {
            object: object.to_owned(),
            spec: spec.to_owned(),
            token: token.to_owned(),
            outcome: outcome.to_owned(),
            exit: 0,
            rule: None,
            device: false,
            error: None,
            deferred: Vec::new(),
            more: NoFields {},
        }
    }

    /// Returns the row of a pair (`object`, `spec`, `token`) that failed with `e`: its exit code,
    /// the rule that refused it, whether the device failed, and the message (with its causes).
    #[must_use]
    pub fn failed(object: &str, spec: &str, token: &str, e: &anyhow::Error) -> Outcome {
        let km = e.downcast_ref::<KmError>();
        Outcome {
            outcome: "failed".to_owned(),
            error: Some(format!("{e:#}")),
            ..Outcome::passed(object, spec, token, "failed").refused_by(km)
        }
    }
}

impl<X> Outcome<X> {
    /// Returns the same row with the exit code, the rule and the device flag of `e`. Without `e`,
    /// the exit code is 1, as `main` maps an error that is not a `KmError`.
    #[must_use]
    pub fn refused_by(self, e: Option<&KmError>) -> Outcome<X> {
        Outcome {
            exit: e.map_or(1, KmError::exit_code),
            rule: e.and_then(|e| e.rule().map(Rule::name).or_else(|| e.check().map(Check::name))).map(str::to_owned),
            device: e.and_then(KmError::rv).is_some_and(cakeys_pkcs11::token::device_failed_rv),
            ..self
        }
    }

    /// Returns the same row with the verb's own fields `more` in place of its fields.
    #[must_use]
    pub fn with<Y>(self, more: Y) -> Outcome<Y> {
        let Outcome { object, spec, token, outcome, exit, rule, device, error, deferred, more: _ } = self;
        Outcome { object, spec, token, outcome, exit, rule, device, error, deferred, more }
    }
}

/// Returns the error with which a run ends when `errors` refused its pairs: the error of the one
/// refusal, or `ObjectsFailed` (20) for several refusals. For several refusals, each one is first
/// printed on stderr after its exit code, as `check --token` lists its failures. `what` names the
/// refusals (`"pairs refused"`). Returns `None` when there are no refusals.
#[must_use]
pub fn refused(mut errors: Vec<KmError>, what: &str) -> Option<KmError> {
    match errors.len() {
        0 => None,
        1 => errors.pop(),
        n => {
            for e in &errors {
                eprintln!("exit {}: {e}", e.exit_code());
            }
            Some(KmError::ObjectsFailed(format!("{n} {what}, each listed above with its exit code").into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cakeys_core::config::{AttestationRecord, AttrValue, Binding, Immutables, Mode};
    use cakeys_core::{Check, Reason};
    use std::collections::BTreeMap;

    /// A refusal by a check names the check in its row's `rule`, as a refusal by a plan's rule
    /// names the rule (docs/CAKEYS.md, "Rules and checks"). A mismatch of the material is
    /// `identity.material`, and a failed proof is `pop.sign`. A refusal by a check that a plan's
    /// rule returns names the rule. A first use compared nothing, and a malformed input is not a
    /// refusal by a check, so neither names a rule or a check.
    #[test]
    fn a_refusal_row_names_its_check() {
        let rule = |e: KmError| Outcome::failed("o", "s", "t", &anyhow::Error::from(e)).rule;
        let mismatch = KmError::HashMismatch {
            what: "o".into(),
            expected: "sha256-a".into(),
            got: "sha256-b".into(),
            check: Check::IdentityMaterial,
        };
        assert_eq!(rule(mismatch).as_deref(), Some("identity.material"));
        let proof = || KmError::Conflict(Reason::check(Check::PopSign, "the signature does not verify"));
        assert_eq!(rule(proof()).as_deref(), Some("pop.sign"));
        assert_eq!(rule(proof().with_rule(Rule::Capability)).as_deref(), Some("capability"));
        assert_eq!(rule(KmError::FirstUse { what: "o".into(), got: "sha256-b".into() }), None);
        assert_eq!(rule(KmError::Conflict(Reason::malformed("no DER"))), None);
    }

    /// A failure's row contains its exit code, its rule and whether the device failed.
    #[test]
    fn a_failure_row_says_its_code_rule_and_device() {
        let refusal = KmError::Conflict(Reason::rule(Rule::LocatorFree, "taken"));
        let r = Outcome::failed("o", "s", "t", &anyhow::Error::from(refusal));
        assert_eq!(
            (r.exit, r.rule.as_deref(), r.device, r.outcome.as_str()),
            (13, Some("locator-free"), false, "failed")
        );
        let device = KmError::Unavailable("C_Sign".into()).with_rv(Some(0x30)); // CKR_DEVICE_ERROR
        assert!(Outcome::failed("o", "s", "t", &anyhow::Error::from(device)).device);
        let wrong_pin = KmError::Unavailable("C_Login".into()).with_rv(Some(0xa0)); // CKR_PIN_INCORRECT
        assert!(!Outcome::failed("o", "s", "t", &anyhow::Error::from(wrong_pin)).device);
    }

    fn resolved() -> Resolved {
        Resolved {
            object: "o".into(),
            spec: "s".into(),
            token: "t".into(),
            uri: "pkcs11:object=o".into(),
            mode: Mode::WrapRebind,
            public_only: false,
            spec_digest: "sha256-d".into(),
            ids: BTreeMap::from([("spki-sha256".into(), "sha256-a".into()), ("cert".into(), "sha256-b".into())]),
            binding: Some(Binding::PopSign),
            assurance: cakeys_core::plan::Assurance::Proof,
            policy: BTreeMap::from([
                ("CKA_SIGN".into(), AttrValue::Bool(true)),
                ("CKA_ALLOWED_MECHANISMS".into(), AttrValue::Mechanisms(vec!["CKM_ECDSA".into()])),
            ]),
            immutables: Immutables {
                local: Some(true),
                never_extractable: Some(true),
                always_sensitive: Some(false),
                key_gen_mechanism: Some("CKM_EC_KEY_PAIR_GEN".into()),
            },
            commitment_label: Some("lbl".into()),
            attestation: Some(AttestationRecord {
                kind: "yubico-piv".into(),
                root: "sha256-r".into(),
                id: "sha256-i".into(),
            }),
            public_key: None,
        }
    }

    /// A `lock` or `create` row holds the realisation's fields after the row's own, sorted by
    /// name at every depth, and names its object, spec and token once. A row read as `Outcome`
    /// keeps the row's own fields and ignores the realisation's.
    #[test]
    fn a_realisation_row_prints_its_fields_sorted_after_the_rows() {
        let row = Outcome::passed("o", "s", "t", "locked").with(Some(Realisation(resolved())));
        let text = serde_json::to_string(&row).unwrap();
        let want = concat!(
            r#"{"object":"o","spec":"s","token":"t","outcome":"locked","exit":0,"device":false,"#,
            r#""assurance":"proof","attestation":{"id":"sha256-i","kind":"yubico-piv","root":"sha256-r"},"#,
            r#""binding":"pop-sign","commitmentLabel":"lbl","ids":{"cert":"sha256-b","spki-sha256":"sha256-a"},"#,
            r#""immutables":{"CKA_ALWAYS_SENSITIVE":false,"CKA_KEY_GEN_MECHANISM":"CKM_EC_KEY_PAIR_GEN","#,
            r#""CKA_LOCAL":true,"CKA_NEVER_EXTRACTABLE":true},"mode":"wrap-rebind","#,
            r#""policy":{"CKA_ALLOWED_MECHANISMS":["CKM_ECDSA"],"CKA_SIGN":true},"publicOnly":false,"#,
            r#""specDigest":"sha256-d","uri":"pkcs11:object=o"}"#,
        );
        assert_eq!(text, want);
        assert_eq!(serde_json::from_str::<Outcome>(&text).unwrap(), Outcome::passed("o", "s", "t", "locked"));
        let failed = Outcome::passed("o", "s", "t", "failed").refused_by(None).with(None::<Realisation>);
        let want = r#"{"object":"o","spec":"s","token":"t","outcome":"failed","exit":1,"device":false}"#;
        assert_eq!(serde_json::to_string(&failed).unwrap(), want);
    }

    /// A `create --dry-run` row holds its plan's `action`, `reasons` and `refusals` after the
    /// row's own fields, and it reads back as the same row.
    #[test]
    fn a_dry_plan_row_round_trips() {
        let refusal = KmError::Conflict(Reason::rule(Rule::LocatorFree, "taken"));
        let row = Outcome {
            error: Some("taken".into()),
            deferred: vec![DeferredRow { rule: "templates".into(), why: "only the run".into() }],
            ..Outcome::passed("o", "s", "t", "refuse").refused_by(Some(&refusal))
        }
        .with(DryPlan {
            action: "refuse".into(),
            reasons: vec!["r1".into(), "r2".into()],
            refusals: vec![RefusalRow { error: "taken".into(), exit: 13, rule: "locator-free".into() }],
        });
        let text = serde_json::to_string(&row).unwrap();
        let want = concat!(
            r#"{"object":"o","spec":"s","token":"t","outcome":"refuse","exit":13,"rule":"locator-free","#,
            r#""device":false,"error":"taken","deferred":[{"rule":"templates","why":"only the run"}],"#,
            r#""action":"refuse","reasons":["r1","r2"],"refusals":[{"error":"taken","exit":13,"rule":"locator-free"}]}"#,
        );
        assert_eq!(text, want);
        assert_eq!(serde_json::from_str::<Outcome<DryPlan>>(&text).unwrap(), row);
        let plain = Outcome::passed("o", "s", "t", "deleted");
        assert_eq!(serde_json::from_str::<Outcome>(&serde_json::to_string(&plain).unwrap()).unwrap(), plain);
    }

    /// One refusal ends a run with its own exit code, and several refusals end it with 20.
    #[test]
    fn a_run_ends_with_the_one_refusal_or_20() {
        assert!(refused(Vec::new(), "pairs refused").is_none());
        let taken = || KmError::Conflict(Reason::rule(Rule::LocatorFree, "taken"));
        let one = refused(vec![taken()], "pairs refused").unwrap();
        assert_eq!(one.exit_code(), 13);
        let two = vec![taken(), KmError::Unsupported("no".into())];
        let several = refused(two, "pairs refused").unwrap();
        assert!(several.exit_code() == 20 && several.to_string().contains("2 pairs refused"), "{several}");
    }
}
