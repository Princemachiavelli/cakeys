//! The test harness's own tests (crates/cli/tests/common): the dry-run check, the `YubiKey` latch,
//! the scrubbed environment, the opt-in variables, bounded runs, and the refusal check. They need
//! no token, module or environment. What the harness requires of every crate's test sources (one
//! skip helper, its helpers written once, opt-ins through `opted_in`, the fault-shim tests
//! untraced) is checks.source-lint's (`cargo xtask tidy`).

mod common;

use common::state::{Row, TokenView, refusal};
use common::test_skip::{HARDWARE, TPM};
use common::*;
use std::process::Output;

/// What the dry-run check holds: a real run keeps its dry run's promise when it has the same exit
/// code (a dry run that passed, 23, promises 0 or 22), when a device fails, or when it is refused
/// by a rule that the dry run named as deferred. A dry run that exits 0 promises nothing. It
/// never keeps the promise with another refusal, and the text that the run prints never decides. A run that wrote the lock and then failed exits 22, so the check
/// judges it by the exit code of its failed row and never treats the 22 as a success.
#[test]
fn the_dry_run_check_holds_a_run_to_its_dry_runs_exit_and_deferred_rules() {
    use common::xref::Dry;
    let row = |exit: u8, rule: Option<&str>, device: bool| Row {
        exit,
        rule: rule.map(str::to_owned),
        device,
        ..Row::passed("o", "s", "t", "failed")
    };
    let ready = Dry::new(23, vec!["import.unwraps".into()]);
    assert!(ready.kept_by(0, &[]) && ready.kept_by(22, &[]), "the same success");
    assert!(!ready.kept_by(23, &[]), "a run that exits as a dry run");
    let zero = Dry::new(0, vec![]);
    assert!(!zero.kept_by(0, &[]) && !zero.kept_by(22, &[]), "a dry run that exits 0");
    let compared = |exit| Dry::new(exit, vec![]).comparing();
    assert!(compared(18).kept_by(22, &[]) && compared(14).kept_by(22, &[]), "what `lock` records");
    assert!(!compared(18).kept_by(0, &[]) && !compared(10).kept_by(22, &[]), "a comparison, then another run");
    assert!(!Dry::new(14, vec![]).kept_by(22, &[]), "a plan refused, then done");
    assert!(!ready.kept_by(13, &[row(13, Some("locator-free"), false)]), "a rule it did not defer");
    assert!(ready.kept_by(13, &[row(13, Some("import.unwraps"), false)]), "a rule it deferred");
    assert!(ready.kept_by(16, &[row(16, None, true)]), "the device");
    assert!(!ready.kept_by(16, &[]), "a 16 without its row");
    assert!(!ready.kept_by(10, &[row(13, Some("import.unwraps"), false)]), "a row of another exit than the run's");
    let refused = Dry::new(17, vec![]);
    assert!(refused.kept_by(17, &[row(17, Some("placement"), false)]));
    assert!(!refused.kept_by(13, &[row(13, Some("locator-free"), false)]), "refused by one rule, then another");
    assert!(!refused.kept_by(0, &[]) && !refused.kept_by(22, &[]), "refused, then done");
    // A run that writes the lock for one pair and then fails another pair exits 22. The check
    // must judge it by the failed row's code and must not treat the 22 as a success.
    let wrote_then = |r: Row| [Row::passed("o", "s", "t", "created"), r];
    let partial = |dry: &Dry, failed: Row| dry.kept_by(22, &wrote_then(failed));
    assert!(
        partial(&Dry::new(13, vec![]), row(13, Some("locator-free"), false)),
        "the dry run refused with the same code and rule"
    );
    assert!(
        !partial(&ready, row(13, Some("locator-free"), false)),
        "a write, then a refusal by a rule the dry run did not defer"
    );
    assert!(
        partial(&ready, row(13, Some("import.unwraps"), false)),
        "a write, then a refusal by a rule the dry run deferred"
    );
    assert!(partial(&ready, row(16, None, true)), "a write, then a device failure");
    assert!(!partial(&refused, row(13, Some("locator-free"), false)), "refused by one rule, then another");
}

/// One failed `YubiKey` login stops every later login (the PIN has three tries). A run that reports
/// any `CKR_PIN_*` fails its test and sets the latch that turns the device off for the tests, and
/// the next test's turn refuses before it logs in. Because this test holds the turn, no `YubiKey`
/// test runs while it sets and clears the latch. No device is needed.
#[test]
fn a_failed_yubikey_login_stops_every_later_one() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let turn = YubikeyTurn::take();
    let ran = |stderr: &str| Output {
        status: std::process::ExitStatus::from_raw(16 << 8),
        stdout: vec![],
        stderr: stderr.into(),
    };
    // Other failures belong to the test alone, and they set no latch.
    assert!(
        catch_unwind(AssertUnwindSafe(|| turn.checked(ran("error: unavailable: C_Sign: CKR_DEVICE_ERROR")))).is_ok()
    );
    assert!(!yubikey_latch().exists());
    let failed = catch_unwind(AssertUnwindSafe(|| turn.checked(ran("error: unavailable: C_Login: CKR_PIN_INCORRECT"))));
    let latched = std::fs::read_to_string(yubikey_latch());
    let refused = catch_unwind(AssertUnwindSafe(|| turn.refuse_if_latched()));
    // Clear the latch before the checks, so that a failed check leaves no latch for the next test.
    // A latch that was never written fails the check below, and not this removal.
    let _ = std::fs::remove_file(yubikey_latch());
    assert!(failed.is_err(), "a failed login passed its test");
    assert_eq!(latched.ok().as_deref(), Some("CKR_PIN_INCORRECT\n"), "the failed login wrote no latch");
    assert!(refused.is_err(), "the next test would log in again");
    turn.refuse_if_latched();
}

/// No test gives a tool the developer's own keys.toml or lock. Under the per-test runner
/// (nix/test-tokens.sh, which sets `CAKEYS_TOKEN_TEMPLATE`), no test process has their variables,
/// and every run started by [`tool`] removes them again.
#[test]
fn no_test_run_sees_a_real_keys_toml_or_lock() {
    if std::env::var_os("CAKEYS_TOKEN_TEMPLATE").is_some() {
        for var in ["CAKEYS_CONFIG", "CAKEYS_LOCK"] {
            assert_eq!(std::env::var_os(var), None, "the per-test runner left {var} set");
        }
    }
    let c = tool(BIN);
    let removed: Vec<_> = c.get_envs().filter(|(_, v)| v.is_none()).map(|(k, _)| k.to_owned()).collect();
    for var in SCRUBBED {
        assert!(removed.iter().any(|k| k == var), "{var} reaches the tool");
    }
}

/// A hardware opt-in is all or none. When every variable is set, the suite runs. When none is set,
/// the suite skips. When only some are set, the suite fails and names what is missing. The require variable alone also fails, because a run that meant
/// to test the suite but lost its variables passed without running anything. A cross-reference test
/// whose missing reference is required also fails (`xref::Env::needs`, as `suite_var` does).
#[test]
fn a_half_set_opt_in_fails() {
    let env = |set: &'static [&'static str]| move |v: &str| set.contains(&v).then(|| format!("{v}-value"));
    let o = OptIn { vars: ["A", "B", "C"], require: "R" };
    assert_eq!(opt_in(o, &env(&["A", "B", "C"])), Ok(Some(["A-value", "B-value", "C-value"].map(String::from))));
    assert_eq!(opt_in(o, &env(&["A", "B", "C", "R"])), Ok(Some(["A-value", "B-value", "C-value"].map(String::from))));
    assert_eq!(opt_in(o, &env(&[])), Ok(None));
    assert_eq!(opt_in(o, &env(&["B"])), Err("A, C not set: the opt-in is A, B, C, all or none".into()));
    assert_eq!(opt_in(o, &env(&["R"])), Err("A, B, C not set: the opt-in is A, B, C, all or none; R is set".into()));
    // A cross-reference test that misses a reference skips only while nothing requires that
    // reference.
    let e = common::xref::Env::over("needs-required", vec![created_ref("softhsm", "unused.so".into())]);
    let set = |vars: &'static [&'static str]| move |v: &str| vars.contains(&v);
    let names = |r: Result<[&common::xref::Ref; 2], &'static str>| r.map(|[a, b]| [a.name, b.name]);
    assert_eq!(e.needs_in(["softhsm", "kryoptic"], &set(&[])).map(names), Ok(Err("kryoptic")));
    assert_eq!(e.needs_in(["softhsm", "kryoptic"], &set(&["CAKEYS_TEST_REQUIRE"])).map(names), Ok(Err("kryoptic")));
    assert_eq!(
        e.needs_in(["softhsm", "kryoptic-der"], &set(&["CAKEYS_KRYOPTIC_REQUIRE"])).map(names),
        Err("needs the references kryoptic-der (CAKEYS_KRYOPTIC_REQUIRE is set), required but not set up".into())
    );
    // A run that requires everything requires every software reference.
    assert_eq!(
        e.needs_in(["softhsm", "kryoptic"], &set(&[REQUIRE_ALL])).map(names),
        Err(format!(
            "needs the references kryoptic ({REQUIRE_ALL} is set, and CAKEYS_KRYOPTIC_REQUIRE is no hardware \
             suite's), required but not set up"
        ))
    );
    let e = common::xref::Env::over("needs-required", vec![e.refs[0].clone(), created_ref("kryoptic", "k.so".into())]);
    let found = e.needs_in(["kryoptic", "softhsm"], &set(&["CAKEYS_KRYOPTIC_REQUIRE"])).map(names);
    assert_eq!(found, Ok(Ok(["kryoptic", "softhsm"])));
}

/// A run that requires everything (`CAKEYS_REQUIRE_ALL`, which `test_env` sets for the check phase
/// and for scripts/local-tests.sh) lets a test skip only where it needs hardware or a cloud
/// account. The software TPM counts as hardware only in a build without it. When a suite's own
/// require variable is set, no skip is allowed, so a suite that the routing loses fails.
#[test]
fn a_run_that_requires_everything_lets_only_hardware_skip() {
    let set = |vars: &'static [&'static str]| move |v: &str| vars.contains(&v);
    let software = ["CAKEYS_TEST_REQUIRE", "CAKEYS_KRYOPTIC_REQUIRE", "CAKEYS_P11KIT_REQUIRE", "CAKEYS_FAULT_REQUIRE"];
    for require in software.iter().chain(&[REQUIRE_ALL]).chain(&TPM).chain(&HARDWARE) {
        for tpm in [true, false] {
            assert_eq!(required(require, tpm, &set(&[])), None, "{require}: nothing required");
            assert!(required(require, tpm, &|v| v == *require).is_some(), "{require} set, and it skipped");
        }
    }
    for require in software.iter().chain(&[REQUIRE_ALL]) {
        assert!(required(require, false, &set(&[REQUIRE_ALL])).is_some(), "{require} skipped under {REQUIRE_ALL}");
    }
    for require in TPM {
        assert!(required(require, true, &set(&[REQUIRE_ALL])).is_some(), "{require} skipped in a build with the TPM");
        assert_eq!(required(require, false, &set(&[REQUIRE_ALL])), None, "{require}: a build without the TPM");
    }
    for require in HARDWARE {
        assert_eq!(required(require, true, &set(&[REQUIRE_ALL])), None, "{require} is hardware");
    }
}

/// A run with a time limit reads its child's output while the child runs, so a child that writes
/// more than a pipe holds finishes, instead of blocking on its full pipe until the limit.
#[test]
fn a_bounded_run_reads_a_large_output_as_it_comes() {
    let mut big = std::process::Command::new("sh");
    big.args(["-c", "head -c 300000 /dev/zero; head -c 300000 /dev/zero >&2"]);
    let out = output_within(big, std::time::Duration::from_secs(20)).expect("the run outlasted its limit");
    assert!(out.status.success());
    assert_eq!((out.stdout.len(), out.stderr.len()), (300_000, 300_000));
    // A run that does outlast the limit is ended, and not waited for.
    let mut slow = std::process::Command::new("sleep");
    slow.arg("30");
    let started = std::time::Instant::now();
    assert!(output_within(slow, std::time::Duration::from_millis(200)).is_none());
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
}

/// Returns what a run that `rule` refused with `exit` prints: that exit code, and its one row.
fn refused_by(exit: u8, rule: &str) -> Output {
    use std::os::unix::process::ExitStatusExt as _;
    let row = Row { exit, rule: Some(rule.into()), ..Row::passed("o", "s", "ref", "failed") };
    let stdout = serde_json::to_vec(&[row]).unwrap();
    Output { status: std::process::ExitStatus::from_raw(i32::from(exit) << 8), stdout, stderr: vec![] }
}

/// The refusal check (`Workdir::refused`) fails a refusal that writes the lock. The refusal's exit code and its row's rule are right, so only the comparison
/// of the lock before and after can fail it. The same refusal without a change to the lock passes
/// first.
#[test]
#[should_panic(expected = "a refusal changed")]
fn a_refusal_that_changes_the_lock_is_caught() {
    let w = Workdir::new("refusal-changes-the-lock");
    let lock = w.dir.join("keys.lock");
    refusal(&[&lock], &[], "a refusal", || refused_by(13, "locator-free"), 13, "locator-free");
    let writes = || {
        std::fs::write(&lock, "version = 1\n\n[objects.k]\nclass = \"CKO_DATA\"\n").unwrap();
        refused_by(13, "locator-free")
    };
    refusal(&[&lock], &[], "a refusal", writes, 13, "locator-free");
}

/// The refusal check fails a refusal that changes the token. Here the token is a database file,
/// as kryoptic's token is (`state::objects`), so no module is needed. The same refusal without a
/// change to the token passes first.
#[test]
#[should_panic(expected = "a refusal changed token kmtest")]
fn a_refusal_that_changes_the_token_is_caught() {
    let w = Workdir::new("refusal-changes-the-token");
    let (lock, db) = (w.dir.join("keys.lock"), w.dir.join("token.sql"));
    std::fs::write(&db, "one object").unwrap();
    let token = || TokenView { name: "kmtest", module: "", label: "kmtest", env: &[], db: vec![db.clone()] };
    refusal(&[&lock], &[token()], "a refusal", || refused_by(14, "pinned-lost"), 14, "pinned-lost");
    let writes = || {
        std::fs::write(&db, "two objects").unwrap();
        refused_by(14, "pinned-lost")
    };
    refusal(&[&lock], &[token()], "a refusal", writes, 14, "pinned-lost");
}

/// The refusal check fails a refusal by another rule than the named one, even with the same exit
/// code. The rule decides, and not the exit code, which several rules share.
#[test]
#[should_panic(expected = "a refusal: the refused row")]
fn a_refusal_by_another_rule_is_caught() {
    let w = Workdir::new("refusal-by-another-rule");
    let lock = w.dir.join("keys.lock");
    refusal(&[&lock], &[], "a refusal", || refused_by(15, "capability"), 15, "capability");
    refusal(&[&lock], &[], "a refusal", || refused_by(15, "templates"), 15, "capability");
}
