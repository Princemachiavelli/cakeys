//! Tests of what `cakeys` decides from keys.toml and the lock alone, without opening a token, so
//! these tests run everywhere: the `--module` overrides that every tool parses, the stdout of
//! `validate`, and the lines of `gc`.

mod common;
#[path = "object_matrix/properties.rs"]
mod object_matrix_properties;

use common::*;
use std::fmt::Write as _;
use std::process::Output;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// A row of `validate --json`: a pair and its identity mode.
#[derive(serde::Deserialize)]
struct Planned {
    spec: String,
    token: String,
    mode: cakeys_core::config::Mode,
}

fn stdout_lines(o: &Output) -> Vec<String> {
    String::from_utf8_lossy(&o.stdout).lines().map(str::to_owned).collect()
}

/// `--module TOKEN=PATH` (cli-common `module_overrides`): each malformed or misdirected override
/// is invalid (exit 17). It is refused before any token opens, and the message says why: a
/// missing `=`, an empty half, a token that keys.toml does not name (a typo would leave
/// keys.toml's module in place), or a token given twice.
#[test]
fn an_override_that_cannot_apply_is_invalid() {
    let w = Workdir::new("module-override-invalid");
    w.write_config("[tokens.ref]\ntokenLabel = \"ref\"\nmodule = \"/nonexistent/libref.so\"\n");
    let mut said = String::new();
    for args in [&["ref"][..], &["=/lib/x.so"], &["ref="], &["rfe=/lib/x.so"], &["ref=/lib/one.so", "ref=/lib/two.so"]]
    {
        let mut cmd: Vec<&str> = args.iter().flat_map(|a| ["--module", a]).collect();
        cmd.push("validate");
        let o = w.run(&cmd);
        assert_eq!(code(&o), 17, "{args:?}: {}", stderr(&o));
        let _ = write!(said, "{args:?}: {}", stderr(&o));
    }
    assert_said!(said, @r#"
    ["ref"]: error: invalid: --module "ref": expects TOKEN=PATH
    ["=/lib/x.so"]: error: invalid: --module "=/lib/x.so": expects TOKEN=PATH, neither of them empty
    ["ref="]: error: invalid: --module "ref=": expects TOKEN=PATH, neither of them empty
    ["rfe=/lib/x.so"]: error: invalid: --module "rfe=/lib/x.so": keys.toml names no token 'rfe'
    ["ref=/lib/one.so", "ref=/lib/two.so"]: error: invalid: --module "ref=/lib/two.so": the token 'ref' is given a module twice
    "#);
}

/// A `validate` run that passes prints one `<spec> on <token>: mode <mode>` line per pair on
/// stdout, or, with `--json`, one `{spec, token, mode}` object per pair. A run that the gate
/// refuses (15) prints nothing on stdout, because stdout holds only a result.
#[test]
fn validate_prints_the_modes_only_when_it_passes() {
    let run = |config: &str| Run::new(BIN, std::path::Path::new(&format!("{FIXTURES}/{config}"))).output(&["validate"]);
    let passed = run("keys.toml");
    assert_eq!(code(&passed), 0, "{}", stderr(&passed));
    let lines = stdout_lines(&passed);
    assert_said!(lines.join("\n"), @"
    shared-nosign on softhsm: mode wrap-rebind
    shared-sign on softhsm: mode commitment
    signing-cert on softhsm: mode direct
    signing-soft on softhsm: mode direct
    ");
    let json = Run::new(BIN, std::path::Path::new(&format!("{FIXTURES}/keys.toml"))).output(&["--json", "validate"]);
    assert_eq!(code(&json), 0, "{}", stderr(&json));
    let rows: Vec<Planned> = serde_json::from_slice(&json.stdout).unwrap();
    let as_lines: Vec<String> = rows.iter().map(|r| format!("{} on {}: mode {}", r.spec, r.token, r.mode)).collect();
    assert_eq!(as_lines, lines);
    // Several refusals exit 20, and each one is listed with its own code (the exit is the one
    // refusal's code, or 20 for several).
    let refused = run("gate.toml");
    assert_eq!(code(&refused), 20, "{}", stderr(&refused));
    assert_said!(stderr(&refused), @"
    note: validate: 'p256' (spec 'p256-kry') on token 'unknown': token 'unknown': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: templates, capability)
    note: validate: token 'fwd' (keys.toml's provider): module profile softhsm/2.7 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    note: validate: token 'kry' (keys.toml's provider): module profile kryoptic/1.5.5 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    exit 15: unsupported: 'aes' (spec 'aes-kw') on token 'fwd': token 'fwd' cannot do what mode 'commitment' needs (CKM_AES_KEY_WRAP: no — p11-kit/0.26: the RPC does not marshal these mechanisms [run])
    exit 15: unsupported: 'aes' (spec 'aes-kw') on token 'fwd': token 'fwd' computes none of its commitments (kw: no — p11-kit/0.26: the RPC does not marshal these mechanisms [run])
    exit 15: unsupported: 'k1' (spec 'k1-kry') on token 'kry': token 'kry' cannot generate it: no — kryoptic/1.5.5: generation refused: CKR_CURVE_NOT_SUPPORTED
    error: objects failed: 3 refusals by the static gate, each listed above with its exit code
    ");
    assert_eq!(stdout_lines(&refused), Vec::<String>::new());
}

/// `gc` prints the stale entries on stdout (as an array with `--json`). It reports what it did
/// through the run's notes, as every writing verb does: it removes the entries, saves the lock with
/// the same `updated <lock>` line, and exits 22. `--dry-run` only prints the entries and leaves
/// the lock as it was.
#[test]
fn gc_says_what_it_did_through_the_notes() {
    let w = Workdir::new("gc-notes");
    let lock = w.dir.join("keys.lock");
    std::fs::copy(format!("{FIXTURES}/keys.lock"), &lock).unwrap();
    w.write_config("");
    let before = std::fs::read(&lock).unwrap();
    let looked = w.run(&["gc", "--dry-run"]);
    assert_eq!(code(&looked), 23, "{}", stderr(&looked));
    let stale = stdout_lines(&looked);
    assert!(stale.iter().any(|l| l == "objects.signing"), "{stale:?}");
    assert_eq!(std::fs::read(&lock).unwrap(), before, "gc --dry-run changed the lock");
    let json = w.run(&["--json", "gc", "--dry-run"]);
    assert_eq!(serde_json::from_slice::<Vec<String>>(&json.stdout).unwrap(), stale);
    let applied = w.run(&["gc"]);
    assert_eq!(code(&applied), 22, "{}", stderr(&applied));
    assert_eq!(stdout_lines(&applied), stale);
    let updated = format!("updated {}", lock.display());
    assert!(stderr(&applied).lines().any(|l| l == updated), "{}", stderr(&applied));
    let left = w.lock();
    let empty = |k: &str| left.get(k).is_none_or(|t| t.as_table().is_some_and(toml::Table::is_empty));
    assert!(empty("objects") && empty("realisations") && empty("observations"), "{left:?}");
    let collected = std::fs::read(&lock).unwrap();
    let again = w.run(&["gc"]);
    assert_eq!(code(&again), 0, "{}", stderr(&again));
    assert_eq!(stdout_lines(&again), Vec::<String>::new());
    assert_eq!(std::fs::read(&lock).unwrap(), collected, "a gc with nothing to collect changed the lock");
}

/// `--lock` is global: it may follow the verb, as a program that fixes the verb (nix/tools.nix)
/// passes it, and it is read there: a lock that does not exist is refused with its own path.
#[test]
fn the_lock_option_follows_the_verb() {
    let w = Workdir::new("lock-after-verb");
    w.write_config("[tokens.ref]\ntokenLabel = \"ref\"\nmodule = \"/nonexistent/libref.so\"\n");
    let other = w.dir.join("other.lock");
    let o = w.run(&["gc", "--lock", other.to_str().unwrap()]);
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("no lock at {}", other.display())), "{}", stderr(&o));
}

/// `delete --if-match` names one expected CA-ID, so passing it with more than one object is
/// refused statically (exit 17) before any token opens.
#[test]
fn delete_if_match_refuses_multiple_objects() {
    let w = Workdir::new("delete-if-match-multi");
    w.write_config(
        "[tokens.ref]\ntokenLabel = \"ref\"\nmodule = \"/nonexistent/libref.so\"\n\n\
         [objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\
         [objects.b]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.a]\nobject = \"a\"\nattributes = { CKA_SIGN = true }\n\
         tokens.ref = { locator = { CKA_LABEL = \"a\" }, origin = \"create\" }\n\
         [specs.b]\nobject = \"b\"\nattributes = { CKA_SIGN = true }\n\
         tokens.ref = { locator = { CKA_LABEL = \"b\" }, origin = \"create\" }\n",
    );
    let o = w.run(&["delete", "a", "b", "--if-match", "sha256-AAAA"]);
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    assert_said!(stderr(&o), @"error: invalid: --if-match is one object's identity: name one object, or leave it out to expect each one's locked identity");
}

/// Every committed object-matrix table keeps the properties (`object_matrix/properties.rs`). This
/// test needs no token, so it runs once offline across every committed table instead of repeating
/// inside each reference-token binary.
#[test]
fn every_committed_table_keeps_the_properties() {
    let tables = object_matrix_properties::committed();
    assert!(tables.len() >= 3, "{:?}", tables.iter().map(|(n, _)| n).collect::<Vec<_>>());
    for (name, table) in tables {
        let broken = object_matrix_properties::violations(&table);
        assert!(broken.is_empty(), "spec-coverage/objects/{name}:\n{}", broken.join("\n"));
    }
}
