//! The libraries behind the tokens of one process.
//!
//! One module that is named in two ways is one library. A token that names the module by its bare
//! file name (found by the loader's search) and a token that names it by path open at the same
//! time, and the second token shares the library that the first one initialized. A second
//! `C_Initialize` would be refused (`CKR_CRYPTOKI_ALREADY_INITIALIZED`).
//!
//! One module at two locations (`moduleEnvironment`) is two libraries, which are open at the same
//! time. The tests are skipped without `CAKEYS_TEST_MODULE` or `CAKEYS_KRYOPTIC_MODULE`
//! ([`test_skip::skip`]).

#[path = "../../test-skip.rs"]
mod test_skip;

use cakeys_core::config::TokenCfg;
use cakeys_pkcs11::token::Access;
use cakeys_pkcs11::{ChainTime, Registry, Token};
use cryptoki::object::{Attribute, ObjectClass};
use std::path::{Path, PathBuf};

/// The environment variable that marks the second run of this test, which the test starts
/// itself with the loader's search path. It names the file that the second run writes when its
/// two tokens are open, so that a run that matched no test and exited 0 does not pass.
const CHILD: &str = "CAKEYS_LIBRARY_CHILD";

fn token(module: &str, pin: &std::path::Path) -> TokenCfg {
    toml::from_str(&format!("module = \"{module}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\n", pin.display()))
        .unwrap()
}

#[test]
fn a_bare_name_and_a_path_share_one_library() {
    let Ok(module) = std::env::var("CAKEYS_TEST_MODULE") else {
        // As in every token suite, the test is required when the run says so.
        test_skip::skip("library", "CAKEYS_TEST_REQUIRE", "CAKEYS_TEST_MODULE is not set");
        return;
    };
    let path = std::path::Path::new(&module);
    let (dir, name) = (path.parent().unwrap(), path.file_name().unwrap().to_str().unwrap());
    let Some(opened) = std::env::var_os(CHILD) else {
        // The loader reads its search path when the process starts, so this test runs itself
        // again with that search path.
        let opened = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cakeys-pkcs11-library-opened-{}", std::process::id()));
        let _ = std::fs::remove_file(&opened);
        let o = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["a_bare_name_and_a_path_share_one_library", "--exact", "--nocapture"])
            .env(CHILD, &opened)
            .env("LD_LIBRARY_PATH", dir)
            // The macOS loader searches its own variable.
            .env("DYLD_LIBRARY_PATH", dir)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{said}");
        assert!(opened.exists(), "the second run did not open both tokens: {said}");
        return;
    };
    cakeys_profile::Set::activate_embedded().unwrap();
    let pin = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cakeys-pkcs11-library-pin");
    std::fs::write(&pin, "1234\n").unwrap();
    let registry = Registry::new();
    let bare = Token::open("bare", &token(name, &pin), None, &registry, Access::Read, ChainTime::Unchecked).unwrap();
    let pathed = Token::open("pathed", &token(&module, &pin), None, &registry, Access::Read, ChainTime::Unchecked)
        .unwrap_or_else(|e| panic!("the module by path, beside it by bare name: {e}"));
    drop((bare, pathed));
    std::fs::write(opened, "").unwrap();
}

/// Returns a new directory for the test `name`.
fn new_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cakeys-pkcs11-library-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Opens the token `kmtest` of `module` at the location that `var` = `value` names, or at the
/// process's own location when `value` is `None`.
fn at(module: &str, dir: &Path, var: &str, value: Option<&Path>) -> Token {
    let pin = dir.join("pin");
    std::fs::write(&pin, "1234\n").unwrap();
    let mut cfg = token(module, &pin);
    cfg.module_environment.extend(value.map(|v| (var.to_owned(), v.to_str().unwrap().to_owned())));
    Token::open("t", &cfg, None, &Registry::new(), Access::Write, ChainTime::Unchecked)
        .unwrap_or_else(|e| panic!("{module} at {value:?}: {e}"))
}

/// Puts a data object labelled `label` on `tok`.
fn put(tok: &Token, label: &str) {
    let object = [Attribute::Class(ObjectClass::DATA), Attribute::Token(true), Attribute::Label(label.into())];
    tok.raw().create_object(&object).unwrap();
}

/// Returns which of `labels` name an object on `tok`.
fn held<'a>(tok: &Token, labels: &[&'a str]) -> Vec<&'a str> {
    let found = |label: &&&str| !tok.raw().find_objects(&[Attribute::Label((**label).into())]).unwrap().is_empty();
    labels.iter().filter(found).copied().collect()
}

/// Opens `module` at its own location (what `var` is now) and at two others, which are copies of
/// the same token, so the label and the serial tell none of them apart. Each token keeps its own
/// objects while the others are open, and when it is opened again.
fn three_locations(module: &str, dir: &Path, var: &str, others: [&Path; 2]) {
    let before = std::env::var_os(var);
    let all = ["own", "one", "two"];
    let own = at(module, dir, var, None);
    let one = at(module, dir, var, Some(others[0]));
    let two = at(module, dir, var, Some(others[1]));
    assert_eq!(std::env::var_os(var), before, "the process's own variable is restored");
    for (tok, label) in [(&own, "own"), (&one, "one"), (&two, "two")] {
        put(tok, label);
    }
    for (tok, label) in [(&own, "own"), (&one, "one"), (&two, "two")] {
        assert_eq!(held(tok, &all), [label], "{module}");
        // The lock records the module's own file and hash, not those of a private copy.
        assert_eq!((&tok.module.path, &tok.module.hash), (&own.module.path, &own.module.hash));
        assert!(tok.module.hash.is_some());
    }
    // A second token at a location shares that location's library.
    assert_eq!(held(&at(module, dir, var, Some(others[0])), &all), ["one"]);
    drop((own, one));
    assert_eq!(held(&two, &all), ["two"], "the others are finalized, and this one is not");
    assert_eq!(held(&at(module, dir, var, Some(others[0])), &all), ["one"], "opened again");
    assert_eq!(held(&at(module, dir, var, None), &all), ["own"], "opened again");
}

#[test]
fn one_softhsm_module_serves_tokens_at_several_locations() {
    let Ok(module) = std::env::var("CAKEYS_TEST_MODULE") else {
        test_skip::skip("library", "CAKEYS_TEST_REQUIRE", "CAKEYS_TEST_MODULE is not set");
        return;
    };
    cakeys_profile::Set::activate_embedded().unwrap();
    let dir = new_dir("softhsm");
    let conf = std::fs::read_to_string(std::env::var_os("SOFTHSM2_CONF").unwrap()).unwrap();
    let tokens = conf.lines().find_map(|l| l.strip_prefix("directories.tokendir = ")).unwrap();
    let other = |name: &str| {
        let (copy, file) = (dir.join(name), dir.join(format!("{name}.conf")));
        for token in std::fs::read_dir(tokens).unwrap() {
            let token = token.unwrap();
            let to = copy.join(token.file_name());
            std::fs::create_dir_all(&to).unwrap();
            for part in std::fs::read_dir(token.path()).unwrap() {
                let part = part.unwrap();
                std::fs::copy(part.path(), to.join(part.file_name())).unwrap();
            }
        }
        std::fs::write(&file, conf.replace(tokens, copy.to_str().unwrap())).unwrap();
        file
    };
    three_locations(&module, &dir, "SOFTHSM2_CONF", [&other("one"), &other("two")]);
}

#[test]
fn one_kryoptic_module_serves_tokens_at_several_locations() {
    let Ok(module) = std::env::var("CAKEYS_KRYOPTIC_MODULE") else {
        test_skip::skip("library", "CAKEYS_KRYOPTIC_REQUIRE", "CAKEYS_KRYOPTIC_MODULE is not set");
        return;
    };
    cakeys_profile::Set::activate_embedded().unwrap();
    let dir = new_dir("kryoptic");
    let conf = std::fs::read_to_string(std::env::var_os("KRYOPTIC_CONF").unwrap()).unwrap();
    let database = conf.lines().find_map(|l| l.strip_prefix("dbargs = \"")?.strip_suffix('"')).unwrap();
    let other = |name: &str| {
        let (copy, file) = (dir.join(format!("{name}.sql")), dir.join(format!("{name}.conf")));
        std::fs::copy(database, &copy).unwrap();
        std::fs::write(&file, conf.replace(database, copy.to_str().unwrap())).unwrap();
        file
    };
    three_locations(&module, &dir, "KRYOPTIC_CONF", [&other("one"), &other("two")]);
}
