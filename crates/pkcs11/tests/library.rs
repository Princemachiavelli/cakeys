//! One module that is named in two ways is one library. A token that names the module by its bare
//! file name (found by the loader's search) and a token that names it by path open at the same
//! time, and the second token shares the library that the first one initialized. A second
//! `C_Initialize` would be refused (`CKR_CRYPTOKI_ALREADY_INITIALIZED`). The test is skipped
//! without `CAKEYS_TEST_MODULE` ([`test_skip::skip`]).

#[path = "../../test-skip.rs"]
mod test_skip;

use cakeys_core::config::TokenCfg;
use cakeys_pkcs11::token::Access;
use cakeys_pkcs11::{ChainTime, Registry, Token};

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
