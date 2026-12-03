//! `CAKEYS_PROFILE_DIR` names the installed profiles (docs/CAPROBE.md). The variable is read
//! when a set is activated, and the active set is global to the process, so this test runs itself
//! again with the variable set.

const CHILD: &str = "CAKEYS_PROFILE_DIR_TEST_CHILD";

/// A `CAKEYS_PROFILE_DIR` that names no directory is an error. It is not skipped as a missing
/// `share/cakeys/profiles` beside the binary is, because a set without the installed profiles
/// would answer for modules that it does not know.
#[test]
fn a_profile_dir_that_is_missing_is_an_error() {
    if std::env::var_os(CHILD).is_none() {
        let missing = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cakeys-profile-dir-missing-{}", std::process::id()));
        let o = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["a_profile_dir_that_is_missing_is_an_error", "--exact", "--nocapture"])
            .env(CHILD, "1")
            .env("CAKEYS_PROFILE_DIR", &missing)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{said}");
        return;
    }
    let dir = std::env::var_os("CAKEYS_PROFILE_DIR").unwrap();
    let e = cakeys_profile::Set::activate(&[]).err().unwrap();
    assert!(e.starts_with(&*dir.to_string_lossy()), "{e}");
}
