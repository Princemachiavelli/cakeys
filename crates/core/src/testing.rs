//! Helpers for the tests of every crate. They assert which check a refusal names.

use crate::{Check, KmError};

/// The value from which [`assert_fires`] reads the refusal: an error, or a result that should be
/// an error.
pub trait Refused {
    /// Returns the error, or the value that was returned instead of an error.
    ///
    /// # Errors
    ///
    /// Returns the `Debug` text of a value that is not an error.
    fn refusal(&self) -> Result<&KmError, String>;
}

impl Refused for KmError {
    fn refusal(&self) -> Result<&KmError, String> {
        Ok(self)
    }
}

impl<T: std::fmt::Debug> Refused for crate::Result<T> {
    fn refusal(&self) -> Result<&KmError, String> {
        match self {
            Ok(v) => Err(format!("{v:?}")),
            Err(e) => Ok(e),
        }
    }
}

/// Asserts that `result` is a refusal by `check`: an error whose [`KmError::check`] is `check`.
/// The fault tables' lint (checks.source-lint, `cargo xtask tidy`) accepts a unit test as the test
/// that fires a check when the test's body calls this function with that check.
///
/// # Panics
///
/// Panics when `result` is not an error, or when it is an error that names a different check or
/// no check.
#[track_caller]
pub fn assert_fires(result: &impl Refused, check: Check) {
    match result.refusal() {
        Ok(e) => assert_eq!(e.check(), Some(check), "the refusal names another check: {e}"),
        Err(passed) => panic!("no refusal by {check}: the call returned {passed}"),
    }
}

/// Loads the keys.toml `text` as a run loads a file named `keys.toml` in which no `$NAME`
/// reference resolves ([`parse_config_with`](crate::config::parse_config_with)).
///
/// # Errors
///
/// Returns every error of the load.
pub fn load_config(text: &str) -> crate::Result<crate::config::Config> {
    crate::config::parse_config_with(text, std::path::Path::new("keys.toml"), &|_| None)
}

/// Works as [`load_config`], for a test whose keys.toml must load.
///
/// # Panics
///
/// Panics when the load refuses `text`. The message is the load's error, which shows the line
/// that it refuses, never the whole text: a test's keys.toml can hold PINs and certificates.
#[must_use]
#[track_caller]
pub fn config(text: &str) -> crate::config::Config {
    load_config(text).unwrap_or_else(|e| panic!("keys.toml does not load: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reason;

    /// A refusal by the check passes.
    #[test]
    fn a_refusal_by_the_check_passes() {
        assert_fires(&KmError::Conflict(Reason::check(Check::ObjectType, "o")), Check::ObjectType);
    }

    /// A call that succeeds is no refusal.
    #[test]
    #[should_panic(expected = "the call returned ()")]
    fn a_call_that_succeeds_fails_the_assertion() {
        assert_fires(&Ok::<(), KmError>(()), Check::ObjectType);
    }

    /// A refusal by another check is not the check's.
    #[test]
    #[should_panic(expected = "the refusal names another check")]
    fn another_checks_refusal_fails_the_assertion() {
        assert_fires(&KmError::Conflict(Reason::check(Check::LockSpec, "o")), Check::ObjectType);
    }
}
