//! The cakeys core: `keys.toml` and `keys.lock`, the error kinds, and the content-addressed
//! identity (CA-IDs). This crate never accesses a token, and the backends build on it.

pub mod attrs;
pub mod chain;
pub mod check;
pub mod config;
pub mod der;
pub mod error;
pub mod files;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod hex;
pub mod id;
pub mod known;
pub mod migrate;
pub mod ops;
pub mod pem;
pub mod plaintext;
pub mod plan;
pub mod pop;
pub mod reconcile;
pub mod secret;
pub mod sig;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
// The only way in which a test skips, shared by every crate.
#[cfg(test)]
#[path = "../../test-skip.rs"]
mod test_skip;
pub mod types;

pub use check::{Check, Rule};
pub use error::{DRY_RUN_PASSED, EXIT_CODES, KmError, LOCK_PARTIAL, LOCK_WRITTEN, Msg, Reason, Result};
