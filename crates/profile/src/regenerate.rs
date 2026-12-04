//! The writing of a regenerated profile by caprobe (`probe --out`, `regenerate`). A profile is a
//! golden file: a file that a build regenerates and compares with the committed copy
//! (docs/DEVELOPMENT.md, "Golden files"). The code under test writes it, so a regeneration that
//! replaces the committed file would change the expected result together with the code. caprobe
//! therefore writes through [`write`](fn@write). It writes a file that does not exist yet. It
//! replaces an existing file only when the regeneration is accepted (`caprobe probe --accept`).
//! Otherwise it writes the text next to the file, as `<file>.new`, so that a person can review the
//! changed rows before accepting the file. The tests that regenerate a golden file compare it
//! with expect-test instead, which rewrites it only under `UPDATE_EXPECT=1`.

use std::path::{Path, PathBuf};

/// What [`write`](fn@write) did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Written {
    /// The file already held the text: nothing was written.
    Unchanged(PathBuf),
    /// The file did not exist, and it was created.
    Created(PathBuf),
    /// The regeneration was accepted, and the file now holds the text.
    Replaced(PathBuf),
    /// The regeneration was not accepted. The file is unchanged, and the text was written next to
    /// it, at this path.
    Pending(PathBuf),
}

impl Written {
    /// Whether the file now holds the text.
    #[must_use]
    pub fn holds(&self) -> bool {
        !matches!(self, Written::Pending(_))
    }
}

impl std::fmt::Display for Written {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Written::Unchanged(p) => write!(f, "{} is unchanged", p.display()),
            Written::Created(p) => write!(f, "wrote {}", p.display()),
            Written::Replaced(p) => write!(f, "replaced {} (accepted)", p.display()),
            Written::Pending(p) => write!(
                f,
                "wrote {}, beside the file it would replace: review what moved (`diff` the two), then \
                 regenerate with --accept",
                p.display()
            ),
        }
    }
}

/// Returns the path at which a regeneration of `path` is kept until it is accepted:
/// `<path>.new`.
#[must_use]
pub fn pending(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    path.with_file_name(name)
}

/// Writes `text` as the regeneration of `path` with [`std::fs::write`]. [`write_with`] describes
/// the rules.
///
/// # Errors
///
/// Returns the IO error from reading `path`, or from writing or removing a file.
pub fn write(path: &Path, text: &str, accept: bool) -> std::io::Result<Written> {
    write_with(path, text, accept, |p, t| std::fs::write(p, t))
}

/// Writes `text` as the regeneration of `path`, through `put`. It writes into `path` when the
/// file does not exist or when `accept` is true. Otherwise, it writes into [`pending`]`(path)`,
/// so it never writes over a file that holds other text unless the regeneration is accepted. A
/// file that already holds `text` is left as it is. Once the file holds the text, a `.new` file
/// that an earlier run left next to it is stale, and this function removes it.
///
/// # Errors
///
/// Returns the error from reading `path` (except when the file does not exist), the error of
/// `put`, or the error from removing the stale `.new` file.
pub fn write_with<E: From<std::io::Error>>(
    path: &Path,
    text: &str,
    accept: bool,
    put: impl FnOnce(&Path, &str) -> Result<(), E>,
) -> Result<Written, E> {
    let now = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let written = match now {
        Some(bytes) if bytes == text.as_bytes() => Written::Unchanged(path.to_owned()),
        Some(_) if !accept => {
            let new = pending(path);
            put(&new, text)?;
            return Ok(Written::Pending(new));
        }
        Some(_) => {
            put(path, text)?;
            Written::Replaced(path.to_owned())
        }
        None => {
            put(path, text)?;
            Written::Created(path.to_owned())
        }
    };
    match std::fs::remove_file(pending(path)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(written),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This tests the rule that every writer of a golden file follows. A regeneration replaces the
    /// committed file only when it is accepted. Otherwise, it writes the text next to the file.
    #[test]
    fn regenerate_never_overwrites_without_accept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("golden.toml");
        let new = dir.path().join("golden.toml.new");
        let read = |p: &Path| std::fs::read_to_string(p).ok();
        // `holds` says whether the file now holds the text.
        let holds = |w: Written, text: &str| {
            assert_eq!(w.holds(), read(&file).as_deref() == Some(text), "{w:?}");
            w
        };
        // No file exists, so nothing is overwritten, and the file is written.
        assert_eq!(holds(write(&file, "one\n", false).unwrap(), "one\n"), Written::Created(file.clone()));
        assert_eq!(read(&file).as_deref(), Some("one\n"));
        // Different text that is not accepted: the file stays as it was, and the regeneration is
        // written next to it.
        assert_eq!(holds(write(&file, "two\n", false).unwrap(), "two\n"), Written::Pending(new.clone()));
        assert_eq!(read(&file).as_deref(), Some("one\n"));
        assert_eq!(read(&new).as_deref(), Some("two\n"));
        // The same text: nothing is written, and the pending `.new` file is stale, so it is
        // removed.
        assert_eq!(holds(write(&file, "one\n", false).unwrap(), "one\n"), Written::Unchanged(file.clone()));
        assert_eq!(read(&new), None);
        // Accepted: the file is replaced, and no `.new` file remains next to it.
        write(&file, "two\n", false).unwrap();
        assert_eq!(holds(write(&file, "two\n", true).unwrap(), "two\n"), Written::Replaced(file.clone()));
        assert_eq!(read(&file).as_deref(), Some("two\n"));
        assert_eq!(read(&new), None);
        assert!(Written::Pending(new.clone()).to_string().contains("--accept"));
    }

    /// A file that cannot be read is not treated as an absent file, because an absent file would
    /// be written over.
    #[test]
    fn an_unreadable_file_is_not_absent() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("golden.toml");
        std::fs::create_dir(&file).unwrap();
        assert!(write(&file, "one\n", false).is_err());
        // Nothing is written in its place.
        let mut put = false;
        let written = write_with(&file, "one\n", true, |_, _| {
            put = true;
            Ok::<_, std::io::Error>(())
        });
        assert!(written.is_err() && !put, "{written:?}");
    }

    /// A stale `.new` file that cannot be removed once the file holds the text is an error,
    /// because a reader would take it for a pending regeneration.
    #[test]
    fn a_stale_pending_file_that_stays_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("golden.toml");
        std::fs::create_dir(pending(&file)).unwrap();
        assert!(write(&file, "one\n", false).is_err());
    }
}
