//! Small trees written for a test: a check runs over one, then the tree goes.

use std::path::PathBuf;

/// A directory of files, removed when dropped.
pub(crate) struct Fixture {
    _dir: tempfile::TempDir,
    /// Where the tree is.
    pub(crate) root: PathBuf,
}

impl Fixture {
    /// A tree of `files`, each a path from the root and its text.
    ///
    /// # Panics
    ///
    /// When the directory or a file cannot be written.
    pub(crate) fn new(files: &[(&str, &str)]) -> Fixture {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let f = Fixture { root: dir.path().to_owned(), _dir: dir };
        f.write(files);
        f
    }

    /// Writes `files` over the tree.
    ///
    /// # Panics
    ///
    /// When a file cannot be written.
    pub(crate) fn write(&self, files: &[(&str, &str)]) {
        for (rel, text) in files {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().expect("a file in a directory")).expect("its directory");
            std::fs::write(&p, text).expect("the file");
        }
    }
}
