//! What the documentation cites must exist (checks.doc-references).
//!
//! - In the docs (`docs/*.md`, `README.md`), a backticked snake-case name of four or more words
//!   (a test or function name) must be a `fn` in `crates/` or `fuzz/`.
//! - A `docs/*.md` file (or retired `ISSUES.md`) or a Rust source (`crates/…/*.rs`,
//!   `fuzz/fuzz_targets/*.rs`) cited anywhere (docs, Rust sources, scripts, Nix) must exist.
//! - A relative Markdown link in a document must resolve to a file.
//!
//! Rustdoc's `broken_intra_doc_links` (denied by `checks.doc`) guards intra-doc links in Rust
//! doc comments.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use syn::ext::IdentExt;
use syn::visit::Visit;

use crate::rust;
use crate::{Findings, Unreadable};

/// Names of other software (four or more snake-case words) quoted in `docs/*.md`.
const FOREIGN_NAMES: &[(&str, &str)] = &[
    ("disable_key_availability_check", "an AWS CloudHSM client option"),
    ("enable_ecdsa_with_weak_hash", "an AWS CloudHSM client option"),
    ("experimental_create_multiple_versions", "a Google kmsp11 option"),
    ("plat_get_rotpk_info", "a Trusted Firmware-A platform hook"),
    ("psa_export_public_key", "a PSA Crypto API function"),
    ("psa_key_derivation_output_bytes", "a PSA Crypto API function"),
    ("psa_key_derivation_output_key", "a PSA Crypto API function"),
    ("psa_key_id_t", "the PSA Crypto API's key identifier type"),
    ("psa_raw_key_agreement", "a PSA Crypto API function"),
    ("tee_otp_get_hw_unique_key", "an OP-TEE platform hook"),
];
/// (citing file, cited path): files that are not this repository's, or are cited as gone.
const FOREIGN_PATHS: &[(&str, &str, &str)] = &[
    ("docs/OPEN.md", "docs/PROVIDERS.md", "a plan named as kept only in git history"),
    ("docs/OPEN.md", "docs/VENDOR.md", "the tpm2-pkcs11 fork's interface document, in its repository"),
    ("docs/PLAN.md", "docs/rv-trace-design.md", "pkcs11-check's design note, in its repository"),
];
/// This crate: its tests write trees whose citations need not exist.
const OWN: &str = "crates/xtask/";

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a valid pattern")
}

/// A backticked name or path.
static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"`((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)(?:\(\)|!)?`"));
static DOC_TEST: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+){3,}$"));
/// A docs/*.md path or the retired root `ISSUES.md`, not part of a URL or of another path.
static DOC_PATH: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|[^\w/.-])((?:docs/[A-Za-z0-9_./-]+?\.md)|ISSUES\.md)\b"));
static LINK: LazyLock<Regex> = LazyLock::new(|| re(r"\]\(([^)#\s]+)(?:#[^)]*)?\)"));
/// A Rust source: `crates/core/src/config/mod.rs`, `core/src/config/lock.rs` (under crates/),
/// `fuzz/fuzz_targets/lock.rs`. A split or a rename that leaves the citation behind fails here.
static SOURCE_PATH: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|[^\w/.-])((?:crates/)?[a-z0-9_-]+/(?:src|tests|fuzz_targets)/[A-Za-z0-9_./-]*?\.rs)\b"));

/// Every `fn` defined in `crates/` and `fuzz/` (including inside macro bodies).
#[derive(Default)]
struct FnIndex {
    fns: BTreeSet<String>,
}

impl<'a> Visit<'a> for FnIndex {
    fn visit_signature(&mut self, sig: &'a syn::Signature) {
        self.fns.insert(sig.ident.unraw().to_string());
        syn::visit::visit_signature(self, sig);
    }

    fn visit_macro(&mut self, m: &'a syn::Macro) {
        let tokens = rust::leaves(m.tokens.clone());
        for w in tokens.windows(2) {
            if w[0].is("fn")
                && let Some(name) = w[1].ident()
            {
                self.fns.insert(name.to_owned());
            }
        }
        syn::visit::visit_macro(self, m);
    }
}

fn fn_index(sources: &[rust::Source]) -> BTreeSet<String> {
    let mut ix = FnIndex::default();
    for s in sources {
        ix.visit_file(&s.file);
    }
    ix.fns
}

/// The files under `dir` of `root` that `keep` takes, as paths from `root`, sorted.
pub(crate) fn walk(root: &Path, dir: &str, keep: impl Fn(&Path) -> bool) -> Vec<String> {
    fn go(d: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                go(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    go(&root.join(dir), &mut out);
    let mut rels: Vec<String> = out
        .into_iter()
        .filter(|p| keep(p))
        .filter_map(|p| p.strip_prefix(root).ok().map(|r| r.to_string_lossy().into_owned()))
        .collect();
    rels.sort();
    rels
}

/// Top-level `docs/*.md` files plus `README.md`, sorted.
pub(crate) fn top_docs(root: &Path) -> Vec<String> {
    let mut docs = Vec::new();
    for e in std::fs::read_dir(root.join("docs")).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_file()
            && p.extension().is_some_and(|x| x == "md")
            && let Ok(rel) = p.strip_prefix(root)
        {
            docs.push(rel.to_string_lossy().into_owned());
        }
    }
    if root.join("README.md").is_file() {
        docs.push("README.md".to_owned());
    }
    docs.sort();
    docs
}

/// Every miss under `root`, one `file:line: what` each.
///
/// # Errors
///
/// A source or file it cannot read.
pub(crate) fn run(root: &Path) -> Result<Findings, Unreadable> {
    let found = check(root, FOREIGN_NAMES, FOREIGN_PATHS)?;
    if found.is_empty() {
        println!("doc-references: every cited test, document, source and link exists");
    }
    Ok(found)
}

fn check(
    root: &Path,
    foreign_names: &[(&str, &str)],
    foreign_paths: &[(&str, &str, &str)],
) -> Result<Findings, Unreadable> {
    let sources: Vec<rust::Source> = rust::sources(root, &["crates", "fuzz"])?;
    let fns = fn_index(&sources);
    let mut misses = Findings::new();
    let mut needed_names = BTreeSet::new();
    let mut needed_paths = BTreeSet::new();

    // The documents held to their citations: the current docs, not archived reviews or reports.
    let docs = top_docs(root);
    for rel in &docs {
        let text = rust::read(root, rel)?;
        let dir = Path::new(rel).parent().unwrap_or(Path::new(""));
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            for m in NAME.captures_iter(line) {
                let cited = &m[1];
                if !cited.contains("::") && DOC_TEST.is_match(cited) && !fns.contains(cited) {
                    if foreign_names.iter().any(|(name, _)| *name == cited) {
                        needed_names.insert(cited.to_owned());
                    } else {
                        misses.push(format!("{rel}:{n}: `{cited}` is no fn in crates/ or fuzz/"));
                    }
                }
            }
            for m in LINK.captures_iter(line) {
                let target = &m[1];
                if target.contains("://") || target.starts_with("mailto:") {
                    continue;
                }
                if !root.join(dir).join(target).exists() {
                    misses.push(format!("{rel}:{n}: link to {target}, which does not exist"));
                }
            }
        }
    }

    let ours: Vec<&rust::Source> = sources.iter().filter(|s| !s.rel.starts_with(OWN)).collect();

    // Not a script's tests: their fixtures cite the trees they write.
    let mut citing: Vec<String> = docs;
    citing.extend(ours.iter().map(|s| s.rel.clone()));
    let script = |p: &Path| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        matches!(p.extension().and_then(|x| x.to_str()), Some("nix" | "sh" | "py" | "toml") | None)
            && !name.ends_with("-test.py")
            && !name.ends_with("-tests.py")
    };
    citing.extend(walk(root, "nix", script));
    citing.extend(walk(root, "scripts", script));
    let mut root_nix: Vec<String> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_file() && e.path().extension().is_some_and(|x| x == "nix"))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    root_nix.sort();
    citing.extend(root_nix);

    for rel in &citing {
        let bytes = std::fs::read(root.join(rel)).map_err(|e| Unreadable(format!("{rel}: {e}")))?;
        let text = String::from_utf8_lossy(&bytes);
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            for m in DOC_PATH.captures_iter(line) {
                let cited = &m[1];
                if root.join(cited).exists() {
                    continue;
                }
                if foreign_paths.iter().any(|(f, p, _)| *f == rel && *p == cited) {
                    needed_paths.insert((rel.clone(), cited.to_owned()));
                } else {
                    misses.push(format!("{rel}:{n}: cites {cited}, which does not exist"));
                }
            }
            for m in SOURCE_PATH.captures_iter(line) {
                let cited = &m[1];
                if !root.join(cited).exists() && !root.join("crates").join(cited).exists() {
                    misses.push(format!("{rel}:{n}: cites {cited}, which does not exist"));
                }
            }
        }
    }

    for (name, _) in foreign_names {
        if !needed_names.contains(*name) {
            misses.push(format!("doc-references: FOREIGN_NAMES lists `{name}`, which no citation needs"));
        }
    }
    for (file, path, _) in foreign_paths {
        if !needed_paths.contains(&((*file).to_owned(), (*path).to_owned())) {
            misses.push(format!("doc-references: FOREIGN_PATHS lists ({file}, {path}), which no citation needs"));
        }
    }
    Ok(misses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    const LIB: &str = r"
pub struct Type {
    pub some_field: u8,
}

macro_rules! make_test {
    () => {
        fn macro_made_four_words() {}
    };
}

#[test]
fn a_test_of_four_words() {}
";

    fn tree() -> Fixture {
        Fixture::new(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n"),
            ("crates/a/Cargo.toml", "[package]\nname = \"cakeys-a\"\n"),
            ("crates/a/src/lib.rs", LIB),
            ("docs/A.md", "# A\n"),
        ])
    }

    fn misses_with(f: &Fixture, comment: &str, doc: &str, paths: &[(&str, &str, &str)]) -> Findings {
        f.write(&[("crates/a/src/lib.rs", &format!("{LIB}{comment}")), ("docs/A.md", &format!("# A\n\n{doc}"))]);
        check(&f.root, &[], paths).unwrap()
    }

    fn misses(comment: &str, doc: &str) -> Findings {
        misses_with(&tree(), comment, doc, &[])
    }

    #[test]
    fn a_test_name_of_four_words_in_the_docs_is_a_fn() {
        let got =
            misses("", "`a_test_of_four_words`, `macro_made_four_words`, `no_test_of_four_words`, `some_field`.\n");
        assert_eq!(got, ["docs/A.md:3: `no_test_of_four_words` is no fn in crates/ or fuzz/"]);
    }

    #[test]
    fn a_doc_link_and_a_cited_document_or_source_must_exist() {
        let got = misses("", "[a](B.md), [b](A.md), docs/C.md, crates/a/src/gone.rs, crates/a/src/lib.rs\n");
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got[0].contains("link to B.md"), "{got:?}");
        assert!(got.iter().any(|m| m.contains("cites docs/C.md")), "{got:?}");
        assert!(got.iter().any(|m| m.contains("cites crates/a/src/gone.rs")), "{got:?}");
    }

    #[test]
    fn a_foreign_path_passes_only_where_listed_and_while_cited() {
        let paths = [("docs/A.md", "docs/ELSEWHERE.md", "another repository's")];
        assert_eq!(misses_with(&tree(), "", "docs/ELSEWHERE.md\n", &paths), Vec::<String>::new());
        let got = misses_with(&tree(), "", "", &paths);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("FOREIGN_PATHS lists"), "{got:?}");
    }

    #[test]
    fn retired_issues_md_citation_is_refused() {
        let got = misses_with(&tree(), "/// See ISSUES.md Q3.\nfn z() {}\n", "", &[]);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("cites ISSUES.md, which does not exist"), "{got:?}");
    }
}
