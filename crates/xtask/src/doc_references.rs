//! What the documentation cites must exist (checks.doc-references).
//!
//! - A name cited in backticks (`()` or a macro's `!` allowed after it) is in the index below:
//!   - in the docs, a snake name of four or more words (a test or function) is a `fn`;
//!   - in a comment of a line of its own (`//`, `///`, `//!`), a snake name with an `_`, of any
//!     length, is in the index;
//!   - in both, each segment of a path `A::b(::c)*` is, unless the path starts at another crate.
//!
//!   A rename that leaves a doc or a comment naming the old item fails here. rustdoc's
//!   `broken_intra_doc_links`, denied by checks.doc, holds only the doc comments' links
//!   (`` [`Type::item`] ``); these are plain backticks, docs/*.md and `//` comments, which no
//!   compiler reads.
//! - A `docs/*.md` file or a Rust source (`crates/…/*.rs`, `fuzz/fuzz_targets/*.rs`) cited
//!   anywhere (docs, Rust sources, scripts, Nix) exists.
//! - A relative Markdown link in a document resolves to a file.
//! - A script (nix/, scripts/) keeps no exit-code table of its own (`[17]="…"`): every tool's
//!   `--help` ends with core's `EXIT_CODES`, which a script reads, as nix/demo.sh does.
//! - A script does not compare an exit status with 22, the code that says the lock was written.
//!   It reads that code from the tool's `--help` table, as scripts/xversion.sh does.
//!
//! The index is what the Rust sources of crates/ and fuzz/ define, parsed by `syn`: an item
//! (`fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`, `mod`, `union`, `macro_rules!`),
//! a field, a variant, a function's parameter, a source file or crate (a module), and a shell
//! function of nix/ and scripts/. And what the code uses as only an item can be used: a segment
//! of a path of two or more, a method or a field after `.`, a macro, a name in a `use` or an
//! attribute, or a name that is not snake case (Rust's lints keep locals snake case). A macro's
//! body is read as tokens by the same rules. The code compiles, so a name it uses and does not
//! define is std's, a dependency's or cryptoki's: none of those is listed.
//!
//! A path from another crate (`std`, `core`, `alloc`, or a dependency a Cargo.toml names) is
//! that crate's, and PKCS#11's names (`CKA_ID`, `C_Login`) are not snake case. What is left, a
//! name of software the code never names (a tool, a C function, an option), is listed below with
//! what it is, so a new one is decided, not silently passed. An entry no citation needs fails, so
//! the lists hold only what is cited.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use syn::ext::IdentExt;
use syn::visit::Visit;

use crate::rust::{self, Leaf};
use crate::{Findings, Unreadable};

/// Names of other software the docs and comments quote, which no code here names.
const FOREIGN_NAMES: &[(&str, &str)] = &[
    ("aes256_gcm_decrypt", "a tpm2-pkcs11 C function (utils.c)"),
    ("db_for_path", "a tpm2-pkcs11 C function (db.c)"),
    ("db_init_new", "a tpm2-pkcs11 C function (db.c)"),
    ("disable_key_availability_check", "an AWS CloudHSM client option"),
    ("enable_ecdsa_with_weak_hash", "an AWS CloudHSM client option"),
    ("experimental_create_multiple_versions", "a Google kmsp11 option"),
    ("finalize_fixed_core", "a method of RustCrypto digest's FixedOutputCore"),
    ("plat_get_rotpk_info", "a Trusted Firmware-A platform hook"),
    ("psa_export_public_key", "a PSA Crypto API function"),
    ("psa_key_derivation_output_bytes", "a PSA Crypto API function"),
    ("psa_key_derivation_output_key", "a PSA Crypto API function"),
    ("psa_key_id_t", "the PSA Crypto API's key identifier type"),
    ("psa_raw_key_agreement", "a PSA Crypto API function"),
    ("pvtkey_objects", "a ykcs11 C table (yubico-piv-tool, ykcs11/objects.c)"),
    ("set_esys_auth", "a tpm2-pkcs11 C function (tpm.c)"),
    ("ssl_util_hash_pass", "a tpm2-pkcs11 C function (utils.c)"),
    ("sun_path", "the path field of POSIX's sockaddr_un"),
    ("tee_otp_get_hw_unique_key", "an OP-TEE platform hook"),
    ("token_generate_key", "a ykcs11 C function (yubico-piv-tool, ykcs11/token.c)"),
    ("backend_token_unseal_wrapping_key", "tpm2-pkcs11's login unseal (backend.c)"),
    ("tpm2_import", "a tpm2-tools command, which tpm2_ptool runs"),
    ("tpm2_ptool", "tpm2-pkcs11's key and token tool"),
    ("yubihsm_pkcs11", "the YubiHSM 2 PKCS#11 module"),
];
/// (citing file, name): a name a history cites as gone.
const GONE_NAMES: &[(&str, &str, &str)] = &[];
/// (citing file, cited path): files that are not this repository's, or are cited as gone.
const FOREIGN_PATHS: &[(&str, &str, &str)] = &[
    ("docs/OPEN.md", "docs/PROVIDERS.md", "a plan named as kept only in git history"),
    ("docs/OPEN.md", "docs/VENDOR.md", "the tpm2-pkcs11 fork's interface document, in its repository"),
    ("docs/PLAN.md", "docs/rv-trace-design.md", "pkcs11-check's design note, in its repository"),
];
/// A path's segment that names no item.
const PATH_KEYWORDS: [&str; 4] = ["crate", "self", "super", "Self"];
/// This crate: its tests write trees whose citations need not exist.
const OWN: &str = "crates/xtask/";

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a valid pattern")
}

static SNAKE: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$"));
/// A backticked name or path.
static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"`((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)(?:\(\)|!)?`"));
static DOC_TEST: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+){3,}$"));
/// A docs/*.md path or the retired root `ISSUES.md`, not part of a URL or of another path.
static DOC_PATH: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|[^\w/.-])((?:docs/[A-Za-z0-9_./-]+?\.md)|ISSUES\.md)\b"));
static LINK: LazyLock<Regex> = LazyLock::new(|| re(r"\]\(([^)#\s]+)(?:#[^)]*)?\)"));
/// A shell array entry keyed by a failure's exit code: a copy of the exit-code table, which
/// drifted from the tools' when the codes grew.
static EXIT_TABLE: LazyLock<Regex> = LazyLock::new(|| re(r"\[(?:1\d|2[0-2])\]="));
/// A comparison of a value with 22, the exit code that says the lock was written. A script that
/// accepts that code reads it from the `--help` table of the build it runs, because a copy of the
/// code in the script does not follow the build.
static LOCK_WRITTEN_COMPARED: LazyLock<Regex> = LazyLock::new(|| re(r#"(?:=|-eq|-ne)\s*["']?22\b"#));
/// A Rust source: `crates/core/src/config/mod.rs`, `core/src/config/lock.rs` (under crates/),
/// `fuzz/fuzz_targets/lock.rs`. A split or a rename that leaves the citation behind fails here.
static SOURCE_PATH: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|[^\w/.-])((?:crates/)?[a-z0-9_-]+/(?:src|tests|fuzz_targets)/[A-Za-z0-9_./-]*?\.rs)\b"));
static SHELL_FN: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\)\s*\{"));

/// What the Rust sources define or use as an item, their functions, and the crates not ours
/// that a path may start at.
#[derive(Default)]
struct Index {
    names: BTreeSet<String>,
    fns: BTreeSet<String>,
    others: BTreeSet<String>,
}

impl Index {
    fn name(&mut self, ident: &syn::Ident) {
        self.names.insert(ident.unraw().to_string());
    }
}

impl<'a> Visit<'a> for Index {
    fn visit_ident(&mut self, i: &'a syn::Ident) {
        let s = i.unraw().to_string();
        if !SNAKE.is_match(&s) {
            self.names.insert(s);
        }
    }
    fn visit_item(&mut self, item: &'a syn::Item) {
        let ident = match item {
            syn::Item::Const(i) => Some(&i.ident),
            syn::Item::Enum(i) => Some(&i.ident),
            syn::Item::Fn(i) => Some(&i.sig.ident),
            syn::Item::Macro(i) => i.ident.as_ref(),
            syn::Item::Mod(i) => Some(&i.ident),
            syn::Item::Static(i) => Some(&i.ident),
            syn::Item::Struct(i) => Some(&i.ident),
            syn::Item::Trait(i) => Some(&i.ident),
            syn::Item::Type(i) => Some(&i.ident),
            syn::Item::Union(i) => Some(&i.ident),
            _ => None,
        };
        if let Some(i) = ident {
            self.name(i);
        }
        syn::visit::visit_item(self, item);
    }
    fn visit_signature(&mut self, sig: &'a syn::Signature) {
        self.name(&sig.ident);
        self.fns.insert(sig.ident.unraw().to_string());
        for input in &sig.inputs {
            if let syn::FnArg::Typed(t) = input {
                let mut params = Params(Vec::new());
                params.visit_pat(&t.pat);
                self.names.extend(params.0);
            }
        }
        syn::visit::visit_signature(self, sig);
    }
    fn visit_impl_item(&mut self, item: &'a syn::ImplItem) {
        match item {
            syn::ImplItem::Const(c) => self.name(&c.ident),
            syn::ImplItem::Type(t) => self.name(&t.ident),
            _ => {}
        }
        syn::visit::visit_impl_item(self, item);
    }
    fn visit_trait_item(&mut self, item: &'a syn::TraitItem) {
        match item {
            syn::TraitItem::Const(c) => self.name(&c.ident),
            syn::TraitItem::Type(t) => self.name(&t.ident),
            _ => {}
        }
        syn::visit::visit_trait_item(self, item);
    }
    fn visit_field(&mut self, f: &'a syn::Field) {
        if let Some(i) = &f.ident {
            self.name(i);
        }
        syn::visit::visit_field(self, f);
    }
    fn visit_variant(&mut self, v: &'a syn::Variant) {
        self.name(&v.ident);
        syn::visit::visit_variant(self, v);
    }
    fn visit_path(&mut self, p: &'a syn::Path) {
        if p.segments.len() > 1 || p.leading_colon.is_some() {
            for s in &p.segments {
                self.name(&s.ident);
            }
        }
        syn::visit::visit_path(self, p);
    }
    fn visit_use_tree(&mut self, t: &'a syn::UseTree) {
        match t {
            syn::UseTree::Path(p) => self.name(&p.ident),
            syn::UseTree::Name(n) => self.name(&n.ident),
            syn::UseTree::Rename(r) => {
                self.name(&r.ident);
                self.name(&r.rename);
            }
            _ => {}
        }
        syn::visit::visit_use_tree(self, t);
    }
    fn visit_expr_method_call(&mut self, m: &'a syn::ExprMethodCall) {
        self.name(&m.method);
        syn::visit::visit_expr_method_call(self, m);
    }
    fn visit_member(&mut self, m: &'a syn::Member) {
        if let syn::Member::Named(i) = m {
            self.name(i);
        }
        syn::visit::visit_member(self, m);
    }
    fn visit_attribute(&mut self, a: &'a syn::Attribute) {
        let tokens = quote::ToTokens::to_token_stream(&a.meta);
        for leaf in rust::leaves(tokens) {
            if let Some(i) = leaf.ident() {
                self.names.insert(i.to_owned());
            }
        }
    }
    fn visit_macro(&mut self, m: &'a syn::Macro) {
        for s in &m.path.segments {
            self.name(&s.ident);
        }
        self.macro_body(&rust::leaves(m.tokens.clone()));
        syn::visit::visit_macro(self, m);
    }
}

impl Index {
    /// A macro's body, which `syn` leaves unparsed, read by its tokens: a name after `.`, next
    /// to `::`, before `!` (a macro), after `fn`, or not snake case.
    fn macro_body(&mut self, l: &[Leaf]) {
        for (i, leaf) in l.iter().enumerate() {
            let Some(name) = leaf.ident() else { continue };
            let prev = i.checked_sub(1).and_then(|p| l.get(p));
            let next = l.get(i + 1);
            let is = |x: Option<&Leaf>, t: &str| x.is_some_and(|x| x.is(t));
            let used = is(prev, ".")
                || is(prev, "::")
                || is(next, "::")
                || (is(next, "!") && !l.get(i + 2).is_some_and(|x| x.is("=")))
                || !SNAKE.is_match(name);
            if is(prev, "fn") {
                self.fns.insert(name.to_owned());
            }
            if used || is(prev, "fn") {
                self.names.insert(name.to_owned());
            }
        }
    }
}

/// The names a pattern binds: a function's parameters.
struct Params(Vec<String>);

impl Visit<'_> for Params {
    fn visit_pat_ident(&mut self, p: &syn::PatIdent) {
        self.0.push(p.ident.unraw().to_string());
        syn::visit::visit_pat_ident(self, p);
    }
}

/// `(ours, others)`: the workspace's crates, and every other crate a Cargo.toml depends on with
/// std's, as code spells them.
fn crates(root: &Path) -> Result<(BTreeSet<String>, BTreeSet<String>), Unreadable> {
    let mut manifests = vec![root.join("Cargo.toml"), root.join("fuzz/Cargo.toml")];
    for d in std::fs::read_dir(root.join("crates")).into_iter().flatten().flatten() {
        manifests.push(d.path().join("Cargo.toml"));
    }
    let (mut ours, mut deps) = (BTreeSet::new(), BTreeSet::new());
    for m in manifests.iter().filter(|m| m.is_file()) {
        let t: toml::Table = std::fs::read_to_string(m)
            .map_err(|e| Unreadable(format!("{}: {e}", m.display())))?
            .parse()
            .map_err(|e| Unreadable(format!("{}: {e}", m.display())))?;
        for k in ["package", "lib"] {
            if let Some(n) = t.get(k).and_then(|p| p.get("name")).and_then(toml::Value::as_str) {
                ours.insert(n.replace('-', "_"));
            }
        }
        let mut tables = vec![&t];
        if let Some(w) = t.get("workspace").and_then(toml::Value::as_table) {
            tables.push(w);
        }
        if let Some(targets) = t.get("target").and_then(toml::Value::as_table) {
            tables.extend(targets.values().filter_map(toml::Value::as_table));
        }
        for table in tables {
            for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(d) = table.get(kind).and_then(toml::Value::as_table) {
                    deps.extend(d.keys().map(|k| k.replace('-', "_")));
                }
            }
        }
    }
    let mut others: BTreeSet<String> = deps.difference(&ours).cloned().collect();
    others.extend(["std", "core", "alloc", "proc_macro"].map(str::to_owned));
    Ok((ours, others))
}

fn index(root: &Path, sources: &[rust::Source]) -> Result<Index, Unreadable> {
    let mut ix = Index::default();
    for s in sources {
        ix.visit_file(&s.file);
        let path = Path::new(&s.rel);
        let stem = path.file_stem().and_then(|x| x.to_str()).unwrap_or_default();
        match stem {
            "mod" | "main" => {
                if let Some(parent) = path.parent().and_then(Path::file_name) {
                    ix.names.insert(parent.to_string_lossy().into_owned());
                }
            }
            "lib" => {}
            _ => {
                ix.names.insert(stem.to_owned());
            }
        }
    }
    let (ours, others) = crates(root)?;
    ix.names.extend(ours);
    for d in std::fs::read_dir(root.join("crates")).into_iter().flatten().flatten() {
        if d.path().is_dir() {
            ix.names.insert(d.file_name().to_string_lossy().replace('-', "_"));
        }
    }
    for dir in ["nix", "scripts"] {
        for rel in walk(root, dir, |p| p.extension().is_some_and(|x| x == "sh")) {
            let text = rust::read(root, &rel)?;
            ix.names.extend(SHELL_FN.captures_iter(&text).map(|c| c[1].to_owned()));
        }
    }
    ix.others = others;
    Ok(ix)
}

/// The files under `dir` of `root` that `keep` takes, as paths from `root`, sorted.
fn walk(root: &Path, dir: &str, keep: impl Fn(&Path) -> bool) -> Vec<String> {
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

/// The lists' entries a citation needed, to find those none needs.
#[derive(Default)]
struct Needed {
    names: BTreeSet<String>,
    gone: BTreeSet<(String, String)>,
    paths: BTreeSet<(String, String)>,
}

struct Checker<'a> {
    ix: &'a Index,
    foreign_names: &'a [(&'a str, &'a str)],
    gone_names: &'a [(&'a str, &'a str, &'a str)],
    needed: Needed,
    misses: Findings,
}

impl Checker<'_> {
    fn resolves(&mut self, rel: &str, name: &str, known: &BTreeSet<String>) -> bool {
        if known.contains(name) {
            return true;
        }
        if self.foreign_names.iter().any(|(n, _)| *n == name) {
            self.needed.names.insert(name.to_owned());
            return true;
        }
        if self.gone_names.iter().any(|(f, n, _)| *f == rel && *n == name) {
            self.needed.gone.insert((rel.to_owned(), name.to_owned()));
            return true;
        }
        false
    }

    /// The documents and sources that `rel` cites, and, in a script, a copy of the exit codes.
    fn paths_in(&mut self, root: &Path, rel: &str, foreign_paths: &[(&str, &str, &str)]) {
        let Ok(bytes) = std::fs::read(root.join(rel)) else { return };
        let text = String::from_utf8_lossy(&bytes);
        let shell = Path::new(rel).extension().is_some_and(|x| x == "sh");
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            for m in DOC_PATH.captures_iter(line) {
                let cited = &m[1];
                if root.join(cited).exists() {
                    continue;
                }
                if foreign_paths.iter().any(|(f, p, _)| *f == rel && *p == cited) {
                    self.needed.paths.insert((rel.to_owned(), cited.to_owned()));
                } else {
                    self.misses.push(format!("{rel}:{n}: cites {cited}, which does not exist"));
                }
            }
            for m in SOURCE_PATH.captures_iter(line) {
                let cited = &m[1];
                if !root.join(cited).exists() && !root.join("crates").join(cited).exists() {
                    self.misses.push(format!("{rel}:{n}: cites {cited}, which does not exist"));
                }
            }
            if shell && EXIT_TABLE.is_match(line) {
                self.misses.push(format!(
                    "{rel}:{n}: an exit code's meaning copied by hand: read `cakeys --help`'s table, as nix/demo.sh does"
                ));
            }
            if shell && LOCK_WRITTEN_COMPARED.is_match(line) {
                self.misses.push(format!(
                    "{rel}:{n}: an exit status compared with 22, the lock-written code, copied by hand: read it from the \
                     tool's `--help` table, as scripts/xversion.sh does"
                ));
            }
        }
    }

    fn names_in(&mut self, rel: &str, n: usize, line: &str, comment: bool) {
        for m in NAME.captures_iter(line) {
            let cited = &m[1];
            let segments: Vec<&str> = cited.split("::").collect();
            if segments.len() > 1 {
                if self.ix.others.contains(segments[0]) {
                    continue;
                }
                for s in segments {
                    if !PATH_KEYWORDS.contains(&s) && !self.resolves(rel, s, &self.ix.names) {
                        self.misses.push(format!("{rel}:{n}: `{cited}`: `{s}` is named nowhere in crates/ or fuzz/"));
                    }
                }
            } else if comment && cited.contains('_') && SNAKE.is_match(cited) {
                if !self.resolves(rel, cited, &self.ix.names) {
                    self.misses.push(format!("{rel}:{n}: `{cited}` is named nowhere in crates/ or fuzz/"));
                }
            } else if !comment && DOC_TEST.is_match(cited) && !self.resolves(rel, cited, &self.ix.fns) {
                self.misses.push(format!("{rel}:{n}: `{cited}` is no fn in crates/ or fuzz/"));
            }
        }
    }
}

/// Every miss under `root`, one `file:line: what` each.
///
/// # Errors
///
/// A source or manifest it cannot read.
pub(crate) fn run(root: &Path) -> Result<Findings, Unreadable> {
    let found = check(root, FOREIGN_NAMES, GONE_NAMES, FOREIGN_PATHS)?;
    if found.is_empty() {
        println!("doc-references: every cited name, test, document, source and link exists");
    }
    Ok(found)
}

fn check(
    root: &Path,
    foreign_names: &[(&str, &str)],
    gone_names: &[(&str, &str, &str)],
    foreign_paths: &[(&str, &str, &str)],
) -> Result<Findings, Unreadable> {
    let sources: Vec<rust::Source> = rust::sources(root, &["crates", "fuzz"])?;
    let ix = index(root, &sources)?;
    let mut c = Checker { ix: &ix, foreign_names, gone_names, needed: Needed::default(), misses: Vec::new() };

    // The documents held to their citations: the current docs, not archived reviews or reports.
    let mut docs: Vec<String> = walk(root, "docs", |p| {
        p.extension().is_some_and(|x| x == "md") && p.parent().and_then(Path::file_name).is_some_and(|d| d == "docs")
    });
    docs.extend(["README.md"].into_iter().filter(|d| root.join(d).is_file()).map(str::to_owned));
    docs.sort();
    for rel in &docs {
        let text = rust::read(root, rel)?;
        let dir = Path::new(rel).parent().unwrap_or(Path::new(""));
        for (i, line) in text.lines().enumerate() {
            c.names_in(rel, i + 1, line, false);
            for m in LINK.captures_iter(line) {
                let target = &m[1];
                if target.contains("://") || target.starts_with("mailto:") {
                    continue;
                }
                if !root.join(dir).join(target).exists() {
                    c.misses.push(format!("{rel}:{}: link to {target}, which does not exist", i + 1));
                }
            }
        }
    }

    let ours: Vec<&rust::Source> = sources.iter().filter(|s| !s.rel.starts_with(OWN)).collect();
    for s in &ours {
        let lines: Vec<&str> = s.text.lines().collect();
        for (line, text) in s.comments() {
            let own_line = lines.get(line - 1).is_some_and(|l| l.trim_start().starts_with("//"));
            if own_line {
                c.names_in(&s.rel, line, &text, true);
            }
        }
    }

    // Not a script's tests: their fixtures cite the trees they write.
    let mut citing: Vec<String> = docs.clone();
    citing.extend(ours.iter().map(|s| s.rel.clone()));
    let script = |p: &Path| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        matches!(p.extension().and_then(|x| x.to_str()), Some("nix" | "sh" | "py" | "toml") | None)
            && !name.ends_with("-test.py")
            && !name.ends_with("-tests.py")
    };
    citing.extend(walk(root, "nix", script));
    citing.extend(walk(root, "scripts", script));
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if e.path().is_file() && e.path().extension().is_some_and(|x| x == "nix") {
            citing.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    for rel in &citing {
        c.paths_in(root, rel, foreign_paths);
    }

    let mut misses = c.misses;
    for (name, _) in foreign_names {
        if !c.needed.names.contains(*name) {
            misses.push(format!("doc-references: FOREIGN_NAMES lists {name}, which no citation needs"));
        }
    }
    for (file, name, _) in gone_names {
        if !c.needed.gone.contains(&((*file).to_owned(), (*name).to_owned())) {
            misses.push(format!("doc-references: GONE_NAMES lists ({file}, {name}), which no citation needs"));
        }
    }
    for (file, path, _) in foreign_paths {
        if !c.needed.paths.contains(&((*file).to_owned(), (*path).to_owned())) {
            misses.push(format!("doc-references: FOREIGN_PATHS lists ({file}, {path}), which no citation needs"));
        }
    }
    Ok(misses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    const LIB: &str = r#"
//! The crate's items.
mod sub_mod;
use der::Encode;

pub struct Type {
    pub some_field: u8,
}

pub enum Kind {
    FirstOne,
    #[allow(dead_code)]
    SecondOne(u8),
}

macro_rules! made_here {
    () => {};
}

impl Type {
    /// What it is.
    pub fn here(&self, a_param: u8) -> Vec<u8> {
        let local_only = a_param;
        let _ = "string_only_name";
        // comment_only_name
        made_here!();
        self.to_der().unwrap_or_default()
    }
}

#[test]
fn a_test_of_four_words() {}
"#;

    fn tree() -> Fixture {
        Fixture::new(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n\n[workspace.dependencies]\nserde = \"1\"\n"),
            ("crates/a/Cargo.toml", "[package]\nname = \"cakeys-a\"\n\n[dependencies]\nder = \"0.7\"\n"),
            ("crates/a/src/lib.rs", LIB),
            ("crates/a/src/sub_mod.rs", "pub fn in_sub() {}\n"),
            ("nix/env.sh", "shell_fn() {\n  :\n}\n"),
            ("docs/A.md", "# A\n"),
        ])
    }

    type Lists<'a> = (&'a [(&'a str, &'a str)], &'a [(&'a str, &'a str, &'a str)], &'a [(&'a str, &'a str, &'a str)]);

    /// The misses with `comment` appended to lib.rs and `doc` to docs/A.md, under the lists.
    fn misses_with(f: &Fixture, comment: &str, doc: &str, (names, gone, paths): Lists<'_>) -> Findings {
        f.write(&[("crates/a/src/lib.rs", &format!("{LIB}{comment}")), ("docs/A.md", &format!("# A\n\n{doc}"))]);
        check(&f.root, names, gone, paths).unwrap()
    }

    fn misses(comment: &str, doc: &str) -> Findings {
        misses_with(&tree(), comment, doc, (&[], &[], &[]))
    }

    #[test]
    fn a_doc_comment_citing_a_gone_method_fails() {
        let got = misses("/// Calls `Type::gone`.\npub fn x() {}\n", "");
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("lib.rs:") && got[0].contains("`Type::gone`: `gone`"), "{got:?}");
    }

    #[test]
    fn inner_and_line_comments_are_read_too() {
        let got = misses("// `gone_name` here,\n// and `gone_again()` there.\nfn z() {}\n", "");
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("`gone_name`") && got[1].contains("`gone_again`"), "{got:?}");
    }

    #[test]
    fn a_gone_type_fails_though_its_method_exists() {
        let got = misses("/// `Gone::here`.\nfn z() {}\n", "");
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("`Gone::here`: `Gone`"), "{got:?}");
    }

    #[test]
    fn what_the_code_defines_resolves() {
        let cited = [
            "Type::here()",
            "a_param",
            "some_field",
            "Kind::FirstOne",
            "Kind::SecondOne",
            "made_here!",
            "sub_mod::in_sub",
            "cakeys_a::Type",
            "crate::Type",
            "Self::here",
            "shell_fn",
            "a_test_of_four_words",
        ];
        let comment: String = cited.iter().map(|c| format!("/// `{c}`")).collect::<Vec<_>>().join("\n") + "\n";
        assert_eq!(misses(&format!("{comment}fn z() {{}}\n"), ""), Vec::<String>::new());
    }

    #[test]
    fn what_the_code_uses_from_other_crates_resolves() {
        let cited = [
            "to_der",
            "Encode::to_der",
            "unwrap_or_default",
            "der::Never::seen",
            "std::fs::read_to_end",
            "serde::not_checked",
        ];
        let comment: String = cited.iter().map(|c| format!("/// `{c}`")).collect::<Vec<_>>().join("\n") + "\n";
        assert_eq!(misses(&format!("{comment}fn z() {{}}\n"), ""), Vec::<String>::new());
    }

    #[test]
    fn a_name_used_in_a_macro_body_resolves() {
        let comment = "fn m() { assert!(x.made_in_a_macro()); }\n/// `made_in_a_macro`\nfn z() {}\n";
        assert_eq!(misses(comment, ""), Vec::<String>::new());
    }

    #[test]
    fn a_local_a_string_or_a_comment_is_no_item() {
        let got = misses("/// `local_only`, `string_only_name`, `comment_only_name`\nfn z() {}\n", "");
        assert_eq!(got.len(), 3, "{got:?}");
    }

    #[test]
    fn a_name_without_an_underscore_and_trailing_comments_are_not_read() {
        assert_eq!(misses("/// `gone`\npub fn y() {} // `gone_name`\n", ""), Vec::<String>::new());
    }

    #[test]
    fn a_path_from_a_crate_no_manifest_names_is_checked() {
        let got = misses("/// `nodep::thing_here`\nfn z() {}\n", "");
        assert_eq!(got.len(), 2, "{got:?}");
    }

    #[test]
    fn a_path_of_any_length_is_checked_in_the_docs() {
        let got = misses("", "`Type::here` and `Type::gone`.\n");
        assert_eq!(got, ["docs/A.md:3: `Type::gone`: `gone` is named nowhere in crates/ or fuzz/"]);
    }

    #[test]
    fn a_test_name_of_four_words_in_the_docs_is_a_fn() {
        let got = misses("", "`a_test_of_four_words`, `no_test_of_four_words`, `some_field`.\n");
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
    fn a_script_keeping_an_exit_table_fails() {
        let f = tree();
        f.write(&[("nix/demo.sh", "declare -A meaning=(\n  [0]=\"ok\" [17]=\"invalid\"\n  [22]=\"done\"\n)\n")]);
        let got = misses_with(&f, "", "", (&[], &[], &[]));
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].starts_with("nix/demo.sh:2: an exit code's meaning copied by hand"), "{got:?}");
        assert!(got[1].starts_with("nix/demo.sh:3: "), "{got:?}");
    }

    #[test]
    fn a_script_naming_a_code_passes() {
        let f = tree();
        f.write(&[("scripts/x.sh", "[ \"$rc\" = 0 ] || [ \"$rc\" = 15 ] || exit 17\nargs[1]=x\n")]);
        assert_eq!(misses_with(&f, "", "", (&[], &[], &[])), Vec::<String>::new());
    }

    #[test]
    fn a_script_comparing_with_the_lock_written_code_fails() {
        let f = tree();
        let lines = ["[ \"$rc\" = 22 ]", "[[ $rc == 22 ]]", "[ $rc -eq 22 ]", "[ \"$rc\" -ne '22' ]", "[ $n = 220 ]"];
        f.write(&[("scripts/x.sh", &format!("{}\n", lines.join("\n")))]);
        let got = misses_with(&f, "", "", (&[], &[], &[]));
        let at: Vec<&str> = got.iter().map(|m| m.split(": ").next().unwrap()).collect();
        assert_eq!(at, ["scripts/x.sh:1", "scripts/x.sh:2", "scripts/x.sh:3", "scripts/x.sh:4"]);
        assert!(got[0].contains("compared with 22"), "{got:?}");
    }

    #[test]
    fn a_listed_foreign_name_passes_and_an_unneeded_entry_fails() {
        let names = [("tpm2_ptool", "a tool"), ("never_cited", "x"), ("to_der", "the code names it")];
        let got = misses_with(&tree(), "/// `tpm2_ptool`\nfn z() {}\n", "", (&names, &[], &[]));
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("FOREIGN_NAMES lists never_cited"), "{got:?}");
        assert!(got[1].contains("FOREIGN_NAMES lists to_der"), "{got:?}");
    }

    #[test]
    fn a_name_cited_as_gone_passes_only_in_its_file() {
        let gone = [("docs/A.md", "gone_name", "a history names it")];
        let got = misses_with(&tree(), "/// `Type::gone_name`\nfn z() {}\n", "`Type::gone_name`\n", (&[], &gone, &[]));
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("lib.rs:"), "{got:?}");
    }

    #[test]
    fn a_foreign_path_passes_only_where_listed_and_while_cited() {
        let paths = [("docs/A.md", "docs/ELSEWHERE.md", "another repository's")];
        assert_eq!(misses_with(&tree(), "", "docs/ELSEWHERE.md\n", (&[], &[], &paths)), Vec::<String>::new());
        let got = misses_with(&tree(), "", "", (&[], &[], &paths));
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("FOREIGN_PATHS lists"), "{got:?}");
    }

    #[test]
    fn retired_issues_md_citation_is_refused() {
        let got = misses_with(&tree(), "/// See ISSUES.md Q3.\nfn z() {}\n", "", (&[], &[], &[]));
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("cites ISSUES.md, which does not exist"), "{got:?}");
    }
}
