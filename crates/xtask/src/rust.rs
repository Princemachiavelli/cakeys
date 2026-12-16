//! The workspace's Rust sources as the checks read them: parsed whole by `syn` for their
//! structure (items, attributes, functions), and as `proc_macro2` tokens where a policy reads
//! what a macro's body holds, which `syn` leaves unparsed. Comments are what lies between the
//! tokens, and the doc comments, which are `#[doc]` attributes among them.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use proc_macro2::{Delimiter, LineColumn, Spacing, TokenStream, TokenTree};
use syn::visit::Visit;

use crate::Unreadable;

/// One Rust source of the tree: its path from the root, its text and its syntax tree.
pub(crate) struct Source {
    /// The path from the repository's root, with `/`.
    pub(crate) rel: String,
    /// The text as read.
    pub(crate) text: String,
    /// The parsed file.
    pub(crate) file: syn::File,
}

impl Source {
    /// Parses `text` as the file at `rel`.
    pub(crate) fn parse(rel: &str, text: String) -> Result<Source, Unreadable> {
        let file = syn::parse_file(&text).map_err(|e| {
            let at = e.span().start();
            Unreadable(format!("{rel}:{}:{}: {e}", at.line, at.column + 1))
        })?;
        Ok(Source { rel: rel.to_owned(), text, file })
    }

    /// `rel:line`, where a finding is.
    pub(crate) fn at(&self, line: usize) -> String {
        format!("{}:{line}", self.rel)
    }

    /// Every function with a body, in source order (`fns`).
    pub(crate) fn fns(&self) -> Vec<Fn<'_>> {
        fns(&self.file.items)
    }

    /// The comments, each with the line it starts on (`comments`).
    pub(crate) fn comments(&self) -> Vec<(usize, String)> {
        comments(&self.text)
    }

    /// Every token of the file, macro bodies included and comments left out (`leaves`).
    pub(crate) fn leaves(&self) -> Vec<Leaf> {
        TokenStream::from_str(&self.text).map(leaves).unwrap_or_default()
    }
}

/// Every `.rs` file under `dirs` of `root` (paths from `root`, sorted), none under a `target`.
pub(crate) fn files(root: &Path, dirs: &[&str]) -> Vec<String> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n != "target") {
                    walk(&p, out);
                }
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    for d in dirs {
        walk(&root.join(d), &mut out);
    }
    let mut rels: Vec<String> =
        out.iter().filter_map(|p| p.strip_prefix(root).ok()).map(|p| p.to_string_lossy().replace('\\', "/")).collect();
    rels.sort();
    rels
}

/// Reads a file of the tree as text.
pub(crate) fn read(root: &Path, rel: &str) -> Result<String, Unreadable> {
    std::fs::read_to_string(root.join(rel)).map_err(|e| Unreadable(format!("{rel}: {e}")))
}

/// Reads and parses every `.rs` file under `dirs` of `root`.
pub(crate) fn sources(root: &Path, dirs: &[&str]) -> Result<Vec<Source>, Unreadable> {
    files(root, dirs).into_iter().map(|rel| Source::parse(&rel, read(root, &rel)?)).collect()
}

/// Whether the attributes mark a test: `#[test]`, or a runtime's `#[tokio::test]`.
pub(crate) fn is_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"))
}

/// Whether the attributes hold `#[cfg(test)]`: an item only the tests compile.
pub(crate) fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") && a.meta.require_list().is_ok_and(|l| l.tokens.to_string() == "test"))
}

/// A function with a body: a free function, a method, or a trait's provided method.
pub(crate) struct Fn<'a> {
    /// Its name.
    pub(crate) name: String,
    /// Its attributes.
    pub(crate) attrs: &'a [syn::Attribute],
    /// Its body.
    pub(crate) body: &'a syn::Block,
}

impl Fn<'_> {
    /// Whether it is a test (`is_test`).
    pub(crate) fn is_test(&self) -> bool {
        is_test(self.attrs)
    }

    /// Its body's tokens, flattened (`leaves`).
    pub(crate) fn leaves(&self) -> Vec<Leaf> {
        leaves(quote_block(self.body))
    }
}

fn quote_block(block: &syn::Block) -> TokenStream {
    let mut out = TokenStream::new();
    quote::ToTokens::to_tokens(block, &mut out);
    out
}

/// Every function with a body among `items`, those of nested modules, impl blocks and functions
/// included, in source order.
pub(crate) fn fns(items: &[syn::Item]) -> Vec<Fn<'_>> {
    #[derive(Default)]
    struct Found<'a>(Vec<Fn<'a>>);
    impl<'a> Visit<'a> for Found<'a> {
        fn visit_item_fn(&mut self, f: &'a syn::ItemFn) {
            self.0.push(Fn { name: f.sig.ident.to_string(), attrs: &f.attrs, body: &f.block });
            syn::visit::visit_item_fn(self, f);
        }
        fn visit_impl_item_fn(&mut self, f: &'a syn::ImplItemFn) {
            self.0.push(Fn { name: f.sig.ident.to_string(), attrs: &f.attrs, body: &f.block });
            syn::visit::visit_impl_item_fn(self, f);
        }
        fn visit_trait_item_fn(&mut self, f: &'a syn::TraitItemFn) {
            if let Some(body) = &f.default {
                self.0.push(Fn { name: f.sig.ident.to_string(), attrs: &f.attrs, body });
            }
            syn::visit::visit_trait_item_fn(self, f);
        }
    }
    let mut found = Found::default();
    for item in items {
        found.visit_item(item);
    }
    found.0
}

/// `items` without each item `#[cfg(test)]` marks, in nested modules too: the code that is
/// built outside the tests.
pub(crate) fn without_cfg_test(items: &[syn::Item]) -> Vec<syn::Item> {
    items
        .iter()
        .filter(|item| !is_cfg_test(item_attrs(item)))
        .cloned()
        .map(|mut item| {
            match &mut item {
                syn::Item::Mod(m) => {
                    if let Some((_, inner)) = &mut m.content {
                        *inner = without_cfg_test(inner);
                    }
                }
                syn::Item::Impl(i) => i.items.retain(|ii| match ii {
                    syn::ImplItem::Fn(f) => !is_cfg_test(&f.attrs),
                    syn::ImplItem::Const(c) => !is_cfg_test(&c.attrs),
                    syn::ImplItem::Type(t) => !is_cfg_test(&t.attrs),
                    syn::ImplItem::Macro(m) => !is_cfg_test(&m.attrs),
                    _ => true,
                }),
                syn::Item::Trait(t) => t.items.retain(|ti| match ti {
                    syn::TraitItem::Fn(f) => !is_cfg_test(&f.attrs),
                    syn::TraitItem::Const(c) => !is_cfg_test(&c.attrs),
                    syn::TraitItem::Type(t) => !is_cfg_test(&t.attrs),
                    syn::TraitItem::Macro(m) => !is_cfg_test(&m.attrs),
                    _ => true,
                }),
                _ => {}
            }
            item
        })
        .collect()
}

/// An item's attributes (none for a verbatim item).
pub(crate) fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

/// The tokens of `items`.
pub(crate) fn item_tokens(items: &[syn::Item]) -> TokenStream {
    let mut out = TokenStream::new();
    for item in items {
        quote::ToTokens::to_tokens(item, &mut out);
    }
    out
}

/// One token of a flattened token stream: a group's delimiters become tokens of their own, and
/// `::`, `==` and `=>` are one token each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Leaf {
    /// An identifier, a keyword too (a raw identifier without its `r#`).
    Ident(String, usize),
    /// Punctuation: one character, or `::`, `==`, `=>`.
    Punct(String),
    /// A literal: its value for a string (`str`), its text otherwise.
    Lit(Lit, usize),
    /// A group's opening delimiter (`(`, `[`, `{`; space for an invisible group).
    Open(char),
    /// A group's closing delimiter.
    Close(char),
}

/// A literal of a flattened token stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lit {
    /// A string or raw string: its value.
    Str(String),
    /// Any other literal: its text (`0x2c`, `b"…"`, `'a'`).
    Other(String),
}

impl Leaf {
    /// Whether it is this identifier or punctuation.
    pub(crate) fn is(&self, text: &str) -> bool {
        match self {
            Leaf::Ident(s, _) | Leaf::Punct(s) => s == text,
            Leaf::Open(c) | Leaf::Close(c) => text.len() == 1 && text.starts_with(*c),
            Leaf::Lit(..) => false,
        }
    }

    /// The identifier, if it is one.
    pub(crate) fn ident(&self) -> Option<&str> {
        match self {
            Leaf::Ident(s, _) => Some(s),
            _ => None,
        }
    }

    /// A string literal's value, if it is one.
    pub(crate) fn str(&self) -> Option<&str> {
        match self {
            Leaf::Lit(Lit::Str(s), _) => Some(s),
            _ => None,
        }
    }

    /// The line it starts on, for an identifier or a literal.
    pub(crate) fn line(&self) -> Option<usize> {
        match self {
            Leaf::Ident(_, l) | Leaf::Lit(_, l) => Some(*l),
            _ => None,
        }
    }
}

/// `tokens` flattened (`Leaf`).
pub(crate) fn leaves(tokens: TokenStream) -> Vec<Leaf> {
    let mut out = Vec::new();
    flatten(tokens, &mut out);
    out
}

fn flatten(tokens: TokenStream, out: &mut Vec<Leaf>) {
    let mut joint: Option<char> = None;
    for tt in tokens {
        if let TokenTree::Punct(p) = &tt {
            let c = p.as_char();
            if let Some(first) = joint.take() {
                let two: String = [first, c].iter().collect();
                if matches!(two.as_str(), "::" | "==" | "=>") {
                    out.pop();
                    out.push(Leaf::Punct(two));
                    continue;
                }
            }
            out.push(Leaf::Punct(c.to_string()));
            if p.spacing() == Spacing::Joint {
                joint = Some(c);
            }
            continue;
        }
        joint = None;
        match tt {
            TokenTree::Ident(i) => {
                let s = i.to_string();
                let s = match s.strip_prefix("r#") {
                    Some(stripped) => stripped.to_owned(),
                    None => s,
                };
                out.push(Leaf::Ident(s, i.span().start().line));
            }
            TokenTree::Literal(l) => {
                let text = l.to_string();
                let line = l.span().start().line;
                let lit = match syn::parse_str::<syn::LitStr>(&text) {
                    Ok(s) => Lit::Str(s.value()),
                    Err(_) => Lit::Other(text),
                };
                out.push(Leaf::Lit(lit, line));
            }
            TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket && doc_comment(&g).is_some() => {
                // A doc comment is a comment, not code: pop only its `#` (or `#` `!`) prefix.
                if out.last().is_some_and(|l| l.is("!"))
                    && out.len() >= 2
                    && out[out.len() - 2].is("#")
                {
                    out.pop();
                    out.pop();
                } else if out.last().is_some_and(|l| l.is("#")) {
                    out.pop();
                }
            }
            TokenTree::Group(g) => {
                let (open, close) = match g.delimiter() {
                    Delimiter::Parenthesis => ('(', ')'),
                    Delimiter::Brace => ('{', '}'),
                    Delimiter::Bracket => ('[', ']'),
                    Delimiter::None => (' ', ' '),
                };
                out.push(Leaf::Open(open));
                flatten(g.stream(), out);
                out.push(Leaf::Close(close));
            }
            TokenTree::Punct(_) => unreachable!("handled above"),
        }
    }
}

/// Whether `leaves` from `at` read `pattern`, each a text (`Leaf::is`).
pub(crate) fn reads(leaves: &[Leaf], at: usize, pattern: &[&str]) -> bool {
    leaves.len() >= at + pattern.len() && pattern.iter().zip(&leaves[at..]).all(|(p, l)| l.is(p))
}

/// Whether `leaves` call `name`: `name(`.
pub(crate) fn calls(leaves: &[Leaf], name: &str) -> bool {
    (0..leaves.len()).any(|i| reads(leaves, i, &[name, "("]))
}

/// The comments of a Rust source, each with the line it starts on: `//` and `/* */` comments
/// as written, and each doc comment's text. A comment is what lies between the tokens, so a
/// `//` inside a string is none.
pub(crate) fn comments(text: &str) -> Vec<(usize, String)> {
    let Ok(tokens) = TokenStream::from_str(text) else { return Vec::new() };
    // Where each token starts and ends, in order; a doc comment's tokens all span the comment.
    let mut spans = Vec::new();
    let mut docs = Vec::new();
    collect_spans(tokens, &mut spans, &mut docs);
    spans.sort();
    let lines = LineIndex::new(text);
    let mut out = docs;
    let mut at = LineColumn { line: 1, column: 0 };
    for (start, end) in spans {
        if start > at {
            gap(text, &lines, at, start, &mut out);
        }
        at = at.max(end);
    }
    gap(text, &lines, at, lines.end(), &mut out);
    out.sort_by_key(|(line, _)| *line);
    out
}

fn collect_spans(tokens: TokenStream, spans: &mut Vec<(LineColumn, LineColumn)>, docs: &mut Vec<(usize, String)>) {
    // 1 after a `#`, 2 after `#!`: where a group may be an attribute.
    let mut hash = 0u8;
    for tt in tokens {
        let span = tt.span();
        let after = match &tt {
            TokenTree::Punct(p) if p.as_char() == '#' => 1,
            TokenTree::Punct(p) if p.as_char() == '!' && hash == 1 => 2,
            _ => 0,
        };
        match &tt {
            TokenTree::Group(g) => {
                if hash > 0
                    && g.delimiter() == Delimiter::Bracket
                    && let Some(doc) = doc_comment(g)
                {
                    docs.push(doc);
                    spans.push((span.start(), span.end()));
                } else {
                    spans.push((g.span_open().start(), g.span_open().end()));
                    spans.push((g.span_close().start(), g.span_close().end()));
                    collect_spans(g.stream(), spans, docs);
                }
            }
            _ => spans.push((span.start(), span.end())),
        }
        hash = after;
    }
}

/// The line and text of a doc comment, which the tokenizer makes `[doc = "…"]` with every
/// token at the comment; None for a written `#[doc]` attribute.
fn doc_comment(g: &proc_macro2::Group) -> Option<(usize, String)> {
    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
    let [TokenTree::Ident(i), TokenTree::Punct(_), TokenTree::Literal(l)] = inner.as_slice() else {
        return None;
    };
    if i != "doc" || l.span().start() != g.span_open().start() {
        return None;
    }
    let s = syn::parse_str::<syn::LitStr>(&l.to_string()).ok()?;
    Some((l.span().start().line, s.value()))
}

/// Lines' starts, to turn a `LineColumn` (columns in characters) into a byte offset.
struct LineIndex<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(text: &'a str) -> Self {
        let starts = std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect();
        LineIndex { text, starts }
    }

    fn offset(&self, at: LineColumn) -> usize {
        let Some(&start) = self.starts.get(at.line.saturating_sub(1)) else {
            return self.text.len();
        };
        self.text[start..].char_indices().nth(at.column).map_or(self.text.len(), |(i, _)| start + i)
    }

    fn end(&self) -> LineColumn {
        let line = self.starts.len();
        let column = self.text[self.starts[line - 1]..].chars().count();
        LineColumn { line, column }
    }
}

/// The comments in the text from `from` to `to`, which holds no token.
fn gap(text: &str, lines: &LineIndex<'_>, from: LineColumn, to: LineColumn, out: &mut Vec<(usize, String)>) {
    let (a, b) = (lines.offset(from), lines.offset(to));
    if a >= b {
        return;
    }
    let between = &text[a..b];
    let mut rest = between;
    while let Some(i) = rest.find("//").into_iter().chain(rest.find("/*")).min() {
        let start = a + (between.len() - rest.len()) + i;
        let line = from.line + text[a..start].matches('\n').count();
        let tail = &rest[i..];
        let len = if tail.starts_with("//") { tail.find('\n').unwrap_or(tail.len()) } else { block_len(tail) };
        out.push((line, tail[..len].to_owned()));
        rest = &tail[len..];
    }
}

/// The length of the block comment `s` starts with, nested comments inside it.
fn block_len(s: &str) -> usize {
    let (mut depth, mut i) = (0usize, 0);
    let b = s.as_bytes();
    while i + 1 < b.len() {
        match &b[i..i + 2] {
            b"/*" => {
                depth += 1;
                i += 2;
            }
            b"*/" => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    s.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_are_what_lies_between_the_tokens() {
        let text = "/// Doc `A` (1).\nfn f() {\n    let s = \"// not one\"; // trailing\n    /* block /* nested */ */\n}\n//! inner\n";
        let got = comments(text);
        assert_eq!(
            got,
            vec![
                (1, " Doc `A` (1).".to_owned()),
                (3, "// trailing".to_owned()),
                (4, "/* block /* nested */ */".to_owned()),
                (6, " inner".to_owned()),
            ]
        );
    }

    #[test]
    fn leaves_glue_paths_and_read_strings() {
        let l = leaves(TokenStream::from_str(r##"a::b == r#"x"# => c"##).unwrap());
        assert_eq!(l[1], Leaf::Punct("::".into()));
        assert_eq!(l[3], Leaf::Punct("==".into()));
        assert_eq!(l[4].str(), Some("x"));
        assert_eq!(l[5], Leaf::Punct("=>".into()));
    }

    #[test]
    fn cfg_test_items_go_in_nested_modules_too() {
        let s = Source::parse(
            "x.rs",
            "fn a() {}\n#[cfg(test)]\nfn b() {}\nmod m {\n    #[cfg(test)]\n    mod t { fn c() {} }\n    fn d() {}\n}\n"
                .into(),
        )
        .unwrap();
        let kept = without_cfg_test(&s.file.items);
        let names: Vec<String> = fns(&kept).into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["a", "d"]);
    }
}
