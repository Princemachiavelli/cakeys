"""The Rust lexer the nix/ scripts read sources with (test-count, oracle-count, ledger,
doc-references, claims, mutants-scopes, mutants-baseline, source-lint).

`lex(text)` splits a source into tokens, losslessly: their texts joined are the text. A token is
one of these kinds:

- `space`; `line_comment` (`//` to the end of the line, doc comments too); `block_comment`
  (`/* … */`, nested ones inside it);
- `str` (`"…"`, `b"…"`, `c"…"`, escapes read); `raw_str` (`r#"…"#`, `br"…"`, `cr"…"`);
  `char` (`'a'`, `'\\n'`, `'\\x41'`, `'\\u{1F600}'`, `b'a'`);
- `lifetime` (`'a`, `'static`, a label);
- `ident` (a keyword too, and a raw identifier `r#match` whole); `number` (a run of word
  characters that starts with a digit: `1.5` is `1`, `.`, `5`);
- `punct`: one character. A script that reads `::` or `&&` as one token glues them (`glue`).

It never fails: a string, raw string or block comment that does not end runs to the end of the
text, and its token has `closed` False, for a script that refuses such a source to refuse it.

The scripts load it by its path (`importlib`), since they run as `python3 -I` and are named with
`-`: a copy of a script runs with this file beside it. Its tests are nix/rust-lexer-tests.py.
"""

import collections
import re

LEX = re.compile(
    r"""
    (?P<space>\s+)
  | (?P<line_comment>//[^\n]*)
  | (?P<block_comment>/\*)
  | (?P<raw_str>[bc]?r(?P<hashes>\#*)")
  | (?P<str>[bc]?")
  | (?P<char>b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]*\}|.)|[^\\'\n])')
  | (?P<lifetime>'[^\W\d]\w*)
  | (?P<ident>(?:r\#)?[^\W\d]\w*)
  | (?P<number>\d\w*)
  | (?P<punct>.)
    """,
    re.X | re.S,
)
TRIVIA = frozenset({"space", "line_comment", "block_comment"})
COMMENTS = frozenset({"line_comment", "block_comment"})


class Token(collections.namedtuple("Token", "kind text start closed")):
    """A token: its kind, its text, where it starts in the source, and whether it ends there
    (False only for a string, raw string or block comment that runs off the end)."""

    __slots__ = ()

    @property
    def end(self):
        return self.start + len(self.text)


def _block_end(text, at):
    """Where the block comment whose body starts at `at` ends, and whether it ends."""
    depth = 1
    while depth and at < len(text):
        two = text[at : at + 2]
        if two == "/*":
            depth, at = depth + 1, at + 2
        elif two == "*/":
            depth, at = depth - 1, at + 2
        else:
            at += 1
    return at, depth == 0


def _string_end(text, at):
    """Where the string whose body starts at `at` ends (after its `"`), and whether it ends."""
    while at < len(text):
        c = text[at]
        if c == '"':
            return at + 1, True
        at += 2 if c == "\\" else 1
    return len(text), False


def lex(text):
    """Every token of `text`, in order (see the module docstring)."""
    out, at, n = [], 0, len(text)
    while at < n:
        m = LEX.match(text, at)
        kind = m.lastgroup
        if kind == "hashes":
            kind = "raw_str"
        end, closed = m.end(), True
        if kind == "block_comment":
            end, closed = _block_end(text, end)
        elif kind == "raw_str":
            close = '"' + m.group("hashes")
            stop = text.find(close, end)
            end, closed = (n, False) if stop < 0 else (stop + len(close), True)
        elif kind == "str":
            end, closed = _string_end(text, end)
        out.append(Token(kind, text[at:end], at, closed))
        at = end
    return out


def code_tokens(text):
    """The tokens of `text` without whitespace and comments."""
    return [t for t in lex(text) if t.kind not in TRIVIA]


def without_comments(text):
    """`text` with each comment replaced by a space, its strings as they are."""
    return "".join(" " if t.kind in COMMENTS else t.text for t in lex(text))


def string_value(token):
    """The body of a `str` or `raw_str` token, between its quotes, escapes as written."""
    text = token.text
    if token.kind == "str":
        return text[text.index('"') + 1 : len(text) - (1 if token.closed else 0)]
    if token.kind == "raw_str":
        quote = text.index('"')
        hashes = quote - text.index("r") - 1
        return text[quote + 1 : len(text) - (hashes + 1 if token.closed else 0)]
    raise ValueError(f"not a string: {token.kind}")


def glue(tokens, joined):
    """`tokens` with each run of `punct` tokens that touch (no space or comment between) read
    as the longest of `joined` that starts it, then the next: `glue(toks, ["::"])` reads `a::b`
    as `a`, `::`, `b`. A glued token is a `punct` token."""
    by_length = sorted(set(joined), key=len, reverse=True)
    out, i = [], 0
    while i < len(tokens):
        t = tokens[i]
        if t.kind != "punct":
            out.append(t)
            i += 1
            continue
        j = i + 1
        while j < len(tokens) and tokens[j].kind == "punct" and tokens[j].start == tokens[j - 1].end:
            j += 1
        run, at = "".join(x.text for x in tokens[i:j]), 0
        while at < len(run):
            one = next((p for p in by_length if run.startswith(p, at)), run[at])
            out.append(Token("punct", one, t.start + at, True))
            at += len(one)
        i = j
    return out
