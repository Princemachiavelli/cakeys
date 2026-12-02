"""nix/rust-lexer.py's own tests, on sources written for each (checks.test-count runs them
first).

Usage: python3 -I nix/rust-lexer-tests.py [SCRIPT]. SCRIPT, nix/rust-lexer.py by default, is the
lexer under test: a changed copy shows which test holds which rule.
"""

import importlib.util
import pathlib
import sys
import unittest

SCRIPT = pathlib.Path(sys.argv.pop(1) if len(sys.argv) > 1 else pathlib.Path(__file__).with_name("rust-lexer.py"))
# Read-only in the Nix sandbox, and no file to leave in a checkout.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("rust_lexer", SCRIPT)
rl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rl)

# A source with one of each kind of token, comments and strings that look like code among them.
SOURCE = r'''//! A doc comment: "not a string", fn not_a_fn() {}
/* a block /* nested, "quote */ still the comment */
#[test]
fn r#match<'a>(x: &'a str) -> &'static [u8] {
    let s = "a // b \" /* c";
    let r = r##"raw "# still"##;
    let b = (b"bytes", br"raw bytes", c"c", cr#"c raw"#);
    let c = ('x', '\'', '\x41', '\u{1F600}', b'y', '"', '/');
    'outer: loop { break 'outer; }
    1.5e3 + 0x1F_u8 + x::y && z
}
'''


def kinds(text):
    return [(t.kind, t.text) for t in rl.code_tokens(text)]


class Lex(unittest.TestCase):
    def test_the_tokens_are_the_text(self):
        toks = rl.lex(SOURCE)
        self.assertEqual("".join(t.text for t in toks), SOURCE)
        self.assertEqual([t.start for t in toks[1:]], [t.end for t in toks[:-1]])
        self.assertTrue(all(t.closed for t in toks))

    def test_comments_nest_and_hide_code(self):
        comments = [t.text for t in rl.lex(SOURCE) if t.kind in rl.COMMENTS]
        self.assertEqual(
            comments,
            ['//! A doc comment: "not a string", fn not_a_fn() {}', '/* a block /* nested, "quote */ still the comment */'],
        )
        self.assertNotIn(("ident", "not_a_fn"), kinds(SOURCE))

    def test_strings_hold_what_looks_like_code(self):
        strings = [(t.kind, t.text) for t in rl.code_tokens(SOURCE) if t.kind in ("str", "raw_str")]
        self.assertEqual(
            strings,
            [
                ("str", r'"a // b \" /* c"'),
                ("raw_str", 'r##"raw "# still"##'),
                ("str", 'b"bytes"'),
                ("raw_str", 'br"raw bytes"'),
                ("str", 'c"c"'),
                ("raw_str", 'cr#"c raw"#'),
            ],
        )
        self.assertEqual(
            [rl.string_value(t) for t in rl.code_tokens(SOURCE) if t.kind in ("str", "raw_str")],
            [r"a // b \" /* c", 'raw "# still', "bytes", "raw bytes", "c", "c raw"],
        )

    def test_a_char_is_not_a_lifetime(self):
        toks = kinds(SOURCE)
        chars = [v for k, v in toks if k == "char"]
        self.assertEqual(chars, ["'x'", r"'\''", r"'\x41'", r"'\u{1F600}'", "b'y'", "'\"'", "'/'"])
        lifetimes = [v for k, v in toks if k == "lifetime"]
        self.assertEqual(lifetimes, ["'a", "'a", "'static", "'outer", "'outer"])
        self.assertEqual(kinds("<'_>"), [("punct", "<"), ("lifetime", "'_"), ("punct", ">")])

    def test_identifiers_numbers_and_punctuation(self):
        toks = kinds(SOURCE)
        self.assertIn(("ident", "r#match"), toks)
        self.assertEqual(kinds("1.5e3 + 0x1F_u8"), [("number", "1"), ("punct", "."), ("number", "5e3"), ("punct", "+"), ("number", "0x1F_u8")])
        self.assertEqual(kinds("x::y&&z"), [("ident", "x"), ("punct", ":"), ("punct", ":"), ("ident", "y"), ("punct", "&"), ("punct", "&"), ("ident", "z")])

    def test_what_does_not_end_runs_to_the_end(self):
        for text, kind in [('x = "open', "str"), ('x = r#"open"', "raw_str"), ("x /* open /* */", "block_comment")]:
            last = rl.lex(text)[-1]
            self.assertEqual((last.kind, last.closed, last.end), (kind, False, len(text)), text)
        self.assertEqual(rl.string_value(rl.lex('"open')[-1]), "open")


class Helpers(unittest.TestCase):
    def test_glue_reads_touching_punctuation_longest_first(self):
        def glued(text, joined):
            return [t.text for t in rl.glue(rl.code_tokens(text), joined)]

        self.assertEqual(glued("a::b", ["::"]), ["a", "::", "b"])
        self.assertEqual(glued("a&&b & &c", ["&&", "&"]), ["a", "&&", "b", "&", "&", "c"])
        self.assertEqual(glued("x..=y ...", ["..", "..=", "..."]), ["x", "..=", "y", "..."])
        self.assertEqual(glued(":/**/:", ["::"]), [":", ":"])
        glued_toks = rl.glue(rl.code_tokens("a  ::b"), ["::"])
        self.assertEqual([(t.text, t.start) for t in glued_toks], [("a", 0), ("::", 3), ("b", 5)])

    def test_without_comments_keeps_strings(self):
        text = 'f("http://x", Check::A); // Check::B\n/* Check::C */ g()'
        self.assertEqual(rl.without_comments(text), 'f("http://x", Check::A);  \n  g()')


if __name__ == "__main__":
    unittest.main()
