"""The policies over the workspace's Rust sources that no type, visibility or clippy lint can hold
(checks.source-lint; docs/DEVELOPMENT.md, "Environment and the checks"). Each one reads tokens
(nix/rust-lexer.py), never text, so a comment or a string that quotes a needle does not match it,
and each one fails when it finds nothing to check, so a renamed subject cannot make it pass empty.

- `skip`: every test skips through crates/test-skip.rs. No other string of crates/ starts with
  `skipping`, the message that the helper prints.
- `harness`: the harness helpers of crates/cli/tests/common/ are written once. No other file of
  cakeys' tests implements `Deref`, runs `tpm2_ptool` itself, names a `CARGO_BIN_EXE_` binary
  instead of going through `Run`, spells the P-256 OID, or reads a `CAKEYS_*_MODULE` variable. No
  test of any crate checks the patched cryptoki's HMAC key type itself (`SHA384_HMAC` against
  `0x2c`), or reads an opt-in variable of a hardware suite (`OptIn { vars }` in common/mod.rs)
  instead of going through `opted_in`.
- `untraced`: a test that puts its own p11-fault in front of a module (it calls `fault_shim()`, or
  a function of its file that does) is named in nix/test-tokens.sh's untraced case, unless its
  whole suite is (`fault/*`).
  Otherwise the shim's calls to the module count as the tool's in the coverage trace.
- `units`: each `[[unit]]` row of a fault table (crates/*/tests/fault_matrix/*.toml) names a `fn` in
  crates/ whose body names the row's rule (`Rule::<Variant>`, or the rule's name in quotes), or
  asserts the row's check (`Check::<Variant>` and `assert_fires`), and says why no cell can.
- `held`: the tables of the tests that hold each plan rule (RULE_TABLES) give every rule of
  `cakeys_core::Rule` and no other name, each with tests (`"<path> <fn>"`, a `#[test]` fn in that
  file) or with the reason why no path of the tool meets it (`not-met`).
- `malformed`: only the modules of PARSERS call `Reason::malformed` outside `#[cfg(test)]`, and
  each of them does.
- `reconcile`: every check that crates/core/src/reconcile.rs refuses by, outside `#[cfg(test)]`,
  is a lock check (`lock.…`) or `identity.material`, so the lock model (crates/core/tests/
  lock_mbt.rs) maps each of its refusals through the check.
- `fuzzing`: every `mod fuzzing` carries GATE, so the fuzz targets' entry points are built only
  for the tests, the `fuzzing` feature and Kani.
- `exit-codes`: every `` `Variant` (NN) `` in a comment of a crate's src/ names a `KmError` variant
  and the code with which `KmError::exit_code` (crates/core/src/error.rs) exits it.

The names of the rules and checks are read from crates/core/src/check.rs (`names!`), and the exit
codes from the `match` of `exit_code`.

    python3 -I nix/source-lint.py ROOT
        Each policy's count of what it checked; fails, naming each finding, when one does not hold.

Python 3.11 or later (tomllib): `nix develop -c python3 -I nix/source-lint.py .`. Exits 1 on a
finding, 2 on a source it cannot read. Its tests are nix/source-lint-tests.py.
"""

import argparse
import collections
import importlib.util
import pathlib
import re
import sys
import tomllib

# Read-only in the Nix sandbox, and no file to leave in a checkout.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("rust_lexer", pathlib.Path(__file__).with_name("rust-lexer.py"))
rust_lexer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rust_lexer)

# The modules that parse a structure, where a refusal may name no check (`Reason::malformed`):
# input that does not parse there cannot pass or fail a check. A security check marked as
# malformed would name no check in its row, and no fault table row could show a test that fires it, so
# the list is short.
PARSERS = (
    # The X.509 certificates of an attestation chain: the DER, the signed part, the extensions.
    "crates/core/src/chain.rs",
    # TPM structures: the store's blobs and wrapped auth values, a public area, and the parts of
    # the AK's signature (unmarshalled by tss-esapi).
    "crates/tpm2-pkcs11/src/attest/esys.rs",
    # The output of CKM_TPM2_CERTIFY: a TPM2B_ATTEST and a TPMT_SIGNATURE.
    "crates/tpm2-pkcs11/src/attest/vendor.rs",
)
# The tables of the tests that hold each plan rule: cakeys' entry paths, and camigrate's.
RULE_TABLES = ("crates/cli/tests/rules.toml", "crates/camigrate/tests/rules.toml")
GATE = 'cfg(any(test,feature="fuzzing",kani))'
SKIP_HELPER = "crates/test-skip.rs"
HARNESS = "crates/cli/tests/common/"
HARNESS_MOD = "crates/cli/tests/common/mod.rs"
TEST_TOKENS = "nix/test-tokens.sh"
CHECK_NAMES = "crates/core/src/check.rs"
ERRORS = "crates/core/src/error.rs"
RECONCILE = "crates/core/src/reconcile.rs"
P256_OID = ["0x2a", "0x86", "0x48", "0xce", "0x3d", "0x03", "0x01", "0x07"]
MODULE_VAR = re.compile(r"CAKEYS_\w+_MODULE")
DOCUMENTED_CODE = re.compile(r"`(\w+)` \((\d+)\)")
OPENERS, CLOSERS = frozenset("([{"), frozenset(")]}")


class Unreadable(Exception):
    """A source this script cannot read: exit 2, never a pass."""


Fn = collections.namedtuple("Fn", "name attrs open close")


class Source:
    """One Rust source: its code tokens (`::`, `=>` and `==` glued), and its comments."""

    def __init__(self, root, path):
        self.rel = path.relative_to(root).as_posix()
        try:
            self.text = path.read_text()
        except OSError as e:
            raise Unreadable(f"{self.rel}: {e.strerror}") from None
        tokens = rust_lexer.lex(self.text)
        if open_ := next((t for t in tokens if not t.closed), None):
            raise Unreadable(f"{self.rel}:{self.line(open_)}: a {open_.kind} that does not end")
        self.comments = [t for t in tokens if t.kind in rust_lexer.COMMENTS]
        code = [t for t in tokens if t.kind not in rust_lexer.TRIVIA]
        self.toks = rust_lexer.glue(code, ["::", "=>", "=="])
        self._items = None

    def line(self, tok):
        return self.text.count("\n", 0, tok.start) + 1

    def at(self, tok):
        return f"{self.rel}:{self.line(tok)}"

    def items(self):
        """(every fn with a body, every `mod` with its attributes as (attrs, its `mod` token))."""
        if self._items is None:
            self._items = items(self.toks)
        return self._items

    def fns(self, name=None):
        return [f for f in self.items()[0] if name is None or f.name == name]


def value(tok):
    """A string token's value, or any other token's text."""
    return rust_lexer.string_value(tok) if tok.kind in ("str", "raw_str") else tok.text


def close(toks, i):
    """The index of the bracket that closes the one at `i`."""
    depth = 0
    for j in range(i, len(toks)):
        if toks[j].text in OPENERS:
            depth += 1
        elif toks[j].text in CLOSERS:
            depth -= 1
            if depth == 0:
                return j
    raise Unreadable(f"a {toks[i].text} that does not close")


def items(toks):
    """Every `fn` with a body as `Fn` (its attributes as their tokens' texts joined, the indices
    of its body's braces), and every `mod` as (its attributes, its `mod` token)."""
    fns, mods, pending, i = [], [], [], 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1].text if i + 1 < len(toks) else None
        if t.text == "#" and nxt in ("[", "!"):
            start = i + 1 if nxt == "[" else i + 2
            end = close(toks, start)
            if nxt == "[":
                pending.append("".join(x.text for x in toks[start + 1 : end]))
            i = end + 1
            continue
        if t.kind == "ident" and t.text in ("fn", "mod") and i + 1 < len(toks) and toks[i + 1].kind == "ident":
            if t.text == "mod":
                mods.append((pending, toks[i]))
            else:
                j, depth = i + 2, 0
                while j < len(toks):
                    x = toks[j].text
                    if x in ("(", "["):
                        depth += 1
                    elif x in (")", "]"):
                        depth -= 1
                    elif depth == 0 and x in (";", "{"):
                        break
                    j += 1
                if j < len(toks) and toks[j].text == "{":
                    fns.append(Fn(toks[i + 1].text, pending, j, close(toks, j)))
            pending = []
            i += 2
            continue
        if t.text in ("{", "}", ";", ","):
            pending = []
        i += 1
    return fns, mods


def is_test(fn):
    return any(a == "test" or a.endswith("::test") for a in fn.attrs)


def without_cfg_test(toks):
    """`toks` without each item that `#[cfg(test)]` marks (to its `;`, or its braces' end)."""
    out, i = [], 0
    while i < len(toks):
        if [t.text for t in toks[i : i + 7]] == ["#", "[", "cfg", "(", "test", ")", "]"]:
            j, depth = i + 7, 0
            while j < len(toks):
                x = toks[j].text
                if x in ("(", "["):
                    depth += 1
                elif x in (")", "]"):
                    depth -= 1
                elif depth == 0 and x == ";":
                    break
                elif depth == 0 and x == "{":
                    j = close(toks, j)
                    break
                j += 1
            i = j + 1
            continue
        out.append(toks[i])
        i += 1
    return out


def matches(toks, i, pattern):
    """Whether the tokens from `i` are `pattern`: each a text, or a test of the token."""
    if i + len(pattern) > len(toks):
        return False
    return all(p(t) if callable(p) else t.text == p for p, t in zip(pattern, toks[i:]))


def calls(toks, name):
    """Whether `toks` call `name`: `name(`."""
    return any(matches(toks, i, [name, "("]) for i in range(len(toks)))


def env_reads(toks):
    """Each `var("…")` or `var_os("…")`: (the token of the name, its value)."""
    return [
        (toks[i + 2], value(toks[i + 2]))
        for i in range(len(toks) - 2)
        if toks[i].text in ("var", "var_os") and toks[i + 1].text == "(" and toks[i + 2].kind in ("str", "raw_str")
    ]


class Tree:
    """The workspace: its Rust sources under crates/, each read once."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        self._sources = {}
        crates = self.root / "crates"
        paths = crates.rglob("*.rs") if crates.is_dir() else []
        self.paths = sorted(p.relative_to(self.root).as_posix() for p in paths if "target" not in p.parts)

    def source(self, rel):
        if rel not in self._sources:
            self._sources[rel] = Source(self.root, self.root / rel)
        return self._sources[rel]

    def sources(self, keep=lambda rel: True):
        return [self.source(rel) for rel in self.paths if keep(rel)]

    def tests(self):
        """The integration tests: every source under a crate's tests/."""
        return self.sources(lambda rel: rel.split("/")[2:3] == ["tests"])

    def src(self):
        return self.sources(lambda rel: rel.split("/")[2:3] == ["src"])

    def names(self, enum):
        """The variants of `enum` in CHECK_NAMES's `names!`, by variant: their names."""
        if CHECK_NAMES not in self.paths:
            raise Unreadable(f"{CHECK_NAMES}: not there")
        toks = self.source(CHECK_NAMES).toks
        for i in range(len(toks) - 4):
            if matches(toks, i, ["names", "!", "{", enum, "{"]) and (i == 0 or toks[i - 1].text != "!"):
                body = toks[i + 4 : close(toks, i + 4)]
                return {
                    body[j].text: value(body[j + 2])
                    for j in range(len(body) - 2)
                    if body[j].kind == "ident" and body[j + 1].text == "=" and body[j + 2].kind == "str"
                }
        raise Unreadable(f"{CHECK_NAMES}: no names! {{ {enum} {{ … }} }}")


def skip(tree):
    found, failures = 0, []
    for s in tree.sources():
        for t in s.toks:
            if t.kind in ("str", "raw_str") and value(t).startswith("skipping"):
                if s.rel == SKIP_HELPER:
                    found += 1
                else:
                    failures.append(f"{s.at(t)}: a skip of its own; skip through {SKIP_HELPER}'s `skip`")
    if not found:
        failures.append(f"{SKIP_HELPER}: no skip message: the policy has no helper to name")
    return failures, f"{found} skip helper"


def opt_in_vars(tree):
    """The variables of every `OptIn { vars: [...] }` in HARNESS_MOD."""
    if HARNESS_MOD not in tree.paths:
        raise Unreadable(f"{HARNESS_MOD}: not there")
    toks = tree.source(HARNESS_MOD).toks
    out = set()
    for i in range(len(toks) - 4):
        if matches(toks, i, ["OptIn", "{", "vars", ":", "["]):
            out |= {value(t) for t in toks[i + 5 : close(toks, i + 4)] if t.kind == "str"}
    return out


def harness(tree):
    failures, checked = [], 0
    opt_in = opt_in_vars(tree)
    if not opt_in:
        failures.append(f"{HARNESS_MOD}: no OptIn {{ vars }}: the policy has no variable to look for")
    for s in tree.tests():
        if s.rel == HARNESS_MOD:
            continue
        checked += 1
        toks = s.toks

        def found(tok, what, s=s):
            failures.append(f"{s.at(tok)}: {what}")

        for i, t in enumerate(toks):
            if matches(toks, i, ["SHA384_HMAC", ")", "==", "0x2c"]):
                found(t, "the HMAC key type checked again: call hmac_types_fixed or require_hmac_types_fixed")
        for tok, var in env_reads(toks):
            if var in opt_in:
                found(tok, f"reads the opt-in variable {var}: opt in through `opted_in`")
        if not s.rel.startswith("crates/cli/tests/") or s.rel.startswith(HARNESS):
            continue
        for i, t in enumerate(toks):
            if t.text == "Deref" and matches(toks, i + 1, ["for"]):
                j = i
                while j > 0 and (toks[j - 1].text == "::" or toks[j - 1].kind == "ident") and toks[j - 1].text != "impl":
                    j -= 1
                if j > 0 and toks[j - 1].text == "impl":
                    found(t, "a suite's own Deref, written again outside tests/common/")
            if matches(toks, i, ["Command", "::", "new", "(", lambda x: value(x) == "tpm2_ptool"]):
                found(t, "a raw tpm2_ptool, written again outside tests/common/")
            if t.kind in ("str", "raw_str") and value(t).startswith("CARGO_BIN_EXE_"):
                found(t, "a run of the binary bypassing Run, written again outside tests/common/")
            if [x.text.lower() for x in toks[i : i + 2 * len(P256_OID) - 1 : 2]] == P256_OID:
                found(t, "the P-256 OID, written again outside tests/common/")
        for tok, var in env_reads(toks):
            if MODULE_VAR.fullmatch(var):
                found(tok, f"a suite's module ({var}) read past the gate, outside tests/common/")
    return failures, f"{checked} test sources, {len(opt_in)} opt-in variables"


def untraced(tree):
    failures = []
    script = tree.root / TEST_TOKENS
    try:
        lines = script.read_text().splitlines()
    except OSError as e:
        raise Unreadable(f"{TEST_TOKENS}: {e.strerror}") from None
    case = next((ln.strip().removesuffix(") untraced=1 ;;") for ln in lines if ln.strip().endswith(") untraced=1 ;;")), None)
    if case is None:
        return [f"{TEST_TOKENS}: no `…) untraced=1 ;;` case"], "no untraced case"
    listed = set(case.split(" | "))
    shimmed = 0
    for s in tree.tests():
        parts = s.rel.split("/")
        if len(parts) != 4:  # crates/<crate>/tests/<suite>.rs: a suite, not a file it reaches
            continue
        suite = parts[3].removesuffix(".rs")
        if f"{suite}/*" in listed:
            continue
        # A test calls the shim itself, or through a helper of its own file.
        shims = {"fault_shim"} | {
            fn.name for fn in s.fns() if not is_test(fn) and calls(s.toks[fn.open : fn.close], "fault_shim")
        }
        for fn in s.fns():
            if is_test(fn) and any(calls(s.toks[fn.open : fn.close], name) for name in shims):
                shimmed += 1
                if f"{suite}/{fn.name}" not in listed:
                    failures.append(
                        f"{s.rel}: {fn.name} runs its own p11-fault traced: add {suite}/{fn.name} to "
                        f"{TEST_TOKENS}'s untraced case"
                    )
    if not shimmed:
        failures.append(f"{TEST_TOKENS}: no test outside a whole untraced suite calls fault_shim(): the policy reads nothing")
    return failures, f"{shimmed} tests with their own fault shim"


def fn_index(tree):
    """Every fn of crates/, by name: (its source, the fn)."""
    out = collections.defaultdict(list)
    for s in tree.sources():
        for fn in s.fns():
            out[fn.name].append((s, fn))
    return out


def units(tree, fns):
    rules, checks = tree.names("Rule"), tree.names("Check")
    by_rule = {name: v for v, name in rules.items()}
    by_check = {name: v for v, name in checks.items()}
    failures, n = [], 0
    for table in sorted((tree.root / "crates").glob("*/tests/fault_matrix/*.toml")):
        rel = table.relative_to(tree.root).as_posix()
        try:
            rows = tomllib.loads(table.read_text()).get("unit", [])
        except (OSError, tomllib.TOMLDecodeError) as e:
            raise Unreadable(f"{rel}: {e}") from None
        for u in rows:
            n += 1
            rule, test = u.get("rule", ""), u.get("test", "")
            where = f"{rel}: unit {rule} ({test})"
            if not str(u.get("why", "")).strip():
                failures.append(f"{where}: no why")
            if rule in by_rule:
                forms = [["Rule", "::", by_rule[rule]], [lambda t, r=rule: t.kind == "str" and value(t) == r]]
                needs_assert = False
            elif rule in by_check:
                forms, needs_assert = [["Check", "::", by_check[rule]]], True
            else:
                failures.append(f"{where}: no rule or check {rule}")
                continue
            bodies = [s.toks[fn.open : fn.close] for s, fn in fns.get(test, [])]
            if not bodies:
                failures.append(f"{where}: no fn {test} in crates/")
                continue

            def names(body, forms=forms, needs_assert=needs_assert):
                named = any(matches(body, i, f) for f in forms for i in range(len(body)))
                return named and (not needs_assert or calls(body, "assert_fires"))

            if not any(names(b) for b in bodies):
                failures.append(f"{where}: fn {test} does not name it" + (" in assert_fires" if needs_assert else ""))
    if not n:
        failures.append("crates/*/tests/fault_matrix/*.toml: no [[unit]] row: the policy reads nothing")
    return failures, f"{n} unit rows"


def held(tree, fns):
    rules = set(tree.names("Rule").values())
    failures, n = [], 0
    for rel in RULE_TABLES:
        try:
            table = tomllib.loads((tree.root / rel).read_text())
        except OSError as e:
            failures.append(f"{rel}: {e.strerror}")
            continue
        except tomllib.TOMLDecodeError as e:
            raise Unreadable(f"{rel}: {e}") from None
        for name in sorted(rules - set(table)):
            failures.append(f"{rel}: no entry for the rule {name}")
        for name, entry in table.items():
            where = f"{rel}: {name}"
            if name not in rules:
                failures.append(f"{where}: no rule of that name")
            tests, not_met = entry.get("tests"), entry.get("not-met")
            if (tests is None) == (not_met is None) or set(entry) - {"tests", "not-met"}:
                failures.append(f"{where}: give either tests or not-met")
                continue
            if not_met is not None:
                if not str(not_met).strip():
                    failures.append(f"{where}: not-met says no reason")
                continue
            if not tests:
                failures.append(f"{where}: no tests")
            for named in tests:
                n += 1
                path, _, test = str(named).partition(" ")
                there = [fn for s, fn in fns.get(test, []) if s.rel == path and is_test(fn)]
                if not there:
                    failures.append(f"{where}: no #[test] fn {test} in {path}")
    return failures, f"{n} tests named by {len(RULE_TABLES)} tables"


def malformed(tree):
    failures, used = [], set()
    for s in tree.src():
        toks = without_cfg_test(s.toks)
        for i, t in enumerate(toks):
            if matches(toks, i, ["Reason", "::", "malformed", "("]):
                if s.rel in PARSERS:
                    used.add(s.rel)
                else:
                    failures.append(f"{s.at(t)}: Reason::malformed outside a parser (PARSERS)")
    for p in PARSERS:
        if p not in used:
            failures.append(f"{p} is listed in PARSERS and calls no Reason::malformed")
    return failures, f"{len(used)} parsers"


def reconcile(tree):
    checks = tree.names("Check")
    if RECONCILE not in tree.paths:
        raise Unreadable(f"{RECONCILE}: not there")
    s = tree.source(RECONCILE)
    toks = without_cfg_test(s.toks)
    failures, n = [], 0
    for i, t in enumerate(toks):
        if matches(toks, i, ["Check", "::", lambda x: x.kind == "ident"]):
            n += 1
            name = checks.get(toks[i + 2].text)
            if name is None or not (name.startswith("lock.") or name == "identity.material"):
                failures.append(f"{s.at(t)}: refuses by Check::{toks[i + 2].text}, which is no lock check")
    if not n:
        failures.append(f"{RECONCILE}: names no Check: the policy reads nothing")
    return failures, f"{n} checks named"


def fuzzing(tree):
    failures, n = [], 0
    for s in tree.sources():
        for attrs, tok in s.items()[1]:
            i = s.toks.index(tok)
            if s.toks[i + 1].text == "fuzzing":
                n += 1
                if GATE not in attrs:
                    failures.append(f"{s.at(tok)}: `mod fuzzing` without #[{GATE}]")
    if not n:
        failures.append("crates/: no `mod fuzzing`: the policy reads nothing")
    return failures, f"{n} fuzzing modules"


def exit_codes(tree):
    if ERRORS not in tree.paths:
        raise Unreadable(f"{ERRORS}: not there")
    s = tree.source(ERRORS)
    codes = {}
    for fn in s.fns("exit_code"):
        body, pending = s.toks[fn.open : fn.close], []
        for i, t in enumerate(body):
            if matches(body, i, ["KmError", "::", lambda x: x.kind == "ident"]):
                pending.append(body[i + 2].text)
            elif t.text == "=>" and i + 1 < len(body) and body[i + 1].kind == "number":
                codes.update(dict.fromkeys(pending, int(body[i + 1].text)))
                pending = []
    if not codes:
        return [f"{ERRORS}: no `KmError::… => code` in fn exit_code"], "no exit codes"
    failures, n = [], 0
    for src in tree.src():
        for c in src.comments:
            for m in DOCUMENTED_CODE.finditer(c.text):
                name, said = m.group(1), int(m.group(2))
                if name in codes:
                    n += 1
                    if said != codes[name]:
                        line = src.line(c) + c.text.count("\n", 0, m.start())
                        failures.append(f"{src.rel}:{line}: `{name}` ({said}), but it exits {codes[name]}")
    if not n:
        failures.append("crates/*/src: no documented exit code: the policy reads nothing")
    return failures, f"{n} documented codes"


def check(root):
    """Each policy's (name, failures, summary)."""
    tree = Tree(root)
    fns = fn_index(tree)
    return [
        ("skip", *skip(tree)),
        ("harness", *harness(tree)),
        ("untraced", *untraced(tree)),
        ("units", *units(tree, fns)),
        ("held", *held(tree, fns)),
        ("malformed", *malformed(tree)),
        ("reconcile", *reconcile(tree)),
        ("fuzzing", *fuzzing(tree)),
        ("exit-codes", *exit_codes(tree)),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root", type=pathlib.Path)
    args = parser.parse_args()
    try:
        results = check(args.root)
    except Unreadable as e:
        print(f"source-lint: {e}", file=sys.stderr)
        return 2
    failed = False
    for name, failures, summary in results:
        print(f"{name}: {summary}")
        for f in failures:
            print(f"source-lint: {name}: {f}", file=sys.stderr)
        failed = failed or bool(failures)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
