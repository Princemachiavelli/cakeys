"""Every source file of the workspace is in a tier of the mutation gate or is left out with a
reason (checks.mutants-scopes). The tiers and the reasons are in nix/mutants-scopes.toml.

The check fails in these cases:
- A source file of a workspace crate (a `.rs` file under the `src` directory of a member that
  Cargo.toml's `workspace.members` lists) is in no scope and is not left out. A new crate, a new
  file, and the new name of a renamed file fail this way.
- A file is in two scopes, or is both in a scope and left out.
- A pattern of a scope or of `left-out` matches no source file of the workspace. The old name of
  a renamed file, or a deleted file, fails this way.
- A scope names a package that is not a workspace crate, or a file outside that package.
- A part of a scope's `re` (the regular expression split at each `|`) matches no function of the
  scope's files. A function is matched by its name (`find`) and by its type's name with `::`
  (`Draft::`), as cargo-mutants names a mutant. The old name of a renamed function fails this way.
- A `left-out` entry has an empty reason.

The function names come from the source tokens (nix/rust-lexer.py, so not from comments or
strings) with every `#[cfg(test)]` item removed (cargo-mutants does not mutate test code), not
from a parser: every `fn` name, and the type of every `impl` block.

Usage: python3 -I nix/mutants-scopes.py ROOT. Prints each failure and exits 1 if there is one,
and exits 2 when nix/mutants-scopes.toml or a Cargo.toml cannot be read. Its tests are
nix/mutants-scopes-tests.py.
"""

import importlib.util
import pathlib
import re
import sys
import tomllib

SCOPES = "nix/mutants-scopes.toml"
TIERS = ("unit", "tokens")
SCOPE_KEYS = {"package", "files", "re", "name"}
# The attribute of an item that only the tests compile, as tokens.
CFG_TEST = ["#", "[", "cfg", "(", "test", ")", "]"]
# What an item's `impl` comes after (or nothing: the file's start). An `impl` after anything
# else is a type's (`-> impl Iterator`, `f: impl Fn()`).
ITEM_START = {"{", "}", ";", "]"}

# Read-only in the Nix sandbox, and no file to leave in a checkout.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("rust_lexer", pathlib.Path(__file__).with_name("rust-lexer.py"))
rust_lexer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rust_lexer)


class Bad(Exception):
    """Input that the check cannot read: exit 2."""


def glob_regex(pattern):
    """A path pattern as a regular expression: `**/` is any number of directories, `*` any part
    of one name, `?` one character of a name."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def read_toml(path):
    try:
        return tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise Bad(f"{path}: {e}") from None


def crates(root):
    """The workspace members: package name -> the member's directory, relative to ROOT."""
    members = read_toml(root / "Cargo.toml").get("workspace", {}).get("members", [])
    out = {}
    for member in members:
        name = read_toml(root / member / "Cargo.toml").get("package", {}).get("name")
        if not name:
            raise Bad(f"{member}/Cargo.toml: no package name")
        out[name] = member.rstrip("/")
    return out


def sources(root, members):
    """Every `.rs` file under each member's `src` directory, relative to ROOT."""
    return sorted(p.relative_to(root).as_posix() for d in members.values() for p in (root / d / "src").rglob("*.rs"))


def without_tests(toks):
    """A source's tokens (comments left out) with each `#[cfg(test)]` item removed, from the
    attribute to the `}` that closes the item's first `{`, or to the first `;` of an item that has
    no body. An item inside a module removes only that item, so the functions after it stay."""
    texts = [t.text if t.kind == "punct" or t.kind == "ident" else None for t in toks]
    out, i = [], 0
    while i < len(toks):
        if texts[i : i + len(CFG_TEST)] != CFG_TEST:
            out.append(toks[i])
            i += 1
            continue
        j = i + len(CFG_TEST)
        while j < len(toks) and texts[j] not in ("{", ";"):
            j += 1
        if j < len(toks) and texts[j] == "{":
            depth = 0
            for j in range(j, len(toks)):
                depth += {"{": 1, "}": -1}.get(texts[j], 0)
                if depth == 0:
                    break
        i = j + 1
    return out


def impl_type(toks, i):
    """The type of the `impl` block whose `impl` is `toks[i]`, or None: `impl Type`, `impl<T>
    Type<T>`, `impl Trait for Type`, the last segment of the type's path."""
    j = i + 1
    if j < len(toks) and toks[j].text == "<":
        depth = 0
        for j in range(j, len(toks)):
            depth += {"<": 1, ">": -1}.get(toks[j].text, 0)
            if depth == 0:
                break
        j += 1

    def last_segment(k):
        if k < len(toks) and toks[k].text == "::":
            k += 1
        if k >= len(toks) or toks[k].kind != "ident":
            return None
        while k + 2 < len(toks) and toks[k + 1].text == "::" and toks[k + 2].kind == "ident":
            k += 2
        return toks[k].text.removeprefix("r#")

    for k in range(j, len(toks)):
        if toks[k].text in ("{", ";"):
            break
        if toks[k].kind == "ident" and toks[k].text == "for":
            found = last_segment(k + 1)
            if found:
                return found
            break
    return last_segment(j)


def functions(root, files):
    """The names that a part of `re` may match in these files: each `fn` name and each `Type::`
    of an `impl` block, with every `#[cfg(test)]` item removed."""
    names = set()
    for f in files:
        toks = rust_lexer.code_tokens((root / f).read_text(encoding="utf-8"))
        toks = rust_lexer.glue(without_tests(toks), ["::", "->"])
        for i, t in enumerate(toks):
            if t.kind != "ident":
                continue
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            if t.text == "fn" and nxt is not None and nxt.kind == "ident":
                names.add(nxt.text.removeprefix("r#"))
            elif t.text == "impl":
                before = i - 2 if i > 0 and toks[i - 1].text == "unsafe" else i - 1
                if before < 0 or toks[before].text in ITEM_START:
                    found = impl_type(toks, i)
                    if found:
                        names.add(f"{found}::")
    return names


def alternatives(regex):
    """The parts of a regular expression between the `|` signs that no group encloses."""
    parts, depth, start = [], 0, 0
    for i, c in enumerate(regex):
        if c == "(" and (i == 0 or regex[i - 1] != "\\"):
            depth += 1
        elif c == ")" and (i == 0 or regex[i - 1] != "\\"):
            depth -= 1
        elif c == "|" and depth == 0:
            parts.append(regex[start:i])
            start = i + 1
    return parts + [regex[start:]]


def check(root):
    """The failures, one line each."""
    data = read_toml(root / SCOPES)
    unknown = set(data) - {*TIERS, "left-out"}
    if unknown:
        raise Bad(f"{SCOPES}: unknown tables {sorted(unknown)}; the tiers are {list(TIERS)}, and `left-out`")
    members = crates(root)
    files = sources(root, members)
    failures = []
    # Each source file -> the scopes and left-out entries that take it.
    taken = {f: [] for f in files}

    for tier in TIERS:
        for i, scope in enumerate(data.get(tier, [])):
            label = f"[[{tier}]] {scope.get('name') or scope.get('package')}"
            if set(scope) - SCOPE_KEYS or not isinstance(scope.get("files"), list):
                raise Bad(f"{SCOPES}: {tier} scope {i + 1}: needs `package` and `files`, and may have `re` and `name` only")
            package = scope.get("package")
            if package not in members:
                failures.append(f"{label}: {package!r} is not a workspace crate (Cargo.toml, workspace.members)")
                continue
            matched = set()
            for pattern in scope["files"]:
                if not pattern.startswith(members[package] + "/"):
                    failures.append(f"{label}: {pattern} is not a file of {package} ({members[package]})")
                    continue
                hits = [f for f in files if glob_regex(pattern).match(f)]
                if not hits:
                    failures.append(f"{label}: {pattern} matches no source file (renamed or deleted?)")
                matched.update(hits)
            for f in matched:
                taken[f].append(label)
            if "re" in scope:
                names = functions(root, sorted(matched))
                for part in alternatives(scope["re"]):
                    if not any(re.search(part, n) for n in names):
                        failures.append(f"{label}: re part {part!r} matches no function in {sorted(matched)} (renamed or moved?)")

    for pattern, why in data.get("left-out", {}).items():
        if not isinstance(why, str) or not why.strip():
            failures.append(f'[left-out] "{pattern}": needs a reason')
        hits = [f for f in files if glob_regex(pattern).match(f)]
        if not hits:
            failures.append(f'[left-out] "{pattern}" matches no source file (renamed or deleted?)')
        for f in hits:
            taken[f].append("[left-out]")

    for f, by in taken.items():
        if not by:
            failures.append(f"{f}: in no scope of a tier and not left out: add it to a scope, or to [left-out] with the reason")
        elif len(by) > 1:
            failures.append(f"{f}: taken more than once, by {', '.join(by)}")
    return failures, len(files)


def main():
    if len(sys.argv) != 2:
        print("usage: python3 -I nix/mutants-scopes.py ROOT", file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1])
    try:
        failures, count = check(root)
    except Bad as e:
        print(f"mutants-scopes: {e}", file=sys.stderr)
        return 2
    for line in failures:
        print(f"mutants-scopes: {line}")
    if failures:
        print(f"mutants-scopes: {len(failures)} failures ({SCOPES})")
        return 1
    print(f"mutants-scopes: each of the {count} source files is in one scope or left out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
