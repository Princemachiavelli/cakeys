"""nix/source-lint.py's own tests, on small trees written for each (checks.source-lint runs them
first). Each starts from a tree where every policy holds, and breaks one.

Usage: python3 -I nix/source-lint-tests.py [SCRIPT]. SCRIPT, nix/source-lint.py by default, is the
script under test (with nix/rust-lexer.py beside it): a changed copy shows which test holds which
policy.
"""

import pathlib
import subprocess
import sys
import tempfile
import textwrap
import unittest

SCRIPT = pathlib.Path(sys.argv.pop(1) if len(sys.argv) > 1 else pathlib.Path(__file__).with_name("source-lint.py"))
# Read-only in the Nix sandbox, and no file to leave in a checkout.
sys.dont_write_bytecode = True

RULES = ["placement", "locator-free"]
HELD = "".join(f'[{r}]\ntests = ["crates/cli/tests/t.rs held_{r.replace("-", "_")}"]\n\n' for r in RULES)
CAMIGRATE_HELD = '[placement]\nnot-met = "nothing lands"\n\n[locator-free]\ntests = ["crates/cli/tests/t.rs held_placement"]\n'

# A tree where every policy holds, each with one subject at least.
TREE = {
    "crates/test-skip.rs": 'pub fn skip(name: &str) { eprintln!("skipping {name}"); }\n',
    "crates/core/src/check.rs": """
        macro_rules! names { ($($t:tt)*) => {}; }
        names! {
            /// A rule.
            Rule {
                /// Placed.
                Placement = "placement",
                LocatorFree = "locator-free",
            }
        }
        names! {
            Check {
                LockSpec = "lock.spec",
                IdentityMaterial = "identity.material",
                ChainLength = "chain.length",
            }
        }
    """,
    "crates/core/src/error.rs": """
        impl KmError {
            /// `Conflict` (13) when it differs, `NotFound` (11) when it is gone.
            pub fn exit_code(&self) -> u8 {
                match self {
                    KmError::HashMismatch { .. } => 10,
                    KmError::NotFound(_) | KmError::Gone(_) => 11,
                    KmError::Conflict(_) => 13,
                }
            }
        }
    """,
    "crates/core/src/reconcile.rs": """
        fn f() -> Reason { Reason::check(Check::LockSpec, "") }
        fn g() { let c = Check::IdentityMaterial; }
        #[cfg(test)]
        mod tests {
            fn t() { assert_fires(&x, Check::ChainLength); }
        }
    """,
    "crates/core/src/chain.rs": 'fn p() { KmError::Conflict(Reason::malformed("not DER")); }\n',
    "crates/tpm2-pkcs11/src/attest/esys.rs": 'fn p() { Reason::malformed("blob"); }\n',
    "crates/tpm2-pkcs11/src/attest/vendor.rs": 'fn p() { Reason::malformed("certify"); }\n',
    "crates/core/src/lib.rs": """
        /// The entry points.
        #[cfg(any(test, feature = "fuzzing", kani))]
        pub mod fuzzing;
        // Reason::malformed("in a comment") and `Conflict` (13).
        const S: &str = "Reason::malformed(";
        #[cfg(test)]
        mod tests {
            fn t() { Reason::malformed("a test's"); }
        }
    """,
    "crates/cli/tests/common/mod.rs": """
        pub const FTPM_OPT_IN: OptIn<2> =
            OptIn { vars: ["CAKEYS_FTPM_MODULE", "CAKEYS_FTPM_PROFILE"], require: "CAKEYS_FTPM_REQUIRE" };
        impl std::ops::Deref for Env { type Target = Suite; }
        pub fn module() -> String { std::env::var("CAKEYS_FTPM_MODULE").unwrap() }
        pub const P256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        pub fn fixed() -> bool { std::os::raw::c_ulong::from(KeyType::SHA384_HMAC) == 0x2c }
    """,
    "crates/cli/tests/t.rs": """
        // A comment may quote "skipping", env!("CARGO_BIN_EXE_cakeys") and fault_shim().
        const S: &str = "the CARGO_BIN_EXE_ variables, and skipping";
        #[test]
        fn held_placement() {}
        #[test]
        fn held_locator_free() {}
        #[test]
        fn traced_shim() { let s = fault_shim(); }
        #[test]
        fn fires_placement() { assert_eq!(e.rule(), Some(Rule::Placement)); }
        #[test]
        fn fires_locator_free() { assert_eq!(row.rule.as_deref(), Some("locator-free")); }
        #[test]
        fn fires_chain_length() { assert_fires(&e, Check::ChainLength); }
    """,
    "crates/cli/tests/fault.rs": "#[test]\nfn any() { let s = fault_shim(); }\n",
    "crates/cli/tests/fault_matrix/cakeys.toml": """
        [[unit]]
        rule = "placement"
        test = "fires_placement"
        why = "no cell can"

        [[unit]]
        rule = "locator-free"
        test = "fires_locator_free"
        why = "no cell can"

        [[unit]]
        rule = "chain.length"
        test = "fires_chain_length"
        why = "no cell can"
    """,
    "crates/cli/tests/rules.toml": HELD,
    "crates/camigrate/tests/rules.toml": CAMIGRATE_HELD,
    "nix/test-tokens.sh": "case $suite/$test in\nfault/* | t/traced_shim) untraced=1 ;;\nesac\n",
}


def write(root, files):
    for rel, text in files.items():
        p = pathlib.Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))


def run(root):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(root)], capture_output=True, text=True)


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.dir.name)
        write(self.root, TREE)

    def tearDown(self):
        self.dir.cleanup()

    def passes(self):
        got = run(self.root)
        self.assertEqual(got.returncode, 0, got.stderr)
        return got.stdout

    def fails(self, files, *said):
        """The tree with `files` written over it fails, saying each of `said`."""
        write(self.root, files)
        got = run(self.root)
        self.assertEqual(got.returncode, 1, got.stdout + got.stderr)
        for s in said:
            self.assertIn(s, got.stderr)
        return got.stderr

    def append(self, rel, text):
        return {rel: textwrap.dedent(TREE[rel]) + textwrap.dedent(text)}


class Holds(Case):
    def test_the_tree_passes_and_counts_each_subject(self):
        out = self.passes()
        for line in [
            "skip: 1 skip helper",
            "untraced: 1 tests",
            "units: 3 unit rows",
            "held: 3 tests named",
            "malformed: 3 parsers",
            "reconcile: 2 checks named",
            "fuzzing: 1 fuzzing modules",
            "exit-codes: 3 documented codes",
        ]:
            self.assertIn(line, out)

    def test_a_source_it_cannot_read_is_exit_2(self):
        write(self.root, {"crates/cli/tests/u.rs": 'fn t() { let s = "no end; }\n'})
        self.assertEqual(run(self.root).returncode, 2)


class Skip(Case):
    def test_a_skip_of_its_own_fails(self):
        self.fails(self.append("crates/cli/tests/t.rs", 'fn s() { eprintln!("skipping s: no module"); }\n'), "t.rs:")

    def test_a_raw_string_counts(self):
        self.fails({"crates/a/src/lib.rs": 'fn s() { eprintln!(r"skipping"); }\n'}, "skip: crates/a/src/lib.rs:1")

    def test_no_helper_fails(self):
        self.fails({"crates/test-skip.rs": "pub fn skip() {}\n"}, "no skip message")


class Harness(Case):
    def test_each_copy_outside_common_fails(self):
        copies = {
            "impl std::ops::Deref for Mine {}": "own Deref",
            "impl Deref for Mine {}": "own Deref",
            'fn p() { Command::new("tpm2_ptool"); }': "raw tpm2_ptool",
            'fn b() { env!("CARGO_BIN_EXE_cakeys"); }': "bypassing Run",
            "const O: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];": "P-256 OID",
            'fn m() { std::env::var_os("CAKEYS_KRYOPTIC_MODULE"); }': "read past the gate",
        }
        for copy, said in copies.items():
            with self.subTest(copy):
                write(self.root, TREE)
                self.fails(self.append("crates/cli/tests/t.rs", copy + "\n"), said)

    def test_another_crates_tests_may_read_a_module(self):
        write(self.root, {"crates/b/tests/u.rs": 'fn m() { std::env::var("CAKEYS_TEST_MODULE"); }\n'})
        self.passes()

    def test_any_crates_own_hmac_check_or_opt_in_read_fails(self):
        own = "fn f() -> bool { c_ulong::from(KeyType::SHA384_HMAC) == 0x2c }\n"
        self.fails({"crates/b/tests/u.rs": own}, "HMAC key type checked again")
        write(self.root, {"crates/b/tests/u.rs": 'fn f() { std::env::var("CAKEYS_FTPM_PROFILE"); }\n'})
        self.fails({}, "opt-in variable CAKEYS_FTPM_PROFILE")

    def test_no_opt_in_fails(self):
        self.fails({"crates/cli/tests/common/mod.rs": "pub fn none() {}\n"}, "no OptIn")


class Untraced(Case):
    def test_a_shim_test_not_listed_fails(self):
        self.fails(
            self.append("crates/cli/tests/t.rs", "#[test]\nfn new_shim() { fault_shim(); }\n"),
            "add t/new_shim to nix/test-tokens.sh",
        )

    def test_a_shim_test_through_a_helper_of_its_file_fails(self):
        self.fails(
            self.append("crates/cli/tests/t.rs", "fn shimmed() -> String { fault_shim() }\n#[test]\nfn via() { shimmed(); }\n"),
            "add t/via to nix/test-tokens.sh",
        )

    def test_a_helper_or_a_file_a_suite_reaches_is_not_a_test(self):
        write(self.root, self.append("crates/cli/tests/t.rs", "fn helper() { fault_shim(); }\n"))
        write(self.root, {"crates/cli/tests/reference/x.rs": "#[test]\nfn deep() { fault_shim(); }\n"})
        self.passes()

    def test_no_case_or_no_shim_fails(self):
        self.fails({"nix/test-tokens.sh": "esac\n"}, "no `…) untraced=1 ;;` case")
        write(self.root, {"nix/test-tokens.sh": "case x in\nfault/* | t/*) untraced=1 ;;\nesac\n"})
        self.fails({}, "no test outside a whole untraced suite")


class Units(Case):
    def table(self, rule, test, why="no cell can"):
        return {"crates/cli/tests/fault_matrix/cakeys.toml": f'[[unit]]\nrule = "{rule}"\ntest = "{test}"\nwhy = "{why}"\n'}

    def test_a_unit_whose_test_names_another_rule_fails(self):
        self.fails(self.table("placement", "fires_locator_free"), "fn fires_locator_free does not name it")

    def test_a_check_is_named_in_assert_fires(self):
        write(self.root, self.append("crates/cli/tests/t.rs", "fn names_only() { let c = Check::ChainLength; }\n"))
        self.fails(self.table("chain.length", "names_only"), "in assert_fires")

    def test_a_missing_fn_an_unknown_rule_and_no_why_fail(self):
        self.fails(self.table("placement", "gone"), "no fn gone in crates/")
        self.fails(self.table("no-such", "fires_placement"), "no rule or check no-such")
        self.fails(self.table("placement", "fires_placement", why=" "), "no why")

    def test_a_name_in_a_comment_does_not_count(self):
        write(self.root, self.append("crates/cli/tests/t.rs", "fn commented() {\n    // Rule::Placement\n}\n"))
        self.fails(self.table("placement", "commented"), "does not name it")


class Held(Case):
    def test_a_rule_left_out_or_unknown_fails(self):
        self.fails({"crates/cli/tests/rules.toml": HELD.split("[locator-free]")[0]}, "no entry for the rule locator-free")
        self.fails({"crates/cli/tests/rules.toml": HELD + '[gone]\nnot-met = "x"\n'}, "gone: no rule of that name")

    def test_a_test_not_in_its_file_or_not_a_test_fails(self):
        moved = HELD.replace("t.rs held_placement", "fault.rs held_placement")
        self.fails({"crates/cli/tests/rules.toml": moved}, "no #[test] fn held_placement in crates/cli/tests/fault.rs")
        write(self.root, {"crates/cli/tests/rules.toml": HELD})
        write(self.root, {"crates/cli/tests/t.rs": TREE["crates/cli/tests/t.rs"].replace("#[test]\n        fn held_p", "fn held_p")})
        self.fails({}, "no #[test] fn held_placement")

    def test_an_entry_needs_tests_or_a_reason(self):
        for entry in ['tests = []', 'not-met = ""', 'tests = ["crates/cli/tests/t.rs held_placement"]\nnot-met = "x"']:
            with self.subTest(entry):
                self.fails({"crates/camigrate/tests/rules.toml": CAMIGRATE_HELD.replace('not-met = "nothing lands"', entry)})

    def test_a_missing_table_fails(self):
        (self.root / "crates/camigrate/tests/rules.toml").unlink()
        self.fails({}, "crates/camigrate/tests/rules.toml")


class Malformed(Case):
    def test_outside_a_parser_fails_and_an_unused_parser_fails(self):
        self.fails({"crates/a/src/lib.rs": 'fn p() { Reason::malformed("x"); }\n'}, "a/src/lib.rs:1: Reason::malformed")
        write(self.root, {"crates/a/src/lib.rs": ""})
        self.fails({"crates/core/src/chain.rs": "fn p() {}\n"}, "crates/core/src/chain.rs is listed in PARSERS")

    def test_only_cfg_test_ends_the_exemption(self):
        text = '#[cfg(test)]\nuse x;\nfn p() { Reason::malformed("x"); }\n'
        self.fails({"crates/a/src/lib.rs": text}, "a/src/lib.rs:3")


class Reconcile(Case):
    def test_a_check_that_is_no_lock_check_fails(self):
        text = TREE["crates/core/src/reconcile.rs"] + "\nfn h() { Check::ChainLength; Check::Unknown; }\n"
        self.fails({"crates/core/src/reconcile.rs": text}, "Check::ChainLength, which is no lock check", "Check::Unknown")

    def test_none_named_fails(self):
        self.fails({"crates/core/src/reconcile.rs": "fn f() {}\n"}, "names no Check")


class Fuzzing(Case):
    def test_an_ungated_or_otherwise_gated_module_fails(self):
        for gate in ["", "#[cfg(test)]\n", '#[cfg(any(test, feature = "fuzzing"))]\n']:
            with self.subTest(gate):
                self.fails({"crates/a/src/lib.rs": f"{gate}pub(crate) mod fuzzing {{}}\n"}, "mod fuzzing` without")

    def test_the_gate_among_other_attributes_holds(self):
        write(self.root, {"crates/a/src/lib.rs": '#[cfg(any(test, feature = "fuzzing", kani))]\n#[doc(hidden)]\nmod fuzzing {}\n'})
        self.assertIn("fuzzing: 2 fuzzing modules", self.passes())

    def test_none_fails(self):
        self.fails({"crates/core/src/lib.rs": "mod other;\n"}, "no `mod fuzzing`")


class ExitCodes(Case):
    def test_a_wrong_code_fails_and_a_name_that_is_no_variant_is_not_read(self):
        text = "fn f() {}\n/// `Conflict` (14), `Other` (99).\nfn g() {}\n"
        self.fails({"crates/a/src/lib.rs": text}, "crates/a/src/lib.rs:2: `Conflict` (14), but it exits 13")
        write(self.root, {"crates/a/src/lib.rs": "/// `Conflict` (13), `Gone` (11), `Other` (99).\n"})
        self.assertIn("exit-codes: 5 documented codes", self.passes())

    def test_none_fails(self):
        write(self.root, {"crates/core/src/lib.rs": '#[cfg(any(test, feature = "fuzzing", kani))]\npub mod fuzzing;\n'})
        self.fails({"crates/core/src/error.rs": TREE["crates/core/src/error.rs"].replace("`Conflict` (13)", "").replace("`NotFound` (11)", "")}, "no documented exit code")


if __name__ == "__main__":
    unittest.main()
