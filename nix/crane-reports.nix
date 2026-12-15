# Report derivations for the crane build (nix/package-crane.nix): `spec-coverage` (traced
# PKCS#11 specification coverage) and `coverage` (LLVM line/region/function coverage).
{
  craneLib,
  rustc,
  cargo-nextest,
  common,
  base,
  testEnv,
  cargoArtifacts,
  runner,
  cargoTestCommandFor,
  testCount,
}:
{
  # Coverage as data (docs/PLAN.md A1, docs/CAPROBE.md "Coverage"): the suites again with every
  # module behind a tracing p11-fault (nix/test-tokens.sh), then spec-coverage/cakeys.toml
  # regenerated from that trace, with the tests behind each used row (coverage-report.txt). A
  # report, never a check, so no check build pays for a second traced pass: `nix build
  # .#spec-coverage`, then copy result/cakeys.toml over spec-coverage/cakeys.toml. Traced on a
  # pass of its own: the check phase keeps every test talking to its module directly (p11-fault
  # exports the 2.40 interface only).
  spec-coverage = craneLib.mkCargoDerivation (
    base
    // testEnv
    // {
      inherit cargoArtifacts;
      pnameSuffix = "-spec-coverage";
      doInstallCargoArtifacts = false;
      nativeBuildInputs = base.nativeBuildInputs ++ common.args.nativeCheckInputs ++ [ cargo-nextest ];
      preBuild = common.args.preCheck;
      ${runner} = "bash ${./test-tokens.sh}";
      # Not traced: the coverage test, and the fault suites (nix/test-tokens.sh leaves them
      # untraced, with the other tests it names). The test rewrites the file under
      # UPDATE_EXPECT=1: the file it replaces is this build's copy; copying the result over the
      # committed one is a change for review.
      buildPhaseCargoCommand = ''
        export CAKEYS_TRACE_DIR=$TMPDIR/coverage-trace
        ${cargoTestCommandFor "not (binary(fault) | binary(fault_matrix) | test(committed_coverage_is_generated_from_the_trace))"}
        ${testCount "not (binary(fault) | binary(fault_matrix) | test(committed_coverage_is_generated_from_the_trace))" "$TMPDIR/nextest-list.json"}
        unset CAKEYS_TRACE_DIR
        CAKEYS_COVERAGE_TRACE=$TMPDIR/coverage-trace UPDATE_EXPECT=1 \
          ${cargoTestCommandFor "test(committed_coverage_is_generated_from_the_trace)"}
      '';
      installPhaseCommand = ''
        mkdir -p $out
        cp spec-coverage/cakeys.toml $TMPDIR/coverage-trace/coverage-report.txt $out/
      '';
    }
  );

  # Line and region coverage of the whole test run, the token suites included: the tests
  # spawn instrumented binaries, so what a CLI test reaches inside cakeys, caprobe and
  # camigrate counts. Not a check (it rebuilds everything instrumented and passes whatever
  # the numbers are): `nix build .#coverage`, then read result/summary.txt (per file),
  # result/missing.txt (the uncovered line numbers of each file) and result/html/index.html
  # (each source file with its uncovered lines and regions marked) and
  # result/uncovered-functions.txt (the functions no test entered); result/lcov.info is the
  # same data for an editor or `genhtml` (docs/DEVELOPMENT.md).
  coverage = craneLib.cargoLlvmCov (
    base
    // testEnv
    // {
      # Nothing to reuse: the instrumented build shares no object with the plain one.
      cargoArtifacts = null;
      # The llvm-tools of this rustc's own LLVM: nixpkgs' rustc ships no llvm-tools-preview.
      LLVM_COV = "${rustc.llvmPackages.llvm}/bin/llvm-cov";
      LLVM_PROFDATA = "${rustc.llvmPackages.llvm}/bin/llvm-profdata";
      nativeBuildInputs = base.nativeBuildInputs ++ common.args.nativeCheckInputs ++ [ cargo-nextest ];
      # The token test environment, around the build phase: cargo-llvm-cov tests there, under
      # cargo-nextest with a token set per test, as the check phase does.
      preBuild = common.args.preCheck;
      ${runner} = "bash ${./test-tokens.sh}";
      cargoLlvmCovCommand = "nextest";
      cargoLlvmCovExtraArgs = "--no-report --no-fail-fast --no-tests=fail --show-progress none";
      postBuild = ''
        mkdir -p $out
        # Measure shipped product code only: exclude repo checks, fault shim, name tables,
        # coverage/baseline tooling, and test/fuzzing-only modules.
        ignore='(crates/(xtask|p11-fault|p11-names|test-support)/|crates/caprobe/src/(coverage|baseline)\.rs|crates/core/src/(testing|fuzzing)\.rs)'
        cargo llvm-cov report --release --ignore-filename-regex "$ignore" --lcov --output-path $out/lcov.info
        cargo llvm-cov report --release --ignore-filename-regex "$ignore" --summary-only > $out/summary.txt
        cargo llvm-cov report --release --ignore-filename-regex "$ignore" --show-missing-lines > $out/missing.txt
        cargo llvm-cov report --release --ignore-filename-regex "$ignore" --html --output-dir $out
        # The functions no test entered, by file. lcov counts each compiled copy of a function
        # on its own (the library's, each test binary's), so a function is uncovered only when
        # every copy of its demangled name has a zero count. (`::<_>` is a generic function's
        # uninstantiated record, not a function.)
        awk '/^SF:/ { f = substr($0, 4) } /^FNDA:/ { i = index($0, ","); print f "\t" substr($0, 6, i - 6) "\t" substr($0, i + 1) }' $out/lcov.info \
          | sed "s|^$PWD/||" | ${rustc.llvmPackages.llvm}/bin/llvm-cxxfilt \
          | awk -F '\t' '{ n[$1 "\t" $3] += $2 } END { for (k in n) if (n[k] == 0) print k }' \
          | { grep -v '::<_\(, _\)*>$' || true; } | sort > $out/uncovered-functions.txt
      '';
    }
  );
}
