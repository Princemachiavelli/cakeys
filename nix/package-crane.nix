# cakeys, caprobe and camigrate built with crane: the dependencies once per Cargo.lock
# (`buildDepsOnly`), reused by this build, its tests, clippy and their reruns, so a source change
# rebuilds only the workspace's own crates. `nix flake check` uses it (checks.nix), and
# packages.cakeys is it without the check phase (`unchecked`). The source, outputs, patches,
# features and test environment are in nix/package-common.nix.
{
  lib,
  callPackage,
  craneLib,
  rustc,
  stdenv,
  cargo-mutants,
  cargo-nextest,
  python3,
  # The toolchain at Cargo.toml's rust-version (pkgs.nix), for `msrv`.
  msrvToolchain,
  # The OASIS PKCS#11 headers' directory (the flake input pkcs11-oasis), which caprobe's
  # baseline test reads through $PKCS11_HEADERS in every build that runs tests.
  pkcs11Headers,
  # The newer kryoptic and swtpm (pkgs.nix), which the tests run on.
  kryoptic,
  swtpm,
  # See nix/package-common.nix.
  withTpm2 ? null,
}:
let
  common = callPackage ./package-common.nix (
    { inherit kryoptic swtpm; } // lib.optionalAttrs (withTpm2 != null) { inherit withTpm2; }
  );
  source = common.args.src;
  features = "--features ${lib.concatStringsSep "," common.features}";
  scope = lib.escapeShellArgs (
    common.cargoScope ++ lib.optional common.noDefaultFeatures "--no-default-features"
  );

  # The cryptoki patches (nix/package-common.nix), on crane's checkout of the rust-cryptoki
  # repository the lock names (a git source: the patches are relative to its cryptoki/ crate).
  cargoVendorDir = craneLib.vendorCargoDeps {
    src = source;
    overrideVendorGitCheckout =
      ps: drv:
      if lib.any (p: p.name == "cryptoki" && p.version == common.cryptoki.version) ps then
        drv.overrideAttrs (old: {
          patches = (old.patches or [ ]) ++ common.cryptoki.patches;
          patchFlags = [
            "-p1"
            "-d"
            "cryptoki"
          ];
        })
      else
        drv;
  };

  # cargo's target runner, as an environment variable: what wraps every test process.
  runner = "CARGO_TARGET_${stdenv.hostPlatform.rust.cargoEnvVarTarget}_RUNNER";

  # What the dependencies' build and every build on it share. Unit tests live in every crate,
  # not just the tools (the default members).
  base = {
    inherit (common.args)
      pname
      version
      nativeBuildInputs
      buildInputs
      ;
    src = source;
    inherit cargoVendorDir;
    # What nixpkgs' Rust builder sets: libsqlite3-sys links the system sqlite (buildInputs).
    LIBSQLITE3_SYS_USE_PKG_CONFIG = 1;
    strictDeps = true;
    cargoExtraArgs = "--locked ${scope} ${features}";
  };
  cargoArtifacts = craneLib.buildDepsOnly base;
  # What only a build that runs tests needs: the OASIS headers caprobe's baseline test reads.
  # Not in `base`, so the dependency builds do not depend on them.
  testEnv.PKCS11_HEADERS = pkcs11Headers;

  # The check phase's test command, narrowed by a nextest filter (the spec-coverage report).
  cargoTestCommandFor =
    filter:
    "cargo nextest run \${CARGO_PROFILE:+--cargo-profile $CARGO_PROFILE} ${base.cargoExtraArgs}"
    + " --no-fail-fast --no-tests=fail --show-progress none -E ${lib.escapeShellArg filter}";

  # The repository's checks (crates/xtask, `cargo xtask`), built alone with its own few
  # dependencies: what the checks of checks.nix and the mutation gate run.
  xtask =
    let
      args = base // {
        pname = "cakeys-xtask";
        buildInputs = [ ];
        cargoExtraArgs = "--locked --package xtask";
        # Its tests run with every crate's, in the check phase below.
        doCheck = false;
      };
    in
    craneLib.buildPackage (args // { cargoArtifacts = craneLib.buildDepsOnly args; });

  # What a nextest run ran and skipped, per test binary, against cargo-nextest's list of the tests
  # the run's cargo arguments build, every test a macro makes included (`cargo xtask test-count
  # --junit`): it fails when a binary ran other tests than its list has. The list is written to
  # `list`. `filter` narrows a run (or null): the counts alone.
  testCount = filter: list: ''
    cargo nextest list ''${CARGO_PROFILE:+--cargo-profile $CARGO_PROFILE} ${base.cargoExtraArgs} \
      --message-format json ${
        lib.optionalString (filter != null) "-E ${lib.escapeShellArg filter}"
      } >${list}
    ${xtask}/bin/xtask test-count --root . --list ${list} \
      --junit ''${CARGO_TARGET_DIR:-target}/nextest/default/junit.xml --skips "$CAKEYS_SKIP_LOG" \
      ${lib.optionalString (filter != null) "--partial"}
  '';
  # Whether this build has every feature (tpm2): the test list that checks.test-count and
  # checks.claims hold to the manifest and the register is the full build's; a build without
  # tpm2 (darwin) lists fewer tests, and those checks report it instead.
  fullFeatures = !common.noDefaultFeatures;

  # Without the `tpm2` and `ykcs11` features: the tools build without tpm2-tss and sqlite (their
  # own dependency set).
  minimal = base // {
    pname = "cakeys-minimal";
    buildInputs = [ ];
    cargoExtraArgs = "--locked --no-default-features --features cakeys/patched-cryptoki,caprobe/patched-cryptoki,camigrate/patched-cryptoki";
    doCheck = false;
  };

  craneMutants = import ./crane-mutants.nix {
    inherit
      lib
      craneLib
      cargo-mutants
      cargo-nextest
      python3
      common
      base
      testEnv
      runner
      xtask
      ;
  };
  inherit (craneMutants) mutantsProfile mutantsDeps;

  craneTests = import ./crane-tests.nix {
    inherit
      lib
      craneLib
      stdenv
      cargo-nextest
      common
      base
      testEnv
      runner
      xtask
      mutantsProfile
      mutantsDeps
      ;
  };

  craneReports = import ./crane-reports.nix {
    inherit
      craneLib
      rustc
      cargo-nextest
      common
      base
      testEnv
      cargoArtifacts
      runner
      cargoTestCommandFor
      testCount
      ;
  };
in
craneLib.buildPackage (
  common.args
  // base
  // testEnv
  // {
    doCheck = true;
    inherit cargoArtifacts;
    # cargo-nextest: one process per test, each through nix/test-tokens.sh (cargo's target
    # runner), which gives it a token set of its own: the suites run in parallel, and no test
    # sees what another left on a token. The coverage report runs them the same way, as does
    # the mutation report with the token suites.
    nativeBuildInputs = base.nativeBuildInputs ++ [ cargo-nextest ];
    ${runner} = "bash ${./test-tokens.sh}";
    cargoTestCommand = "cargo nextest run \${CARGO_PROFILE:+--cargo-profile $CARGO_PROFILE}";
    # No progress bar: the build log is not a terminal, whatever nextest sees. A run with no
    # test fails (it is nextest's default, said here).
    cargoTestExtraArgs = "--no-fail-fast --no-tests=fail --show-progress none";
    # Each test binary's run and skipped counts in the log, and a failure where a binary ran
    # other tests than its list has (docs/DEVELOPMENT.md, "Testing"). The list is an output of its
    # own, `testlist`; checks.test-count and checks.claims read the slices' list (`tests.build`).
    outputs = common.args.outputs ++ lib.optional common.canCheck "testlist";
    postCheck = lib.optionalString common.canCheck ''
      mkdir -p $testlist
      ${testCount null "$testlist/nextest-list.json"}
    '';
    # The check phase holds spec-coverage/cakeys.toml to the baseline and manual.toml from its
    # own `used` rows; regenerating them from a traced run is the spec-coverage report below.
    passthru = {
      inherit xtask fullFeatures;
      inherit (craneMutants)
        mutantsDeps
        mutants-scopes
        mutants
        mutantsOf
        mutantsTier
        ;
      inherit (craneReports) spec-coverage coverage;
      # The check phase in slices (nix/crane-tests.nix): `tests.build` and `tests.slices`, one per CI job.
      tests = craneTests;
      # What packages.cakeys ships (pkgs.nix; the NixOS module's default and the apps too): this
      # build without its check phase, on the same dependency artifacts, so what users run is what
      # every check and CI job builds, and its first use runs no token suite.
      unchecked = craneLib.buildPackage (
        common.args
        // base
        // {
          inherit cargoArtifacts;
          doCheck = false;
          # The cryptoki version and patches, and the features that need them, for builds outside
          # Nix: scripts/local-tests.sh reads them with `nix eval --json .#cakeys.patchedCryptoki`,
          # so its lists are these, not a copy. Each patch interpolated: a store path of its own,
          # which `nix eval` copies there, where a path value would print as a place in the
          # flake's source that need not exist on disk.
          passthru.patchedCryptoki = {
            inherit (common.cryptoki) version;
            patches = map (p: "${p}") common.cryptoki.patches;
            inherit (common) features;
          };
        }
      );
      # Clippy with -D warnings over every target: the workspace lints (Cargo.toml
      # [workspace.lints]: unsafe_code deny, clippy::pedantic with one blanket allow) travel with
      # every build, editor and this check.
      clippy = craneLib.cargoClippy (
        base
        // {
          inherit cargoArtifacts;
          cargoClippyExtraArgs = "--all-targets -- -D warnings";
        }
      );
      # rustdoc over every crate, private items included, warnings as errors: a doc link that no
      # longer resolves fails here. (Evidence tags in doc comments are written `\[run\]`.)
      doc = craneLib.cargoDoc (
        base
        // {
          inherit cargoArtifacts;
          cargoDocExtraArgs = "--no-deps --document-private-items";
          RUSTDOCFLAGS = "-D warnings";
        }
      );
      # Every target checked with the toolchain at Cargo.toml's rust-version, the dependencies
      # built with it too: the minimum the workspace states is one it builds with.
      msrv =
        let
          craneMsrv = craneLib.overrideToolchain (_: msrvToolchain);
          args = base // {
            pnameSuffix = "-msrv";
          };
        in
        craneMsrv.mkCargoDerivation (
          args
          // {
            cargoArtifacts = craneMsrv.buildDepsOnly args;
            buildPhaseCargoCommand = "cargo check --release --all-targets ${base.cargoExtraArgs}";
            doInstallCargoArtifacts = false;
            installPhaseCommand = "mkdir -p $out";
          }
        );
      minimal = craneLib.buildPackage (minimal // { cargoArtifacts = craneLib.buildDepsOnly minimal; });
    };
  }
)
