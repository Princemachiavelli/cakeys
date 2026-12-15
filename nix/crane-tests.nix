# CI test-slice derivations for the crane build (nix/package-crane.nix): `tests.build` compiles
# every test binary once (in `mutantsProfile`, reusing `mutantsDeps`) and records nextest's test
# list; `tests.slices` runs each partition against those binaries and holds each slice to its own
# test count (`checks.tests-1`, `checks.tests-2`; .github/workflows/checks.yml).
{
  lib,
  craneLib,
  stdenv,
  cargo-nextest,
  common,
  base,
  testEnv,
  runner,
  xtask,
  mutantsProfile,
  mutantsDeps,
}:
let
  # Every derivation of the split has the check phase's environment, the tokens set up before the
  # build too, so cargo's fingerprints match and a slice compiles nothing. They build in the
  # mutation gate's profile (`mutantsProfile`: the debug build without debuginfo, its dependencies
  # optimised), not in release: the test binaries compile in a fraction of the time, and the
  # dependencies are `mutantsDeps`, built once per Cargo.lock for the gate's unit tier too. The
  # release build users get is packages.cakeys; packages.cakeys-crane tests that.
  testsArgs =
    base
    // testEnv
    // {
      CARGO_PROFILE = mutantsProfile;
      nativeBuildInputs = base.nativeBuildInputs ++ common.args.nativeCheckInputs ++ [ cargo-nextest ];
      ${runner} = "bash ${./test-tokens.sh}";
      preBuild = common.args.preCheck;
    };
  testSlices = 2;

  # Every test binary, and cargo-nextest's list of their tests, which checks.test-count and
  # checks.claims read. The build itself first, as the check phase follows it: a build of the
  # tests alone leaves no p11-fault module (the cdylib that exports C_GetFunctionList) in target/,
  # and the fault suites load it from there.
  testsBuild = craneLib.mkCargoDerivation (
    testsArgs
    // {
      pnameSuffix = "-tests-build";
      cargoArtifacts = mutantsDeps;
      buildPhaseCargoCommand = ''
        cargoWithProfile build ${base.cargoExtraArgs}
        cargo nextest list ''${CARGO_PROFILE:+--cargo-profile $CARGO_PROFILE} ${base.cargoExtraArgs} \
          --message-format json >$TMPDIR/nextest-list.json
      '';
      installPhaseCommand = ''
        mkdir -p $out
        cp $TMPDIR/nextest-list.json $out/
      '';
    }
  );

  # Slice `k` of `testSlices`: its tests run on testsBuild's binaries, and held to its own slice of
  # the list, as the check phase holds the whole run. Not on darwin: its sandbox builds in a new
  # directory each time (Linux's is always /build), and the binaries' CARGO_MANIFEST_DIR, which
  # the tests read docs and fixtures by, would name testsBuild's. There a slice builds its own.
  testsSlice =
    k:
    let
      slice = "slice:${toString k}/${toString testSlices}";
      reuse = stdenv.hostPlatform.isLinux;
    in
    craneLib.mkCargoDerivation (
      testsArgs
      // {
        pnameSuffix = "-tests-${toString k}";
        cargoArtifacts = if reuse then testsBuild else mutantsDeps;
        doInstallCargoArtifacts = false;
        buildPhaseCargoCommand =
          lib.optionalString (!reuse) ''
            cargoWithProfile build ${base.cargoExtraArgs}
          ''
          + ''
            cargo nextest run ''${CARGO_PROFILE:+--cargo-profile $CARGO_PROFILE} ${base.cargoExtraArgs} \
              --partition ${slice} --no-fail-fast --no-tests=fail --show-progress none
            cargo nextest list ''${CARGO_PROFILE:+--cargo-profile $CARGO_PROFILE} ${base.cargoExtraArgs} \
              --partition ${slice} --message-format json >$TMPDIR/nextest-list.json
            ${xtask}/bin/xtask test-count --root . --list $TMPDIR/nextest-list.json \
              --junit ''${CARGO_TARGET_DIR:-target}/nextest/default/junit.xml --skips "$CAKEYS_SKIP_LOG" \
              | tee $TMPDIR/test-count.txt
          '';
        installPhaseCommand = ''
          mkdir -p $out
          cp $TMPDIR/test-count.txt $out/
        '';
      }
    );
in
{
  build = testsBuild;
  slices = map testsSlice (lib.range 1 testSlices);
}
