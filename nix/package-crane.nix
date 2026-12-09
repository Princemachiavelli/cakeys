# cakeys, caprobe and camigrate built with crane: the dependencies once per Cargo.lock
# (`buildDepsOnly`), reused by this build, its tests, clippy and their reruns, so a source change
# rebuilds only the workspace's own crates. `nix flake check` uses it (checks.nix), and
# packages.cakeys is it without the check phase (`unchecked`). The source, outputs, patches,
# features and test environment are in nix/package-common.nix.
{
  lib,
  callPackage,
  craneLib,
  rustPlatform,
  runCommand,
  cargo,
  rustc,
  stdenv,
  cargo-mutants,
  cargo-nextest,
  python3,
  quint,
  # The toolchain at Cargo.toml's rust-version (pkgs.nix), for `msrv`.
  msrvToolchain,
  # The OASIS PKCS#11 headers' directory (the flake input pkcs11-oasis), which caprobe's
  # baseline test reads through $PKCS11_HEADERS in every build that runs tests.
  pkcs11Headers,
  # The newer kryoptic and swtpm (pkgs.nix), which the tests run on.
  kryoptic,
  swtpm,
  # Kani (nix/kani.nix), for `kani`; x86_64-linux only, null elsewhere.
  kani ? null,
  # See nix/package-common.nix.
  withTpm2 ? null,
  plugins ? [ ],
}:
let
  common = callPackage ./package-common.nix (
    { inherit kryoptic swtpm; } // lib.optionalAttrs (withTpm2 != null) { inherit withTpm2; }
  );
  workspaceDeps = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).workspace.dependencies // {
    cakeys.path = "crates/cli";
    caprobe.path = "crates/caprobe";
    camigrate.path = "crates/camigrate";
  };
  vendor = rustPlatform.importCargoLock {
    lockFile = ../Cargo.lock;
    allowBuiltinFetchGit = true;
  };
  pluginSource =
    if plugins == [ ] then
      null
    else
      runCommand "cakeys-with-plugins-source"
        {
          nativeBuildInputs = [ cargo ];
        }
        ''
          cp -r ${common.args.src}/. "$out"
          chmod -R u+w "$out"
          ${lib.concatMapStrings (
            plugin:
            let
              deps = (builtins.fromTOML (builtins.readFile (plugin.src + /Cargo.toml))).dependencies;
              replacements = lib.concatMapStrings (
                name:
                let
                  dep = deps.${name} or null;
                  path = workspaceDeps.${name}.path;
                in
                lib.optionalString (builtins.isAttrs dep && dep ? git) ''
                  substituteInPlace "$out/crates/${plugin.package}/Cargo.toml" \
                    --replace-fail '${name} = { git = "${dep.git}", branch = "${dep.branch}"' \
                                   '${name} = { path = "../${lib.removePrefix "crates/" path}"'
                ''
              ) (builtins.attrNames workspaceDeps);
            in
            ''
              cp -r ${plugin.src}/. "$out/crates/${plugin.package}"
              chmod -R u+w "$out/crates/${plugin.package}"
              sed -i '/"crates\/p11-fault",/a\  "crates/${plugin.package}",' "$out/Cargo.toml"
              ${replacements}
              printf '\n%s = { path = "../%s", default-features = false }\n' \
                '${plugin.package}' '${plugin.package}' >> "$out/crates/cli-common/Cargo.toml"
              printf '\nextern crate %s as _;\n' \
                '${lib.replaceStrings [ "-" ] [ "_" ] plugin.package}' >> "$out/crates/cli-common/src/lib.rs"
            ''
          ) plugins}
          mkdir -p "$out/.cargo"
          printf '[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "%s"\n' \
            ${vendor} > "$out/.cargo/config.toml"
          cd "$out"
          cargo generate-lockfile --offline
          rm "$out/.cargo/config.toml"
        '';
  source = if plugins == [ ] then common.args.src else pluginSource;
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

  # The check phase split for CI (checks.tests-1, checks.tests-2; .github/workflows/checks.yml):
  # the test binaries built once (`testsBuild`), then each slice of the tests run on them, a job
  # each. The run is bound by CPU, not by its slowest test (the object matrices, minutes each):
  # two runners halve it. Every derivation of the split has the check phase's environment, the
  # tokens set up before the build too, so cargo's fingerprints match and a slice compiles nothing.
  # They build in the mutation gate's profile (`mutantsProfile`: the debug build without debuginfo,
  # its dependencies optimised), not in release: the test binaries compile in a fraction of the
  # time, and the dependencies are `mutantsDeps`, built once per Cargo.lock for the gate's unit
  # tier too. The release build users get is packages.cakeys; packages.cakeys-crane tests that.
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
  # checks.claims read. The build itself first, as the check
  # phase follows it: a build of the tests alone leaves no p11-fault module (the cdylib that
  # exports C_GetFunctionList) in target/, and the fault suites load it from there.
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

  # Without the `tpm2` and `ykcs11` features: the tools build without tpm2-tss and sqlite (their
  # own dependency set).
  minimal = base // {
    pname = "cakeys-minimal";
    buildInputs = [ ];
    cargoExtraArgs = "--locked --no-default-features --features cakeys/patched-cryptoki,caprobe/patched-cryptoki,camigrate/patched-cryptoki";
    doCheck = false;
  };

  # cargo-mutants: each mutant is one small change to the code (a function body replaced, an
  # operator flipped), and one the tests still pass with is a place they do not check. Not a
  # check: it takes as long as its scope is wide and always succeeds once the unmutated tests
  # pass. The report is the output, one directory per scope: missed.txt (what no test caught),
  # caught.txt, timeout.txt, unviable.txt and outcomes.json.
  #
  # `scopes` is a list of { package, files, workspace ? false, re ? null, name ? package }, `re`
  # keeping only the mutants whose name matches (`--re`, e.g. one function), `name` the scope's
  # directory in the report (two scopes of one package need two). A package's mutants meet that
  # package's own tests: seconds each, so the unit tier runs in minutes. With `workspace` they
  # meet every crate's tests (a minute each: the whole workspace is rebuilt per mutant). With
  # `tokens`, every crate's tests run with a token set per test (as the check phase runs them), so
  # the integration suites can catch mutants too: one mutant at a time, its tests in parallel;
  # minutes for a mutant no test catches. Those run in place, so each scope after the first starts
  # from the last one's build; the others run `jobs` mutants at once, each job in a copy of the
  # tree. Every run starts from `mutantsDeps`, the dependencies built once in the mutants profile,
  # and tests under cargo-nextest: test binaries in parallel, stopping at the first test that
  # fails.
  #
  # For the gate (`cargo xtask mutants-baseline`; .github/workflows/mutants.yml):
  # - `inDiff`, a diff (a path): only the mutants in the lines it touches (`--in-diff`).
  # - `shard`, "k/n" with k from 0: the k-th of n parts of the mutants (`--shard`), one per job,
  #   dealt round-robin. cargo-mutants' default, `slice`, gives each shard a run of consecutive
  #   mutants before `iterate` drops the caught ones, so a file the first pass barely touches
  #   lands on one shard: sweep run 46890926532's token shards took 2.3 to over 5.9 hours.
  # - `iterate`, earlier reports of the same scopes (a path or a list): the mutants they caught
  #   or found unviable are skipped (`--iterate`), so the token run tests only what the package's
  #   own tests left.
  # - `testFilter`, a nextest filter expression for the token runs.
  # - `timeout`, seconds a mutant's tests may take: a token run's would otherwise be a multiple of
  #   the unmutated suite's, itself minutes. null: cargo-mutants' own, from the unmutated run.
  # Every scope's directory also holds all-mutants.json, the scope's every mutant whatever the
  # diff, shard or earlier report left out (`--list`): the gate numbers identical keys with it.
  #
  # `tpmTested` are the packages whose own tests open the software TPM (cakeys-tpm2-pkcs11's
  # `swtpm_*` tests, src/attest/swtpm.rs): nix/test-tokens.sh starts a swtpm for them in every
  # run of that package's tests, so their mutants meet a TPM in the unit tier too: one for each
  # `swtpm_*` test, as nextest runs each test in a process of its own.
  tpmTested = [ "cakeys-tpm2-pkcs11" ];

  # cargo-mutants 27.1's copy of the tree does not keep what `--copy-target` needs: a file copied
  # by reflink (btrfs, XFS) gets the default mode, so the dependencies' build scripts cannot be
  # executed, and every copy gets the current mtime, so cargo takes the dependencies for changed and
  # builds them again in every job (cargo-mutants issue 672). The patch keeps the source's mode and
  # mtime, outside macOS. Drop it when cargo-mutants does so itself.
  cargo-mutants' = cargo-mutants.overrideAttrs (old: {
    patches = (old.patches or [ ]) ++ [ ./patches/cargo-mutants-copy-mode-mtime.patch ];
  });

  # The cargo profile cargo-mutants builds in (.cargo/mutants.toml; Cargo.toml's
  # `[profile.mutants]`, the debug build without debuginfo).
  mutantsProfile = (lib.importTOML ../.cargo/mutants.toml).profile;
  # The features a run selects: a run that tests every crate takes them all; one package alone
  # takes its own (camigrate's and caprobe's tests hold their feature to the patched binding), not
  # the other tools'.
  mutantsFeatures =
    package: tokens:
    let
      own = lib.filter (f: lib.hasPrefix "${package}/" f) common.features;
    in
    lib.optionalString (tokens || own != [ ]) (
      lib.optionalString common.noDefaultFeatures "--no-default-features "
      + "--features ${lib.concatStringsSep "," (if tokens then common.features else own)}"
    );
  # The dependencies of every mutants run, built once per Cargo.lock in that profile: each unit
  # scope's package with its features, and the workspace with every feature (the token runs). A
  # dependency built for other features than a run's would be built again in every job of it.
  # Each job of a run starts from a copy of them (`--copy-target`), not from nothing.
  mutantsDeps = craneLib.buildDepsOnly (
    base
    // {
      pnameSuffix = "-mutants-deps";
      CARGO_PROFILE = mutantsProfile;
      buildPhaseCargoCommand =
        lib.concatMapStrings (package: ''
          cargoWithProfile test --no-run --locked --package ${package} ${mutantsFeatures package false}
        '') (lib.unique (map (s: s.package) (mutantsScopes.unit ++ mutantsScopes.tokens)))
        + ''
          cargoWithProfile test --no-run ${base.cargoExtraArgs}
        '';
      doCheck = false;
    }
  );

  mutants =
    {
      scopes,
      tokens ? false,
      jobs ? 6,
      inDiff ? null,
      shard ? null,
      iterate ? null,
      testFilter ? null,
      timeout ? if tokens then 600 else null,
    }:
    let
      run =
        {
          package,
          files,
          workspace ? false,
          re ? null,
          name ? package,
        }:
        let
          # What selects the scope's mutants: the run's and the full list's.
          select = "--package ${package} ${
            lib.concatMapStringsSep " " (f: "--file ${lib.escapeShellArg f}") files
          } ${lib.optionalString (re != null) "--re ${lib.escapeShellArg re}"}";
          # A package of `tpmTested` meets the software TPM in its own tests too: its variables,
          # for this scope's runs only, so no other package's suites switch on.
          tpm = lib.optionalString (!tokens && lib.elem package tpmTested) (
            lib.concatStrings (lib.mapAttrsToList (k: v: "${k}=${lib.escapeShellArg v} ") common.tpmEnv)
          );
        in
        ''
          code=0
          report="$TMPDIR/report-${name}"
          ${lib.optionalString (iterate != null) ''
            mkdir -p "$report/mutants.out"
            for earlier in ${lib.escapeShellArgs (map (r: "${r}") (lib.toList iterate))}; do
              [ -d "$earlier/${name}" ] || { echo "mutants: no ${name} in $earlier" >&2; exit 1; }
              for f in caught.txt unviable.txt previously_caught.txt; do
                if [ -f "$earlier/${name}/$f" ]; then cat "$earlier/${name}/$f" >>"$report/mutants.out/caught.txt"; fi
              done
            done
          ''}
          ${tpm}cargo mutants ${select} ${lib.optionalString (workspace || tokens) "--test-workspace=true"} \
            --no-shuffle --colors never \
            ${if tokens then "--in-place" else "--jobs ${toString jobs} --copy-target=true"} \
            --test-tool nextest \
            ${lib.optionalString (inDiff != null) "--in-diff ${inDiff}"} \
            ${
              lib.optionalString (shard != null) "--shard ${lib.escapeShellArg shard} --sharding round-robin"
            } \
            ${lib.optionalString (iterate != null) "--iterate"} \
            ${lib.optionalString (timeout != null) "--timeout ${toString timeout}"} \
            ${mutantsFeatures package (workspace || tokens)} \
            --cargo-arg=--locked --output "$report" \
            ${
              # cargo-mutants builds and tests only the mutated package whatever --test-workspace
              # says, and the tests run the tools' binaries: every cargo call selects the three
              # tools too, which also makes their features valid for a library's mutants.
              lib.optionalString tokens (
                lib.concatMapStringsSep " " (p: "--cargo-arg=--package=${p}") [
                  "cakeys"
                  "caprobe"
                  "camigrate"
                ]
              )
            } ${
              lib.optionalString (testFilter != null) (
                lib.escapeShellArgs [
                  "--cargo-test-arg=-E"
                  "--cargo-test-arg=${testFilter}"
                ]
              )
            } || code=$?
          # 0: every mutant caught; 2: some missed; 3: some timed out. Those are the report.
          # Anything else (the unmutated tests failing, a bad invocation) fails the build.
          case $code in 0 | 2 | 3) ;; *) exit $code ;; esac
          mkdir -p $out/${name}
          # No mutant in the diff, or none the earlier reports left: cargo-mutants writes nothing.
          if [ -d "$report/mutants.out" ] && [ -f "$report/mutants.out/missed.txt" ]; then
            cp -r "$report"/mutants.out/* $out/${name}/
          else
            touch $out/${name}/{caught,missed,timeout,unviable}.txt
          fi
          ${lib.optionalString (re != null) ''
            # The gate applies `re` again: cargo-mutants lets its "delete field" mutants past it.
            printf '%s\n' ${lib.escapeShellArg re} >$out/${name}/re.txt
          ''}
          cargo mutants ${select} --list --json \
            | ${python3}/bin/python3 -I -c 'import json, sys; json.dump([{k: v for k, v in m.items() if k != "diff"} for m in json.load(sys.stdin)], sys.stdout)' \
            >$out/${name}/all-mutants.json
        '';
    in
    craneLib.mkCargoDerivation (
      base
      // testEnv
      // {
        pnameSuffix = "-mutants";
        # The dependencies, built in the mutants profile; each job copies them.
        cargoArtifacts = mutantsDeps;
        doInstallCargoArtifacts = false;
        nativeBuildInputs =
          base.nativeBuildInputs
          # core's own tests include tests/lock_mbt.rs, which runs quint.
          ++ [
            cargo-mutants'
            cargo-nextest
            quint
          ]
          ++ (if tokens then common.args.nativeCheckInputs else common.tpmCheckInputs);
        # A token set per test, as the check phase and the coverage report run them; a swtpm for
        # the tests of a `tpmTested` package that open one; for any other test, the test as it is.
        ${runner} = "bash ${./test-tokens.sh}";
      }
      // {
        preBuild = lib.optionalString tokens common.args.preCheck;
        buildPhaseCargoCommand = lib.concatMapStrings run scopes;
        installPhaseCommand = "";
      }
    );

  # The gate's two tiers, `unit` and `tokens`, as nix/mutants-scopes.toml lists them. A `unit`
  # scope's mutants meet only their own package's tests. A `tokens` scope holds code that only the
  # token suites reach. The files that no tier mutates are .cargo/mutants.toml's `exclude_globs`,
  # which checks.mutants-scopes reads. A scope whose package this build leaves out is dropped here, because
  # cargo cannot build it: `common.cargoScope` excludes cakeys-tpm2-pkcs11 where the tpm2 feature is
  # off, as on darwin.
  mutantsScopes =
    let
      listed = builtins.fromTOML (builtins.readFile ./mutants-scopes.toml);
      built = lib.filter (s: !(lib.elem s.package common.cargoScope));
    in
    {
      unit = built listed.unit;
      tokens = built listed.tokens;
    };

  # One tier of the gate, whole or over a diff, sharded or not:
  # - "unit": its scopes against their packages' own tests;
  # - "tokens-first": the token tier's scopes against their packages' own tests, the first pass;
  # - "tokens": what the first pass left (`iterate`, the first pass over the same diff by
  #   default), against every crate's tests under the token suites. Not the reference suite again
  #   on kryoptic and through p11-kit, which would double the time a mutant takes for little more,
  #   nor the lints over the test sources (surface, harness); what only those would catch shows
  #   as a survivor.
  mutantsTier =
    {
      tier,
      diff ? null,
      shard ? null,
      iterate ?
        if tier == "tokens" then
          mutantsTier {
            inherit diff;
            tier = "tokens-first";
          }
        else
          null,
    }:
    mutants (
      {
        inherit shard iterate;
        inDiff = diff;
      }
      // {
        unit.scopes = mutantsScopes.unit;
        tokens-first.scopes = mutantsScopes.tokens;
        tokens = {
          scopes = mutantsScopes.tokens;
          tokens = true;
          testFilter = "not (binary(kryoptic) | binary(p11kit) | binary(surface) | binary(harness))";
        };
      }
      .${tier}
    );
in
craneLib.buildPackage (
  common.args
  // base
  // testEnv
  // {
    doCheck = plugins == [ ];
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
      inherit xtask fullFeatures mutantsDeps;
      # The check phase in slices (above): `tests.build` and `tests.slices`, one per CI job.
      tests = {
        build = testsBuild;
        slices = map testsSlice (lib.range 1 testSlices);
      };
      # Every source file that cargo-mutants mutates is in one scope of nix/mutants-scopes.toml
      # or excluded in .cargo/mutants.toml, and every pattern and every part of a scope's `re`
      # matches (`cargo xtask mutants-scopes`, docs/DEVELOPMENT.md "Mutation testing"). It reads
      # cargo-mutants' own listing (`--list-files`, `--list`), which builds nothing.
      mutants-scopes = craneLib.mkCargoDerivation (
        base
        // {
          pnameSuffix = "-mutants-scopes";
          cargoArtifacts = null;
          doInstallCargoArtifacts = false;
          nativeBuildInputs = base.nativeBuildInputs ++ [ cargo-mutants ];
          buildPhaseCargoCommand = ''
            export HOME=$TMPDIR
            mkdir -p nix
            cp ${./mutants-scopes.toml} nix/mutants-scopes.toml
            set -o pipefail
            ${xtask}/bin/xtask mutants-scopes --root . | tee $TMPDIR/report.txt
          '';
          installPhaseCommand = "cp $TMPDIR/report.txt $out";
        }
      );
      # What packages.cakeys ships (pkgs.nix; the NixOS module's default and the apps too): this
      # build without its check phase, on the same dependency artifacts, so what users run is what
      # every check and CI job builds, and its first use runs no token suite.
      unchecked = craneLib.buildPackage (
        common.args
        // base
        // {
          inherit cargoArtifacts;
          doCheck = false;
          postInstall =
            common.args.postInstall
            + lib.optionalString (plugins != [ ]) ''
              mkdir -p "$out/share/cakeys/profiles" "$caprobe/share/cakeys" "$camigrate/share/cakeys"
              ${lib.concatMapStrings (plugin: ''
                dir=${plugin.src}/profiles
                if [ -d "$dir" ]; then
                  while IFS= read -r -d "" file; do
                    relative=''${file#"$dir"/}
                    target="$out/share/cakeys/profiles/$relative"
                    [ ! -e "$target" ] || { echo "duplicate profile: $relative" >&2; exit 1; }
                    mkdir -p "''${target%/*}"
                    cp "$file" "$target"
                  done < <(find "$dir" -type f -name '*.toml' -print0)
                fi
              '') plugins}
              ln -s "$out/share/cakeys/profiles" "$caprobe/share/cakeys/profiles"
              ln -s "$out/share/cakeys/profiles" "$camigrate/share/cakeys/profiles"
            '';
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
      # The Kani proofs in cakeys_core::fuzzing (docs/OPEN.md, "Kani and fuzzing"), each for every
      # input up to the bound it sets. kani-compiler builds the crates and their dependencies itself, from the
      # same vendored sources: no crane artifacts to reuse. Not in checks-crane-only (flake.nix).
      kani = lib.mapNullable (
        kani:
        craneLib.mkCargoDerivation (
          base
          // {
            pnameSuffix = "-kani";
            nativeBuildInputs = base.nativeBuildInputs ++ [ kani ];
            cargoArtifacts = null;
            buildPhaseCargoCommand = ''
              export HOME=$TMPDIR
              cargo kani -p cakeys-core
            '';
            doInstallCargoArtifacts = false;
            installPhaseCommand = "mkdir -p $out";
          }
        )
      ) kani;
      minimal = craneLib.buildPackage (minimal // { cargoArtifacts = craneLib.buildDepsOnly minimal; });
      # Mutation testing (docs/DEVELOPMENT.md). `mutants` is the code whose own unit and property
      # tests are its tests, no token needed: `nix build .#mutants`. `mutantsOf` takes one scope
      # ({ package, files, re ? null }) with the token suites running, for the code only they reach:
      #   nix build --impure --expr \
      #     "(builtins.getFlake \"git+file://$PWD\").packages.x86_64-linux.cakeys-crane.mutantsOf { package = \"camigrate\"; files = [ \"crates/camigrate/src/host.rs\" ]; }"
      mutants = mutants { scopes = mutantsScopes.unit; };
      # `tokens = false` runs the scope against its package's own tests alone, as the unit tier does.
      mutantsOf =
        {
          tokens ? true,
          ...
        }@scope:
        mutants {
          scopes = [ (removeAttrs scope [ "tokens" ]) ];
          inherit tokens;
        };
      # The gate's runs (.github/workflows/mutants.yml, scripts/mutants-diff.sh): `mutantsTier
      # { tier; diff ? null; shard ? null; iterate ? …; }` above; `mutantsDiff` is it over a diff,
      # which a pull request's job hands in as a path:
      #   nix build --impure --expr \
      #     "(builtins.getFlake \"git+file://$PWD\").packages.x86_64-linux.cakeys-crane.mutantsDiff { diff = builtins.path { path = \"$PWD/pr.diff\"; name = \"pr.diff\"; }; tier = \"unit\"; }"
      inherit mutantsTier;
      mutantsDiff = { diff, ... }@args: mutantsTier (args // { inherit diff; });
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
            ${cargoTestCommandFor "not (binary(fault) | test(committed_coverage_is_generated_from_the_trace))"}
            ${testCount "not (binary(fault) | test(committed_coverage_is_generated_from_the_trace))" "$TMPDIR/nextest-list.json"}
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
            cargo llvm-cov report --release --lcov --output-path $out/lcov.info
            cargo llvm-cov report --release --summary-only > $out/summary.txt
            cargo llvm-cov report --release --show-missing-lines > $out/missing.txt
            cargo llvm-cov report --release --html --output-dir $out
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
    };
  }
)
