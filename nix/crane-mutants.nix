# Mutation testing harness for the crane build (nix/package-crane.nix): `mutantsDeps`, `mutants`,
# `mutantsOf`, `mutantsTier`, and `mutants-scopes`.
{
  lib,
  craneLib,
  cargo-mutants,
  cargo-nextest,
  python3,
  quint,
  common,
  base,
  testEnv,
  runner,
  xtask,
}:
let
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

  # The gate's two tiers, `unit` and `tokens`, as nix/mutants-scopes.toml lists them. A `unit`
  # scope's mutants meet only their own package's tests. A `tokens` scope holds code that only the
  # token suites reach. The files that no tier mutates are .cargo/mutants.toml's `exclude_globs`,
  # which checks.mutants-scopes reads. A scope whose package this build leaves out is dropped here,
  # because cargo cannot build it: `common.cargoScope` excludes cakeys-tpm2-pkcs11 where the tpm2
  # feature is off, as on darwin.
  mutantsScopes =
    let
      listed = builtins.fromTOML (builtins.readFile ./mutants-scopes.toml);
      built = lib.filter (s: !(lib.elem s.package common.cargoScope));
    in
    {
      unit = built listed.unit;
      tokens = built listed.tokens;
    };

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

  runMutants =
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
    runMutants (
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
{
  inherit mutantsProfile mutantsDeps;

  # The gate's runs (.github/workflows/mutants.yml, scripts/mutants-diff.sh): `mutantsTier
  # { tier; diff ? null; shard ? null; iterate ? …; }` above. A pull request's job passes `diff`
  # as a path:
  #   nix build --impure --expr \
  #     "(builtins.getFlake \"git+file://$PWD\").packages.x86_64-linux.cakeys-crane.mutantsTier { diff = builtins.path { path = \"$PWD/pr.diff\"; name = \"pr.diff\"; }; tier = \"unit\"; }"
  inherit mutantsTier;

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

  # Mutation testing (docs/DEVELOPMENT.md). `mutants` is the code whose own unit and property
  # tests are its tests, no token needed: `nix build .#mutants`. `mutantsOf` takes one scope
  # ({ package, files, re ? null }) with the token suites running, for the code only they reach:
  #   nix build --impure --expr \
  #     "(builtins.getFlake \"git+file://$PWD\").packages.x86_64-linux.cakeys-crane.mutantsOf { package = \"camigrate\"; files = [ \"crates/camigrate/src/host.rs\" ]; }"
  mutants = runMutants { scopes = mutantsScopes.unit; };

  # `tokens = false` runs the scope against its package's own tests alone, as the unit tier does.
  mutantsOf =
    {
      tokens ? true,
      ...
    }@scope:
    runMutants {
      scopes = [ (removeAttrs scope [ "tokens" ]) ];
      inherit tokens;
    };
}
