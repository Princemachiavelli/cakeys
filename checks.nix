# The flake's `checks` output (flake.nix): build, lint, and test derivations for
# `nix flake check`. Everything here is sandboxed and cached except where noted.
{
  pkgs,
  self,
  # The crane build (nix/package-crane.nix): its test slices, lints and reports.
  crane,
  # The same build without its check phase (packages.cakeys), whose binaries the checks below
  # run: none of them waits for the test suites.
  cakeys,
  pcsc-probe,
  treefmt,
  deny,
  demo,
  fuzz,
  # The newer kryoptic and swtpm (pkgs.nix).
  kryoptic,
  swtpm,
  kani-library-lock,
  mkTest,
  softhsm-unwrap-value-len-tested,
}:
{
  # The crane build's test suites (nix/package-crane.nix), on test binaries built once, in slices
  # that CI runs a job each (.github/workflows/checks.yml). packages.cakeys-crane runs them all in
  # its check phase instead, in one build.
  tests-1 = builtins.elemAt crane.tests.slices 0;
  tests-2 = builtins.elemAt crane.tests.slices 1;
  # The tools themselves, built once for every check that runs them.
  inherit cakeys;
  # `nix fmt` would change nothing: every formatter and linter in treefmt.nix passes.
  formatting = treefmt.config.build.check self;
  # Clippy with -D warnings over every target (nix/package-crane.nix).
  inherit (crane) clippy;
  # rustdoc, private items included, with -D warnings: no broken doc link (nix/package-crane.nix).
  inherit (crane) doc;
  # `cargo check --all-targets` with the toolchain at Cargo.toml's rust-version.
  inherit (crane) msrv;
  # cargo-deny offline (see `deny` in pkgs.nix): reproducible with the flake.lock.
  deny = deny.check;
  # fuzz/Cargo.lock still holds what the fuzz crate needs, at Cargo.lock's versions (nix/fuzz.nix,
  # `lock`): the fuzz run is Linux's and CI's vm job's, this resolution every system's and the
  # light job's.
  fuzz-lock = fuzz.lock;
  # nix/kani/library-Cargo.lock is the Kani nightly's own (nix/kani.nix, `libraryLock`): the Kani
  # build is x86_64-linux's and CI's kani job's, this comparison every system's and the light
  # job's.
  inherit kani-library-lock;
  # Every test and function the docs name is a `fn`, every name and path a doc or a Rust comment
  # cites is in the sources, and every docs/*.md cited exists (`cargo xtask doc-references`). Its
  # own fileset, so a docs edit does not rebuild crane. rustdoc's broken intra-doc links are
  # checks.doc's (`-D warnings`).
  doc-references =
    let
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [
          ./docs
          ./ISSUES.md
          ./README.md
          ./LICENSE
          ./Cargo.toml
          ./examples
          ./profiles
          ./crates
          ./fuzz
          ./nix
          ./scripts
          (pkgs.lib.fileset.fileFilter (f: f.hasExt "nix") ./.)
        ];
      };
    in
    pkgs.runCommand "cakeys-doc-references" { } ''
      set -o pipefail
      ${crane.xtask}/bin/xtask doc-references --root ${src} | tee $out
    '';
  # Each security promise of the documents that say what the tools guarantee (a line with never,
  # always, … about a PIN, the lock, a slot, …) names the tests that hold it in the test plan
  # docs/claims.toml (`cargo xtask claims`); each bullet of docs/DESIGN.md §8.1 names a test that holds it. The tests are
  # the crane build's nextest list (`crane.tests.build`, the test slices' binaries); a bullet may also name a check, so the
  # names of the checks go in as JSON: x86_64-linux's, the system with every check (the Linux VM
  # tests and Kani). Only the names are read, so this check is not among its own inputs. Its own
  # fileset, the docs: a docs edit does not rebuild crane. A build without every feature (darwin)
  # lists fewer tests, and a name it lacks is said, not refused.
  claims =
    let
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = ./docs;
      };
      names = pkgs.writeText "cakeys-check-names.json" (
        builtins.toJSON (builtins.attrNames self.checks.x86_64-linux)
      );
    in
    pkgs.runCommand "cakeys-claims" { } ''
      set -o pipefail
      ${crane.xtask}/bin/xtask claims --root ${src} --list ${crane.tests.build}/nextest-list.json \
        --checks ${names} ${pkgs.lib.optionalString (!crane.fullFeatures) "--partial-list"} | tee $out
    '';
  # What a run on hardware or in a cloud produced carries the run beside it (docs/CAPROBE.md,
  # "Provenance"): each <file>.provenance.json is an in-toto Statement about <file>, whose digest
  # is the file's unless profiles/REPROBE.toml lists the file as owed a new run; each listed file
  # exists and has a record. The owed runs are printed.
  provenance =
    let
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [
          ./profiles
          ./examples
          ./crates
        ];
      };
    in
    pkgs.runCommand "cakeys-provenance"
      {
        nativeBuildInputs = [
          pkgs.jq
          pkgs.ripgrep
        ];
      }
      ''
        cd ${src}
        status=0
        fail() {
          echo "provenance: $*" >&2
          status=1
        }
        owed=$(rg -o -r '$1' '^path = "(.*)"$' profiles/REPROBE.toml || true)
        for path in $owed; do
          [ -e "$path" ] || fail "$path: in profiles/REPROBE.toml, but no such file"
          [ -e "$path.provenance.json" ] || fail "$path: in profiles/REPROBE.toml, but no $path.provenance.json"
          echo "owed a new run: $path" >>$out
        done
        for record in $(find . -name '*.provenance.json' | sort); do
          record=''${record#./}
          path=''${record%.provenance.json}
          jq -e --arg path "$path" '._type == "https://in-toto.io/Statement/v1"
            and .subject == [{name: $path, digest: {sha256: .subject[0].digest.sha256}}]
            and (.predicate | .command and .commit and .date and .tool and .device)' "$record" >/dev/null ||
            fail "$record: not a Statement about $path with command, commit, date, tool and device"
          [ -e "$path" ] || {
            fail "$record: no $path"
            continue
          }
          if [ "$(jq -r '.subject[0].digest.sha256' "$record")" != "$(sha256sum "$path" | cut -d' ' -f1)" ] &&
            ! printf '%s\n' $owed | rg -q -x -F "$path"; then
            fail "$path is not the file its run wrote: run it again (its record names the command), or list it in profiles/REPROBE.toml"
          fi
        done
        touch $out
        exit $status
      '';
  # The software tokens are set up in one place, nix/token-env.sh: no other script writes a SoftHSM
  # configuration or initialises a token by hand, but those its header leaves out (VM tests, old
  # SoftHSM releases, upstream repros, a cloud host, p11-kit's own token, the keyring's tokenSetup).
  token-setup =
    let
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.fileFilter (f: f.hasExt "sh" || f.hasExt "nix") ./.;
      };
    in
    pkgs.runCommand "cakeys-token-setup" { nativeBuildInputs = [ pkgs.ripgrep ]; } ''
      cd ${src}
      if rg -n -e 'directories\.tokendir' -e '--init-token' -g '!nix/token-env.sh' -g '!checks.nix' \
        -g '!nix/test.nix' -g '!nix/module-test.nix' -g '!nix/optee-profile.nix' -g '!scripts/xversion.sh' -g '!upstream/**' \
        -g '!scripts/cloud/aws.sh' -g '!nix/p11kit-test-env.sh' -g '!nix/keyring.nix' .; then
        echo "token-setup: set the tokens up through nix/token-env.sh, or name the script in its header and here" >&2
        exit 1
      fi
      touch $out
    '';
  # No test binary has fewer tests than nix/test-count.toml says (`cargo xtask test-count`): a test
  # that goes fails here unless the diff lowers the manifest, so no test is lost unseen. The
  # tests are cargo-nextest's list of the test slices' binaries (`crane.tests.build`), macro-made
  # tests included. The manifest is the full build's: a build without every
  # feature (darwin, without tpm2) lists fewer, and only reports its counts.
  test-count = pkgs.runCommand "cakeys-test-count" { } ''
    set -o pipefail
    ${crane.xtask}/bin/xtask test-count --list ${crane.tests.build}/nextest-list.json \
      --manifest ${./nix/test-count.toml} ${
        pkgs.lib.optionalString (!crane.fullFeatures) "--report-only"
      } \
      | tee $out
  '';
  # The policies over the Rust sources that no type, visibility or clippy lint holds (`cargo xtask
  # tidy`, the sources parsed by `syn`): one skip helper, the harness helpers written once, the
  # fault-shim tests untraced, the tests that the fault tables' unit rows and the rule tables
  # name, reconcile's lock checks, the fuzzing gate, and the documented exit codes. That only the
  # parsers call `Reason::malformed` is clippy.toml's (checks.clippy).
  source-lint =
    let
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [
          ./crates
          ./nix/test-tokens.sh
        ];
      };
    in
    pkgs.runCommand "cakeys-source-lint" { } ''
      set -o pipefail
      ${crane.xtask}/bin/xtask tidy --root ${src} | tee $out
    '';
  # Every source file that cargo-mutants mutates is in a scope of the mutation gate's tiers
  # (nix/mutants-scopes.toml) or excluded with its reason (.cargo/mutants.toml), every pattern
  # matches a file, and every part of a scope's `re` matches a mutant (`cargo xtask
  # mutants-scopes`, from cargo-mutants' own listing; nix/package-crane.nix). So a new crate or
  # file, and a renamed file or function, fail here until the scopes decide them.
  inherit (crane) mutants-scopes;
  # CI builds the parts flake.nix splits the checks into, each once (.github/workflows/checks.yml),
  # and daily (.github/workflows/daily.yml) the checks that need no VM once more on darwin and the
  # release build with its check phase: a part the workflows stop naming is never built there.
  ci-jobs = pkgs.runCommand "cakeys-ci-jobs" { nativeBuildInputs = [ pkgs.ripgrep ]; } ''
    once() { # workflow part
      if [ "$(rg -c -F "$2" ${./.github/workflows}/"$1")" != 1 ]; then
        echo "ci-jobs: .github/workflows/$1 should build $2 once" >&2
        exit 1
      fi
    }
    for part in '.#checks-light' '.#checks.x86_64-linux.tests-1' '.#checks.x86_64-linux.tests-2' \
      '.#checks-vm' '.#checks.x86_64-linux.kani'; do
      once checks.yml "build: $part"
    done
    once daily.yml 'build: .#packages.aarch64-darwin.checks-no-vm'
    once daily.yml 'build: .#packages.x86_64-linux.cakeys-crane'
    if [ -e ${./.github/workflows}/flake-check.yml ]; then
      echo "ci-jobs: flake-check.yml would build the checks a second time" >&2
      exit 1
    fi
    touch $out
  '';
  # nix/demo.sh straight through: every step's expected exit code still holds.
  demo = demo.check;
  # cakeys, caprobe and camigrate without their `tpm2` and `ykcs11` features (nix/package-crane.nix).
  inherit (crane) minimal;
  # SoftHSM with upstream/softhsm/ (SoftHSMv2 #628): its own test suite, extended by the patch,
  # passes, and an unwrapped AES key reports CKA_VALUE_LEN 32 under every wrapping mechanism.
  softhsm-unwrap-value-len =
    pkgs.runCommand "softhsm-unwrap-value-len"
      {
        nativeBuildInputs = [
          softhsm-unwrap-value-len-tested
          (pkgs.python3.withPackages (p: [ p.python-pkcs11 ]))
        ];
      }
      ''
        bash ${./upstream/softhsm}/repro.sh ${softhsm-unwrap-value-len-tested}/lib/softhsm/libsofthsm2.so | tee $out
      '';
  # The same SoftHSM under OpenSSL through pkcs11-provider, activated before `default`: no
  # deadlock in C_Login (SoftHSMv2 #834), a streaming ECDSA signature that verifies (#857), and
  # no crash at exit (#780). Stock SoftHSM 2.7.0 hangs on the first step.
  softhsm-pkcs11-provider =
    pkgs.runCommand "softhsm-pkcs11-provider"
      {
        nativeBuildInputs = [
          softhsm-unwrap-value-len-tested
          pkgs.opensc
          (pkgs.lib.getBin pkgs.openssl)
        ];
      }
      ''
        bash ${./upstream/softhsm}/repro-834.sh ${softhsm-unwrap-value-len-tested}/lib/softhsm/libsofthsm2.so \
          ${pkgs.pkcs11-provider}/lib/ossl-modules | tee $out
      '';
  # The lock rules' Quint model, crates/core/spec/lock.qnt (docs/DEVELOPMENT.md, "Verification
  # beyond tests"): it typechecks; a fixed-seed simulation holds every invariant and reaches
  # every rule that decides a run (each `decidedBy` witness at least once); and Apalache proves
  # the invariants for every run of up to two steps. That the Rust agrees with the model is
  # crates/core/tests/lock_mbt.rs, among the crane build's tests.
  quint =
    let
      spec = ./crates/core/spec/lock.qnt;
      witnesses = [
        "Type"
        "Spec"
        "Mode"
        "Binding"
        "AttestationAnchor"
        "AttestationId"
        "AttestationKept"
        "SchemesKept"
        "Immutables"
        "Attributes"
        "SharedScheme"
        "Mismatch"
        "FirstUse"
        "Realised"
        "OneName"
        "Compared"
        "Recorded"
        "Unchanged"
      ];
    in
    pkgs.runCommand "cakeys-quint" { nativeBuildInputs = [ pkgs.quint ]; } ''
      export HOME=$TMPDIR
      quint typecheck ${spec}
      quint run ${spec} --seed 1 --max-samples 2000 --max-steps 12 --invariant invariants \
        --witnesses ${pkgs.lib.concatMapStringsSep " " (w: "decidedBy${w}") witnesses} | tee run.txt
      # A positive count per witness, not the absence of a zero: a reworded or missing line
      # fails the check instead of passing it.
      for w in ${pkgs.lib.concatStringsSep " " witnesses}; do
        if ! grep -Eq "^decidedBy$w was witnessed in [1-9][0-9]* trace" run.txt; then
          echo "quint: no simulated run reaches decidedBy$w (or quint no longer reports it)" >&2
          exit 1
        fi
      done
      quint verify ${spec} --max-steps 2 --invariant invariants | tee verify.txt
      mkdir $out
      cp run.txt verify.txt $out/
    '';
  # The capability-profile query (docs/CAPROBE.md, `caprobe supports`): static answers from the
  # profiles embedded in the binary, no token needed. yes -> 0, no -> 15, unknown -> 16.
  profiles = pkgs.runCommand "cakeys-profiles" { } ''
    set -u
    # No keys.toml: `supports --profile` reads only the profiles.
    q() { "${cakeys.caprobe}/bin/caprobe" supports "$@"; }
    expect() {
      want=$1
      shift
      # The builder runs with set -e: a wanted nonzero exit must be caught, not end the script.
      code=0
      got=$(q "$@" 2>&1) || code=$?
      printf '%s => exit %s (want %s)\n%s\n' "$*" "$code" "$want" "$got" >> $out
      [ "$code" = "$want" ] || { echo "FAIL: $* (exit $code, want $want)" >&2; exit 1; }
    }
    expect 15 --profile softhsm/2.7 --layer p11-kit/0.26 CKM_AES_KEY_WRAP
    # The cryptoki binding layer is always in the stack; this Nix build's cryptoki carries the
    # key-type fix, so it subtracts nothing: the probed module profile decides. It advertises
    # the SHA-512 HMAC mechanism; the key type has no generate row, so it answers unknown.
    expect 16 --profile softhsm/2.7 CKK_SHA512_HMAC
    expect 0 --profile softhsm/2.7 CKM_SHA512_HMAC
    expect 16 --profile softhsm/2.7 CKM_NOT_A_MECHANISM
    expect 0 --profile softhsm/2.7 secp256r1
    expect 0 --profile softhsm/2.7 --oaep
    expect 15 --profile kryoptic/1.5.5 secp256k1
    expect 15 --profile tpm2-pkcs11/1.10+swtpm --bits 4096 CKK_RSA
    # The same fact, factored out by hand into the swtpm layer.
    expect 15 --profile tpm2-pkcs11 --layer swtpm --bits 4096 CKK_RSA
    # A class listing on a probed module profile: SoftHSM advertises no PQ mechanism.
    expect 15 --class pq --profile softhsm/2.7
    # A binding without the fix, modelled through --profiles: the layer subtracts.
    sim=$TMPDIR/unpatched-binding
    mkdir -p $sim
    printf 'profile = "cryptoki-sim"\nmode = "delta"\n[subtract]\nkey-types = ["CKK_SHA224_HMAC", "CKK_SHA384_HMAC", "CKK_SHA512_HMAC"]\nnote = "a binding without the key-type fix"\n' > $sim/layer.toml
    expect 15 --profile softhsm/2.7 --layer cryptoki-sim --profiles $sim CKK_SHA512_HMAC
    # The static gate: `validate` against the profiles, no token opened. kryoptic generating
    # secp256k1 and a `kw` commitment through p11-kit are each refused (15), and two refusals end
    # the run with 20 (tests/validate.rs); the fixture with a recorded SoftHSM lock passes. Each
    # config is read with the lock beside it, as tests/validate.rs reads it: without one, every verb
    # is refused (17) unless --new-lock, which a store copy of the config alone shows.
    q() { "${cakeys}/bin/cakeys" --config "$@" validate; }
    expect 17 ${./crates/cli/tests/fixtures/gate.toml}
    cp ${./crates/cli/tests/fixtures/gate.toml} gate.toml
    cp ${./crates/cli/tests/fixtures/gate.lock} gate.lock
    expect 20 gate.toml
    cp ${./crates/cli/tests/fixtures/keys.toml} keys.toml
    cp ${./crates/cli/tests/fixtures/keys.lock} keys.lock
    expect 0 keys.toml
  '';
  # lib.pkcs11 and lib.cakeys.keysToml: the tables against crates/p11-names, every key type, every
  # keys.toml in the repo round-tripped, properties over random inputs, and keys.toml written in
  # Nix (random ones too) through `cakeys validate`.
  keys-toml = import ./nix/tests/keys-toml {
    inherit pkgs cakeys;
    softhsmPackage = softhsm-unwrap-value-len-tested;
    inherit (self.lib) pkcs11;
    # The URI tests opt in; `defaultKeysToml` is the library as it comes, which refuses `uri`.
    inherit (self.lib.cakeys.withConfig { allowUncheckedUri = true; }) keysToml;
    defaultKeysToml = self.lib.cakeys.keysToml;
  };
  # The configs and locks `mkKeys` reads here are fixture files, not `builtins.toFile` text:
  # CI's `nix flake check --no-build` ran on Determinate Nix and failed with "path
  # '/nix/store/...-keys.lock' is not valid" on a `toFile` path read back by `readFile`. We
  # suspect a parallel-evaluation issue in DetSys Nix (unconfirmed; upstream Nix passes), and
  # path literals do not hit it.
  lib =
    let
      keys = self.lib.cakeys.mkKeys {
        config = ./crates/cli/tests/fixtures/keys.toml;
        lock = ./crates/cli/tests/fixtures/keys.lock;
        inherit cakeys;
        modules.softhsm = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
      };
      fails = e: !(builtins.tryEval e).success;
      # A config or lock a build writes is refused, never read: an evaluation that read this one
      # (IFD) would abort the check.
      unbuildable = pkgs.runCommand "cakeys-unbuildable" { } "exit 1";
      # keys.toml as data (keysToml.eval's `value`): a build writes the file `check` names.
      fromData = self.lib.cakeys.mkKeys {
        config = pkgs.lib.importTOML ./crates/cli/tests/fixtures/keys.toml;
        lock = ./crates/cli/tests/fixtures/keys.lock;
        inherit cakeys pkgs;
        modules.softhsm = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
      };
      # One calling convention: the object is a function naming its (spec, token) pair.
      signing = keys.signing { token = "softhsm"; };
      shared-sign = keys.shared {
        token = "softhsm";
        spec = "shared-sign";
      };
      shared-nosign = keys.shared {
        token = "softhsm";
        spec = "shared-nosign";
      };
      signing-cert = keys.signing-cert { token = "softhsm"; };
      # The library reads keys.toml with fromTOML, not through cakeys' loader (which refuses
      # these names, 17): `check` still quotes every word it builds.
      odd =
        (self.lib.cakeys.mkKeys {
          config = ./crates/cli/tests/fixtures/odd-names.toml;
          inherit cakeys;
        })."a b; echo pwned #"
          { };
      # An object born in a file (docs/FILE.md): its `migrate` table is camigrate's, not its type.
      fromFile =
        (self.lib.cakeys.mkKeys {
          config = ./crates/cli/tests/fixtures/from-file.toml;
          inherit cakeys;
        }).k
          { };
    in
    assert signing.id.rfc7093m4 == "sha256-d3++Ph3T9bppuPnNz6blK4vDij+Swy9RMmKdfQnLmPk=";
    assert signing.id.pubkeyhash == signing.id.rfc7093m4; # input alias
    # The type is the material alone: `origin` sits on the pair, beside the locator.
    assert
      signing.type == {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_EC";
        curve = "secp256r1";
      };
    assert
      fromFile.type == {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_EC";
        curve = "secp256r1";
      };
    # A curve's alias in keys.toml: the type is the lock's canonical one once the lock pins the
    # object, keys.toml's as written before (ISSUES.md N2).
    assert
      let
        aliased =
          lock:
          (self.lib.cakeys.mkKeys {
            inherit lock cakeys;
            config = p256Alias;
          }).signing
            { };
        p256Alias = ./crates/cli/tests/fixtures/p256-alias.toml;
      in
      (aliased ./crates/cli/tests/fixtures/keys.lock).type.curve == "secp256r1"
      && (aliased null).type.curve == "P-256";
    assert signing.spec == "signing-soft" && signing.token == "softhsm";
    assert signing.requiredSystemFeatures == [ "token-softhsm" ];
    # Only what evaluation knows without the token: no URI or observation read from the lock
    # unchecked (`check` prints the verified URI).
    assert
      builtins.attrNames signing == [
        "check"
        "id"
        "requiredSystemFeatures"
        "spec"
        "token"
        "type"
      ];
    # One object, two specs with different policy on the same token: one identity.
    assert shared-sign.id == shared-nosign.id;
    assert fails (keys.shared { token = "softhsm"; }); # ambiguous: several specs on one token
    assert fails (keys.signing { token = "elsewhere"; }); # no such pair
    # A lock of another version is not read.
    assert fails
      (
        (self.lib.cakeys.mkKeys {
          config = ./crates/cli/tests/fixtures/keys.toml;
          lock = ./crates/cli/tests/fixtures/version-99.lock;
        }).signing
          { }
      ).id;
    # A lock path that does not exist is an error, in `id` and in `check` alike, not a silent
    # first use; `null` is the lock not yet recorded.
    assert
      let
        missing =
          (self.lib.cakeys.mkKeys {
            inherit cakeys;
            config = ./crates/cli/tests/fixtures/keys.toml;
            lock = ./crates/cli/tests/fixtures/no-such.lock;
          }).signing
            { };
      in
      fails missing.id && fails missing.check;
    # With `lock = null`, `check` names no lock and reads the absent one as empty (--new-lock): a
    # first use, never cakeys' refusal of a missing lock (17).
    assert
      let
        unlocked =
          (
            (self.lib.cakeys.mkKeys {
              inherit cakeys;
              config = ./crates/cli/tests/fixtures/keys.toml;
            }).signing
              { }
          ).check;
      in
      !(pkgs.lib.hasInfix "--lock" unlocked) && pkgs.lib.hasInfix " --new-lock " unlocked;
    # No scheme: the CLI verifies every ID the spec computes; a scheme also requires it.
    assert pkgs.lib.hasInfix "check signing-cert --token softhsm" signing-cert.check;
    assert pkgs.lib.hasInfix "check signing-cert.id.certhash"
      (keys.signing-cert { scheme = "certhash"; }).check;
    # What `check` prints: the bare URI unless the call passes `check`'s own flags.
    assert !(pkgs.lib.hasInfix "--format" signing.check || pkgs.lib.hasInfix "--uri-" signing.check);
    assert pkgs.lib.hasSuffix
      "--spec signing-soft --format pkcs11-provider-pem --uri-module --uri-pin source"
      (keys.signing {
        checkArgs = [
          "--format"
          "pkcs11-provider-pem"
          "--uri-module"
          "--uri-pin"
          "source"
        ];
      }).check;
    assert pkgs.lib.hasSuffix "check 'a b; echo pwned #' --token 'my token' --spec 'it'\\''s'"
      odd.check;
    # Data gives the same view as the file it came from; the file `check` names is a build's.
    assert
      let
        s = fromData.signing { token = "softhsm"; };
      in
      builtins.removeAttrs s [ "check" ] == builtins.removeAttrs signing [ "check" ]
      && builtins.match ".* --config /nix/store/[^ ]*-keys\\.toml --lock .*" s.check != null;
    assert fromData._tools.cakeys.name == "keys-cakeys"; # its lock is keys.lock
    # Writing the data needs pkgs.
    assert fails
      (
        (self.lib.cakeys.mkKeys {
          config = pkgs.lib.importTOML ./crates/cli/tests/fixtures/keys.toml;
          inherit cakeys;
        }).signing
          { }
      ).check;
    # withConfig takes the settings it knows, and refuses another name rather than ignore it.
    assert (self.lib.cakeys.withConfig { allowUncheckedUri = true; }).withConfig { } ? keysToml;
    assert fails (self.lib.cakeys.withConfig { allowUncheckedUris = true; }).keysToml;
    # Never IFD: a config or lock a build writes throws before anything reads it.
    assert fails (self.lib.cakeys.mkKeys { config = unbuildable; }).signing;
    assert fails (self.lib.cakeys.mkKeys { config = "${unbuildable}/keys.toml"; }).signing;
    assert fails
      (
        (self.lib.cakeys.mkKeys {
          config = ./crates/cli/tests/fixtures/keys.toml;
          lock = unbuildable;
        }).signing
          { }
      ).id;
    pkgs.runCommand "cakeys-lib-check" { } ''
      echo ${pkgs.lib.escapeShellArg (keys.signing { }).check} > $out
      echo ${pkgs.lib.escapeShellArg (fromData.signing { }).check} >> $out
    '';
}
# Linux hosts only: the NixOS VM tests, and the fuzz smoke run, whose targets include the
# tpm2-pkcs11 store and TPMS_ATTEST parsers (tpm2-tss is not packaged for darwin).
// pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
  # Every fuzz target, built with libFuzzer, for a fixed seed and input count.
  fuzz = fuzz.smoke;
  vm = mkTest "vm";
  module = import ./nix/module-test.nix {
    inherit pkgs cakeys pcsc-probe;
    softhsm = softhsm-unwrap-value-len-tested;
    module = self.nixosModules.default;
  };
  tpm = import ./nix/tpm-test.nix {
    inherit pkgs cakeys swtpm;
    module = self.nixosModules.default;
  };
  # examples/: each example's run.sh on throwaway tokens (a software TPM among them), and its
  # Nix files evaluated.
  examples = pkgs.callPackage ./nix/examples.nix {
    inherit
      self
      cakeys
      kryoptic
      swtpm
      ;
  };
  # The NixOS module's assertions, evaluated only (no VM): each configuration it must refuse is
  # refused with its own message, and a sound one passes them all.
  module-assertions =
    let
      eval =
        m:
        (pkgs.nixos {
          imports = [
            self.nixosModules.default
            m
          ];
          services.cakeys.package = cakeys;
        }).config;
      # The failing assertions of the module's own (the rest of NixOS's minimal configuration
      # has its own complaints, a missing root file system among them).
      refused =
        m:
        map (a: a.message) (
          builtins.filter (a: !a.assertion && pkgs.lib.hasPrefix "services.cakeys" a.message)
            (eval m).assertions
        );
      check = extra: {
        services.cakeys.checks.k = {
          config = ./crates/cli/tests/fixtures/keys.toml;
          lock = "/var/lib/cakeys/keys.lock";
          requiredBy = [ "signer.service" ];
        }
        // extra;
      };
      says = needle: m: builtins.any (pkgs.lib.hasInfix needle) (refused m);
      # The module's own warnings.
      warns = m: builtins.filter (pkgs.lib.hasPrefix "services.cakeys") (eval m).warnings;
      pcscd = names: {
        services.cakeys.sandbox.pcscd.enable = true;
        services.cakeys.tokens = pkgs.lib.genAttrs names (_: {
          pcscd = true;
        });
      };
    in
    assert refused (check { }) == [ ];
    assert says "--uri-pin value" (check {
      args = [
        "--uri-pin"
        "value"
      ];
    });
    assert says "--uri-pin value" (check {
      args = [ "--uri-pin=value" ];
    });
    assert
      refused (check {
        args = [
          "--uri-pin"
          "value"
        ];
        outputFile = "/run/cakeys/k.pem";
      }) == [ ];
    assert says "requiredBy is empty" (check {
      requiredBy = [ ];
    });
    assert says "sandbox.pcscd.enable" { services.cakeys.tokens.p.pcscd = true; };
    assert
      refused {
        services.cakeys.sandbox.pcscd.enable = true;
        services.cakeys.tokens.p.pcscd = true;
      } == [ ];
    # pcscd serves every reader: two tokens granted it share every card, which is said; one token
    # alone is not.
    assert warns (pcscd [ "p" ]) == [ ];
    assert builtins.any (pkgs.lib.hasInfix "serves every reader") (
      warns (pcscd [
        "a"
        "b"
      ])
    );
    pkgs.runCommand "cakeys-module-assertions" { } "touch $out";
}
# x86_64-linux only, as Kani is packaged (nix/kani.nix): the Kani proofs in cakeys_core::fuzzing.
// pkgs.lib.optionalAttrs (crane.kani != null) {
  inherit (crane) kani;
}
