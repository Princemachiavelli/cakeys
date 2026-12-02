{
  description = "Content-addressed identity for PKCS#11 (and later TPM) keys";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.zst";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The RustSec advisory database for checks.deny, pinned like any other input: the Nix
    # sandbox has no network, so cargo-deny cannot clone it at build time.
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
    # Rust builds with their dependencies built once per Cargo.lock (nix/package-crane.nix).
    crane.url = "github:ipetkov/crane";
    # Rust releases by version: checks.msrv builds with the toolchain at Cargo.toml's
    # rust-version, which nixpkgs (one current rustc) does not carry.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Kani and the Charon its compiler names as a path dependency (a submodule at this commit),
    # built from source by nix/kani.nix: flake inputs, so its Cargo.lock is read at evaluation.
    kani = {
      url = "github:model-checking/kani/kani-0.68.0";
      flake = false;
    };
    charon = {
      url = "github:AeneasVerif/charon/b250680abd40ff1aaa07081d0497dc2755ed112e";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      treefmt-nix,
      advisory-db,
      crane,
      rust-overlay,
      kani,
      charon,
    }:
    let
      inherit (nixpkgs) lib;
      # aarch64-darwin builds the tools without their tpm2 feature (nix/package-common.nix); the
      # NixOS tests, the PC/SC sandbox probe and the TPM tools are Linux only.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      # One evaluation per system, shared by every output: nixpkgs, treefmt, and cakeys and the
      # tools around it (pkgs.nix).
      perSystem = lib.genAttrs systems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          # The AWS CloudHSM client (nix/cloudhsm.nix) is unfree: it alone is allowed, on an
          # instance of nixpkgs evaluated only when one of its packages is.
          pkgsCloudhsm = import nixpkgs {
            inherit system;
            config.allowUnfreePredicate = p: lib.hasPrefix "cloudhsm-" (lib.getName p);
          };
          local = import ./pkgs.nix {
            inherit pkgs pkgsCloudhsm advisory-db;
            craneLib = crane.mkLib pkgs;
            rustBin = rust-overlay.lib.mkRustBin { } pkgs;
            kani-src = kani;
            charon-src = charon;
          };
        in
        {
          inherit system pkgs local;
          inherit (pkgs.stdenv.hostPlatform) isLinux;
          treefmt = treefmt-nix.lib.evalModule pkgs ./treefmt.nix;
          # The integration tests run the crane build (nix/package-crane.nix), as every check does.
          mkTest =
            kind:
            import ./nix/test.nix {
              inherit pkgs kind;
              cakeys = local.cakeys-crane;
              module = self.nixosModules.default;
            };
        }
      );
      forAllSystems = f: lib.mapAttrs (_: f) perSystem;
    in
    {
      lib = import ./nix/lib.nix;

      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.cakeys.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.cakeys;
        };

      packages = forAllSystems (
        {
          system,
          pkgs,
          local,
          isLinux,
          mkTest,
          ...
        }:
        let
          # CI's jobs split the checks (.github/workflows/checks.yml): these need a VM or are the
          # fuzz run; Kani has a runner of its own; every other check, a new one included, is
          # checks-no-vm's.
          vmChecks = [
            "fuzz"
            "vm"
            "module"
            "tpm"
          ];
        in
        {
          default = local.cakeys;
          inherit (local)
            cakeys
            cakeys-crane
            caprobe
            camigrate
            p11-fault
            softhsm-unwrap-value-len
            cloud-tools
            pkcs11-check
            ;
          # What the tests reach, and what they would not notice changing (nix/package-crane.nix):
          # reports, not checks.
          inherit (local.cakeys-crane) coverage mutants spec-coverage;
          # The mutation gate over reports of cakeys-crane.mutantsTier (nix/mutants-baseline.py,
          # .github/workflows/mutants.yml), from the checkout the reports were built from:
          # `nix run .#mutants-gate -- --mode diff <report>...`. Its own tests run as it builds, and
          # two of them read the committed baseline: it loads within its `max`, and a copy of it
          # in report mode, once seeded, passes and then fails on one new survivor.
          mutants-gate =
            let
              # The script with the lexer it loads beside it (nix/rust-lexer.py).
              gate = pkgs.lib.fileset.toSource {
                root = ./nix;
                fileset = pkgs.lib.fileset.unions [
                  ./nix/mutants-baseline.py
                  ./nix/rust-lexer.py
                ];
              };
            in
            pkgs.runCommand "cakeys-mutants-gate" { meta.mainProgram = "mutants-gate"; } ''
              ${pkgs.python3}/bin/python3 -I ${./nix/mutants-baseline-tests.py} ${gate}/mutants-baseline.py \
                ${./nix/mutants-baseline.toml}
              mkdir -p $out/bin
              printf '#!%s\nexec %s -I %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 \
                ${gate}/mutants-baseline.py >$out/bin/mutants-gate
              chmod +x $out/bin/mutants-gate
            '';
          # Every check but the fuzz smoke run and the Kani proofs, whose builds cannot reuse
          # crane's dependencies: the gate while working (`nix build .#checks-crane-only`);
          # `nix flake check` adds those two.
          checks-crane-only = pkgs.linkFarm "checks-crane-only" (
            builtins.removeAttrs self.checks.${system} [
              "fuzz"
              "kani"
            ]
          );
          # Every check that needs no VM, no fuzz run and no Kani, and the VM tests with the fuzz
          # run: two of CI's three jobs, Kani the third.
          checks-no-vm = pkgs.linkFarm "checks-no-vm" (
            builtins.removeAttrs self.checks.${system} (vmChecks ++ [ "kani" ])
          );
          checks-vm = pkgs.linkFarm "checks-vm" (
            lib.filterAttrs (name: _: builtins.elem name vmChecks) self.checks.${system}
          );
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          inherit (local) kmsp11 kmsp11-fips kani;
          inherit (local.cloudhsm)
            cloudhsm-pkcs11
            cloudhsm-cli
            cloudhsm-dyn
            cloudhsm-openssl-provider
            ;
        }
        // lib.optionalAttrs isLinux {
          inherit (local) pcsc-probe tpm2-pkcs11-vendor;
          # systemd-nspawn variant of the integration test. Needs the `uid-range` system feature
          # (nix.conf: `system-features = ... uid-range` and `auto-allocate-uids = true`).
          test-nspawn = mkTest "container";
        }
      );

      # Not cached: a fresh nonce makes a new derivation each time.
      # nix build --impure --expr '(builtins.getFlake "path:.").legacyPackages.x86_64-linux.pcscSandboxProbe { nonce = "1"; }'
      legacyPackages = forAllSystems (
        {
          system,
          pkgs,
          local,
          isLinux,
          ...
        }:
        lib.optionalAttrs isLinux {
          pcscSandboxProbe =
            { nonce }:
            import ./nix/pcsc-sandbox-probe.nix {
              inherit system nonce;
              inherit (local) pcsc-probe;
              inherit (pkgs) bash coreutils;
            };
        }
      );

      apps = forAllSystems (
        { pkgs, local, ... }:
        import ./apps.nix {
          inherit pkgs;
          inherit (local)
            camigrate
            caprobe
            demo
            deny
            fuzz
            pcsc-probe
            pkcs11-check
            softhsm-unwrap-value-len
            ;
        }
      );

      checks = forAllSystems (
        {
          pkgs,
          local,
          treefmt,
          mkTest,
          ...
        }:
        import ./checks.nix {
          inherit
            pkgs
            self
            treefmt
            mkTest
            ;
          inherit (local)
            pcsc-probe
            deny
            fuzz
            softhsm-unwrap-value-len-tested
            ;
          kani-library-lock = local.kani.libraryLock;
          # Every check runs the crane build (packages.cakeys-crane).
          cakeys = local.cakeys-crane;
          demo = local.demo-crane;
        }
      );

      devShells = forAllSystems (
        {
          pkgs,
          local,
          isLinux,
          ...
        }:
        {
          default = pkgs.mkShell {
            inputsFrom = [ local.cakeys ];
            packages =
              with pkgs;
              [
                clippy
                rustfmt
                rust-analyzer
                # The crate dependency graph: `cargo depgraph --workspace-only | dot -Tsvg`.
                cargo-depgraph
                graphviz
                softhsm
                kryoptic
                opensc
                openssl
                pcsc-tools
                pkg-config
                local.mezura
                local.pkcs11-check
                # crates/core/spec/lock.qnt, and the model-based test that runs it.
                quint
                # The unit tier of the mutation gate, run here: `cargo mutants -p <crate> --in-diff
                # <(git diff …)` (scripts/mutants-diff.sh runs both tiers on the Linux builder).
                cargo-mutants
                # The review of the tests' snapshots: `cargo insta review` (docs/DEVELOPMENT.md,
                # "Snapshots").
                cargo-insta
              ]
              # The TPM stack the tpm2 tests and probes run on (nix/tpm2-test-env.sh).
              ++ lib.optionals isLinux [
                tpm2-tss
                swtpm
                tpm2-abrmd
                tpm2-tools
                tpm2-pkcs11
                dbus
              ];
          };
        }
      );

      # treefmt over the whole tree (treefmt.nix): formatters and linters, one command.
      formatter = forAllSystems ({ treefmt, ... }: treefmt.config.build.wrapper);
    };
}
