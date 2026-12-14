{
  description = "Content-addressed identity for PKCS#11 (and later TPM) keys";

  # What CI builds (.github/workflows/checks.yml), in the cakeys Cachix cache. Nix asks before it
  # uses a flake's substituters, unless the user is trusted or accept-flake-config is set.
  nixConfig = {
    extra-substituters = [ "https://cakeys.cachix.org" ];
    extra-trusted-public-keys = [ "cakeys.cachix.org-1:e8DJQCdsXgH9tVRvEpstfs2JhpJLCZ3TiTClMkm2ZTE=" ];
  };

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";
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
    # The OASIS PKCS#11 headers: nix/pkcs11 reads pkcs11t.h, and caprobe's baseline test reads
    # published/3-02 through $PKCS11_HEADERS (set by the dev shell and every crane build).
    pkcs11-oasis = {
      url = "github:oasis-tcs/pkcs11/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6";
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
      pkcs11-oasis,
    }:
    let
      inherit (nixpkgs) lib;
      # The OASIS PKCS#11 3.2 headers (the input pkcs11-oasis).
      pkcs11Headers = "${pkcs11-oasis}/published/3-02";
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
          # nixpkgs as it is: no overlay. The newer kryoptic, swtpm and libtpms are pkgs.nix's,
          # handed to what tests on them, so nothing of nixpkgs (tpm2-tss, then systemd) is
          # rebuilt against them and cache.nixos.org still serves it.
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
            inherit pkcs11Headers;
          };
        in
        {
          inherit system pkgs local;
          inherit (pkgs.stdenv.hostPlatform) isLinux;
          treefmt = treefmt-nix.lib.evalModule pkgs ./treefmt.nix;
          # The integration tests run the crane build (nix/package-crane.nix) without its check
          # phase, as every check does: the VM job runs no test suite of its own.
          mkTest =
            kind:
            import ./nix/test.nix {
              inherit pkgs kind;
              inherit (local) cakeys;
              module = self.nixosModules.default;
            };
        }
      );
      forAllSystems = f: lib.mapAttrs (_: f) perSystem;
    in
    {
      # Two libraries on nixpkgs' lib, and nothing else at the top:
      #   pkcs11   PKCS#11 itself (nix/pkcs11): its types and helpers, generic and unopinionated
      #   cakeys   cakeys on it: mkKeys (nix/lib.nix) and keysToml, keys.toml as a module-system
      #            schema (nix/keys-toml.nix), with cakeys' own rules. `withConfig settings` is
      #            it with settings, as nixpkgs' `config`: `allowUncheckedUri` lets keysToml.uri
      #            build a URI while Nix evaluates.
      lib =
        let
          pkcs11 = import ./nix/pkcs11 {
            inherit lib;
            header = "${pkcs11Headers}/pkcs11t.h";
          };
          known = [ "allowUncheckedUri" ];
          cakeysWith =
            settings:
            let
              unknown = builtins.filter (n: !builtins.elem n known) (builtins.attrNames settings);
            in
            assert
              unknown == [ ]
              || throw "cakeys.lib.cakeys.withConfig: unknown settings ${builtins.toJSON unknown}; known: ${builtins.toJSON known}";
            import ./nix/lib.nix { inherit lib; }
            // {
              keysToml = import ./nix/keys-toml.nix { inherit lib pkcs11 settings; };
              withConfig = more: cakeysWith (settings // more);
            };
        in
        {
          inherit pkcs11;
          cakeys = cakeysWith { };
        };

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
          # The test slices (checks.nix), a Linux job each; darwin builds them in checks-no-vm.
          testChecks = [
            "tests-1"
            "tests-2"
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
          # The newer modules (pkgs.nix), for what reaches them outside the flake's own builds
          # (scripts/local-tests.sh).
          inherit (local) kryoptic swtpm libtpms;
          # What the tests reach, and what they would not notice changing (nix/package-crane.nix):
          # reports, not checks.
          inherit (local.cakeys-crane) coverage mutants spec-coverage;
          # The mutation gate over reports of cakeys-crane.mutantsTier (`cargo xtask
          # mutants-baseline`, .github/workflows/mutants.yml), run in the checkout the reports were
          # built from: `nix run .#mutants-gate -- --mode diff <report>...`. Its tests are the
          # xtask crate's, in the crane build's check phase; two of them read the committed
          # baseline: it loads within its `max`, and a copy of it in report mode, once seeded,
          # passes and then fails on one new survivor.
          mutants-gate = pkgs.writeShellScriptBin "mutants-gate" ''
            exec ${local.cakeys-crane.xtask}/bin/xtask mutants-baseline "$@"
          '';
          # The Nix library's mutation testing (`cargo xtask nix-mutants`), run in the checkout:
          # each mutant of nix/pkcs11 and nix/keys-toml.nix against checks.keys-toml's eval-time
          # tests, held to nix/nix-mutants-baseline.toml. It evaluates on the host, since the tests
          # instantiate derivations: `nix run .#nix-mutants [-- <file>...]`.
          nix-mutants = pkgs.writeShellScriptBin "nix-mutants" ''
            exec ${local.cakeys-crane.xtask}/bin/xtask nix-mutants \
              --nixpkgs ${pkgs.path} --headers ${pkcs11Headers} "$@"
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
          # Every check that needs no VM, no fuzz run and no Kani (darwin's job), and the same
          # without the test slices (Linux's `light` job, beside a job per slice); the VM tests
          # with the fuzz run (the `vm` job). Kani has a job of its own.
          checks-no-vm = pkgs.linkFarm "checks-no-vm" (
            builtins.removeAttrs self.checks.${system} (vmChecks ++ [ "kani" ])
          );
          checks-light = pkgs.linkFarm "checks-light" (
            builtins.removeAttrs self.checks.${system} (vmChecks ++ testChecks ++ [ "kani" ])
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
        // lib.optionalAttrs (system == "aarch64-linux") {
          # The OP-TEE PKCS#11 TA's profile, probed in QEMU (nix/optee-profile.nix): hours of
          # TCG, so no check; scripts/regen-optee-profile.sh builds it.
          optee-profile = import ./nix/optee-profile.nix {
            inherit pkgs;
            inherit (local) cakeys;
            profiles = ./profiles/modules;
            name = "optee-pkcs11/4.7";
          };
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
          inherit pkgs pkcs11Headers;
          inherit (local)
            camigrate
            caprobe
            demo
            deny
            fuzz
            kryoptic
            pcsc-probe
            pkcs11-check
            softhsm-unwrap-value-len
            swtpm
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
            kryoptic
            softhsm-unwrap-value-len-tested
            swtpm
            ;
          kani-library-lock = local.kani.libraryLock;
          # The crane build (packages.cakeys-crane) for its test slices, lints and reports, and
          # its binaries (packages.cakeys) for every check that runs them.
          crane = local.cakeys-crane;
          inherit (local) cakeys demo;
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
          # On the stdenv the crane builds use (pkgs.nix, `linkerStdenv`): cargo links with mold on
          # Linux here too, scripts/local-tests.sh included.
          default = pkgs.mkShell.override { stdenv = local.linkerStdenv pkgs; } {
            inputsFrom = [ local.cakeys ];
            # caprobe's baseline test reads the OASIS headers from here (flake input pkcs11-oasis).
            PKCS11_HEADERS = pkcs11Headers;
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
                local.kryoptic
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
                local.swtpm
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
