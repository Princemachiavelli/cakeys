# The flake's own derivations (flake.nix): cakeys and the tools around it. The packages,
# apps, checks and devShell outputs all draw from this one set.
{
  pkgs,
  pkgsCloudhsm,
  advisory-db,
  craneLib,
  rustBin,
  kani-src,
  charon-src,
  # The OASIS PKCS#11 headers' directory (flake input pkcs11-oasis), for caprobe's baseline test.
  pkcs11Headers,
}:
let
  # The toolchain at Cargo.toml's rust-version, for checks.msrv: rust-overlay names releases in
  # full (1.89 is 1.89.0).
  msrvToolchain =
    let
      v = (pkgs.lib.importTOML ./Cargo.toml).workspace.package.rust-version;
    in
    rustBin.stable.${if pkgs.lib.length (pkgs.lib.splitString "." v) == 2 then "${v}.0" else v}.minimal;
  # mold links every Rust build of the workspace on Linux (`useMoldLinker`: the stdenv's cc passes
  # -fuse-ld=mold), so a test binary links in a fraction of the time ld.bfd takes; the mutation
  # gate links them again for every mutant. A stdenv, so what builds with it needs no flag of its
  # own: the crane builds, the fuzz run and the dev shell (flake.nix). darwin keeps its linker:
  # mold does not write Mach-O.
  linkerStdenv =
    p: if p.stdenv.hostPlatform.isLinux then p.stdenvAdapters.useMoldLinker p.stdenv else p.stdenv;
in
rec {
  inherit linkerStdenv;
  # kryoptic (nix/kryoptic, a newer release) and the software TPM, swtpm and libtpms
  # (nix/swtpm.nix, nix/libtpms.nix, master past nixpkgs' snapshots). Not an overlay: each is
  # handed to what tests on it (the crane build's tests, the examples, the demo, the apps, the
  # VM's TPM, the dev shell), so no package of nixpkgs is rebuilt against them.
  kryoptic = pkgs.callPackage ./nix/kryoptic/package.nix { };
  libtpms = pkgs.callPackage ./nix/libtpms.nix { };
  swtpm = pkgs.callPackage ./nix/swtpm.nix { libtpmsHead = libtpms; };
  # What users get (packages.default, the NixOS module's default, the apps): the build every check
  # and CI job builds, without running its test suites again.
  cakeys = cakeys-crane.unchecked;
  # The build with crane (nix/package-crane.nix) and its test suites: its dependencies built once
  # per Cargo.lock, so the checks (and their clippy and minimal builds) rebuild only cakeys' crates.
  cakeys-crane = pkgs.callPackage ./nix/package-crane.nix {
    inherit
      msrvToolchain
      pkcs11Headers
      kryoptic
      swtpm
      ;
    # Every derivation of it on the mold stdenv. Kani's own build (below) keeps the plain one.
    craneLib = craneLib.overrideScope (_: _: { stdenvSelector = linkerStdenv; });
    kani = if pkgs.stdenv.hostPlatform.system == "x86_64-linux" then kani else null;
  };
  # The module measurer, the key mover (README.md, "Three tools") and the fault-injecting PKCS#11
  # module (docs/FAULT_SHIM.md): outputs of the same build.
  inherit (cakeys) caprobe camigrate;
  p11-fault = cakeys.p11fault;
  pcsc-probe = pkgs.callPackage ./nix/pcsc-probe.nix { };
  # nixpkgs' tpm2-pkcs11 with the vendor-mechanism patches of upstream/tpm2-pkcs11/ (the module
  # the tpm2 provider's vendor path is tested with; nix/package-common.nix).
  tpm2-pkcs11-vendor = pkgs.callPackage ./nix/tpm2-pkcs11-vendor.nix { };
  mezura = pkgs.callPackage ./nix/mezura.nix { };
  # A second opinion on the reference modules beside caprobe's profiles (docs/PLAN.md A6).
  pkcs11-check = pkgs.callPackage ./nix/pkcs11-check.nix { };
  # OpenTofu and the AWS CLI for scripts/cloud/aws.sh (docs/CLOUD_HSM.md).
  cloud-tools = pkgs.callPackage ./nix/cloud-tools.nix { };
  # Google's Cloud KMS PKCS#11 library, and its FIPS build, x86_64-linux only.
  kmsp11 = pkgs.callPackage ./nix/kmsp11.nix { };
  kmsp11-fips = pkgs.callPackage ./nix/kmsp11.nix { fips = true; };
  # The AWS CloudHSM client, unfree, x86_64-linux only: cloudhsm-pkcs11, cloudhsm-cli,
  # cloudhsm-dyn (the OpenSSL engine) and cloudhsm-openssl-provider.
  cloudhsm = import ./nix/cloudhsm.nix {
    inherit (pkgsCloudhsm)
      lib
      stdenv
      fetchurl
      dpkg
      autoPatchelfHook
      ;
  };
  # cargo-deny: the sandboxed checks.deny (advisories against the pinned
  # RustSec database, licenses, bans, sources) and the online apps.deny-online (yanked —
  # registry metadata the sandbox has no network for). Configuration: deny.toml.
  deny = pkgs.callPackage ./nix/deny.nix {
    inherit advisory-db;
    # cryptoki is a git source at a pinned rev (Cargo.toml), fetched with builtins.fetchGit.
    cargoDeps = pkgs.rustPlatform.importCargoLock {
      lockFile = ./Cargo.lock;
      allowBuiltinFetchGit = true;
    };
  };
  # Kani, from source (nix/kani.nix), x86_64-linux only: checks.kani runs the proofs in
  # cakeys_core::fuzzing with it.
  kani = pkgs.callPackage ./nix/kani.nix {
    inherit
      craneLib
      rustBin
      kani-src
      charon-src
      ;
  };
  # cargo-fuzz (fuzz/): a fixed-seed smoke run in checks.fuzz, and apps.fuzz for long runs.
  fuzz = pkgs.callPackage ./nix/fuzz.nix { stdenv = linkerStdenv pkgs; };
  # SoftHSM with the upstream/softhsm/ patch (CKA_VALUE_LEN on unwrapped keys, SoftHSMv2 #628),
  # and the same with SoftHSM's own test suite run: checks.softhsm-unwrap-value-len.
  softhsm-unwrap-value-len = pkgs.callPackage ./nix/softhsm-unwrap-value-len.nix { };
  softhsm-unwrap-value-len-tested = pkgs.callPackage ./nix/softhsm-unwrap-value-len.nix {
    withTests = true;
  };
  # The walkthrough of cakeys' main ideas on SoftHSM and kryoptic: apps.demo, checks.demo.
  demo = pkgs.callPackage ./nix/demo.nix { inherit cakeys kryoptic; };
  # The demo the checks run, on the crane build.
  demo-crane = pkgs.callPackage ./nix/demo.nix {
    cakeys = cakeys-crane;
    inherit kryoptic;
  };
}
