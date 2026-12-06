# kryoptic 1.5.5, ahead of nixpkgs (1.5.4): nixpkgs' package.nix with NixOS/nixpkgs#598196
# applied, which vendors the Cargo.lock upstream does not ship (Cargo.lock here, made with
# `cargo generate-lockfile` in the v1.5.5 source) in place of the cargoPatches lockfile. The
# flake's overlay puts it at pkgs.kryoptic (flake.nix). Drop this when nixpkgs has 1.5.5.
{
  lib,
  stdenv,
  rustPlatform,
  fetchFromGitHub,
  clang,
  glibc,
  openssl,
  pkg-config,
  sqlite,
  withPostQuantum ? true,
}:

rustPlatform.buildRustPackage (finalAttrs: {
  pname = "kryoptic";
  version = "1.5.5";

  src = fetchFromGitHub {
    owner = "latchset";
    repo = "kryoptic";
    tag = "v${finalAttrs.version}";
    hash = "sha256-4D9A6PupcDyKfo4dgdUvbfRH4QDUi1ihDgAvoPAUITI=";
  };

  env = {
    # Pass these include paths for bindgen in via the environment.
    ${if !stdenv.hostPlatform.isDarwin then "OSSL_BINDGEN_CLANG_ARGS" else null} =
      "-I${lib.getInclude glibc}/include";
    LIBCLANG_PATH = "${lib.getLib clang.cc}/lib";
  };

  nativeBuildInputs = [ pkg-config ];

  buildInputs = [
    openssl
    sqlite
  ];

  cargoLock.lockFile = ./Cargo.lock;

  postPatch = ''
    ln -s ${./Cargo.lock} Cargo.lock
  '';

  cargoBuildFlags = [
    "--no-default-features"
    "--features=${
      lib.concatStringsSep "," (
        [
          "standard"
          "sqlitedb"
          "nssdb"
          "log"
        ]
        ++ lib.optionals withPostQuantum [
          "pqc" # post-quantum
        ]
        ++ lib.optionals (!stdenv.hostPlatform.isStatic) [
          "dynamic"
        ]
      )
    }"
  ];

  doCheck = true;

  meta = {
    description = "A PKCS#11 soft token written in Rust.";
    homepage = "https://github.com/latchset/kryoptic";
    license = lib.licenses.gpl3Only;
    platforms = lib.platforms.all;
  };
})
