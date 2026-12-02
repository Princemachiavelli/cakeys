# Title

aws-cloudhsm-client: init at 5.18.1

# Body (paste below this line)

<!-- Write the summary yourself: nixpkgs' AI policy (CONTRIBUTING.md, "Use of LLM output in prose") bans LLM-written prose in PR descriptions. Facts to draw on are in the notes section of this file. Homepage: https://docs.aws.amazon.com/cloudhsm/latest/userguide/client-history.html -->

## Things done

- [ ] Fits [CONTRIBUTING.md], [pkgs/README.md], [maintainers/README.md] and other READMEs.
- [ ] Follows the [automation/AI policy].
- Built on platform:
  - [x] x86_64-linux
  - [x] aarch64-linux
  - [ ] aarch64-darwin
- Tested, as applicable:
  - [ ] Basic functionality of all binary files, usually in `./result/bin/`.
  - [ ] Ran `nixpkgs-review` on this PR. See [nixpkgs-review usage].
  - [ ] [Package tests] at `passthru.tests`.
  - [ ] [NixOS tests] in [nixos/tests].
  - [ ] Tests in [lib/tests] or [pkgs/test] for functions and "core" functionality.
- [Nixpkgs Release Notes]
  - [ ] Package update: when the change is major or breaking.
- [NixOS Release Notes]
  - [ ] Module addition: when adding a new NixOS module.
  - [ ] Module update: when the change is significant.

[Package tests]: https://github.com/NixOS/nixpkgs/blob/master/pkgs/README.md#package-tests
[NixOS tests]: https://nixos.org/manual/nixos/unstable/index.html#sec-nixos-tests
[nixpkgs-review usage]: https://github.com/Mic92/nixpkgs-review#usage

[CONTRIBUTING.md]: https://github.com/NixOS/nixpkgs/blob/master/CONTRIBUTING.md
[automation/AI policy]: https://github.com/NixOS/nixpkgs/blob/master/CONTRIBUTING.md#automationai-policy
[lib/tests]: https://github.com/NixOS/nixpkgs/blob/master/lib/tests
[maintainers/README.md]: https://github.com/NixOS/nixpkgs/blob/master/maintainers/README.md
[nixos/tests]: https://github.com/NixOS/nixpkgs/blob/master/nixos/tests
[pkgs/README.md]: https://github.com/NixOS/nixpkgs/blob/master/pkgs/README.md
[pkgs/test]: https://github.com/NixOS/nixpkgs/blob/master/pkgs/test
[Nixpkgs Release Notes]: https://github.com/NixOS/nixpkgs/blob/master/doc/release-notes
[NixOS Release Notes]: https://github.com/NixOS/nixpkgs/blob/master/nixos/doc/manual/release-notes

---

# Notes for you (not for the PR body)

- Branch `init-cloudhsm` of Princemachiavelli/nixpkgs (pushed), based on upstream/master 35fb3ea7289d.
  - 6ac52b4fcfd6 `aws-cloudhsm-client: init at 5.18.1`
- Packaging decision: one package, `pkgs/by-name/aw/aws-cloudhsm-client/package.nix`, which unpacks all four Ubuntu 26.04 debs (cloudhsm-pkcs11, cloudhsm-dyn, cloudhsm-openssl-provider, cloudhsm-cli) into one output. The reasons:
  - The debs share no files.
  - All four carry the same LICENSE.txt (same SHA-256).
  - by-name does not let four directories share one builder, so four attributes would mean four near-identical files.
  - cakeys' four separate attrs map onto the paths of this output: `lib/libcloudhsm_pkcs11.so`, `lib/engines-3/cloudhsm.so`, `lib/ossl-modules/cloudhsm.so` and `bin/cloudhsm-cli`.

  If a reviewer wants them split, the alternative is the `inherit (callPackages ../path { }) …` pattern from pkgs/by-name/README.md, outside by-name.
- Version: 5.18.1 is still the latest SDK 5 release per latest-releases.html (checked today). The amd64 hashes match AWS's published SHA-256. aarch64-linux is included because AWS ships arm64 debs for 26.04; their hashes came from downloading the debs with nix-prefetch-url.
- The ".deb from u26.04" choice comes from cakeys: the binaries need glibc 2.39, and the OpenSSL provider is published only for 26.04.
- Unfree (AWS Customer Agreement), `sourceProvenance = [ binaryNativeCode ]`, `mainProgram = "cloudhsm-cli"`.
- Builds:
  - x86_64-linux: `NIXPKGS_ALLOW_UNFREE=1 nix-build -A aws-cloudhsm-client` gives `/nix/store/fypi5jayhq8xbbgrzidx8qkcyahvva2r-aws-cloudhsm-client-5.18.1`.
  - aarch64-linux: built on the configured remote builder (nixbuild.net), with `--argstr system aarch64-linux`. It gives `/nix/store/bdlpz75qsx3f5rkb55d8ksg8ksrqm2v8-aws-cloudhsm-client-5.18.1`, and its versionCheck passes too.
  - autoPatchelf: 0 unsatisfied dependencies (each binary needs only libgcc_s besides glibc).
  - The installCheck `versionCheckHook` passes (`cloudhsm-cli 5.18.1`).
  - `openssl list -providers -provider-path result/lib/ossl-modules -provider cloudhsm` gets as far as provider init, which fails ("init fail"). The module dlopens; why init fails was not established, though no cluster config was present. Nothing was run against a real HSM.
- Known limitations, worth putting in your summary:
  - The `configure-*` tools write only under `/opt/cloudhsm/etc`.
  - The libraries read `CLOUDHSM_CONFIG_FILENAME` or fall back to `/opt/cloudhsm/etc/<pkg>.cfg`.
  - `etc/` in the output holds AWS's templates.
- No updateScript: AWS publishes no machine-readable version feed.
- Formatted with the tree's `ci` treefmt (no changes). nixpkgs-vet (`nix-build ci -A nixpkgs-vet` against upstream/master) reports "Validated successfully".
- Disclosure: as for kmsp11, the commit has both `Assisted-by:` and `Co-Authored-By:`, and the policy says the latter does not satisfy it.
