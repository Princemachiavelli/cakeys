# Title

kmsp11, kmsp11-fips: init at 1.9

# Body (paste below this line)

<!-- Write the summary yourself: nixpkgs' AI policy (CONTRIBUTING.md, "Use of LLM output in prose") bans LLM-written prose in PR descriptions. Facts to draw on are in the notes section of this file. Homepage: https://github.com/GoogleCloudPlatform/kms-integrations -->

## Things done

- [ ] Fits [CONTRIBUTING.md], [pkgs/README.md], [maintainers/README.md] and other READMEs.
- [ ] Follows the [automation/AI policy].
- Built on platform:
  - [x] x86_64-linux
  - [ ] aarch64-linux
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

- Branch `init-kmsp11` of Princemachiavelli/nixpkgs (pushed), based on upstream/master 35fb3ea7289d.
  - 758e55f7976c `kmsp11: init at 1.9`
  - 441ada8f8b9a `kmsp11-fips: init at 1.9`
- Files: `pkgs/by-name/km/kmsp11/{package.nix,release-signing-key.pem}`, `pkgs/by-name/km/kmsp11-fips/package.nix` (the by-name override pattern, `kmsp11.override { fips = true; }`).
- Upstream: release `pkcs11-v1.9` (2025-12-09), the latest PKCS #11 release. Assets are linux-amd64, linux-amd64-fips and windows-amd64 only, so `platforms = [ "x86_64-linux" ]`.
- Prebuilt binary: `sourceProvenance = [ binaryNativeCode ]`, Apache-2.0. `preInstall` runs `openssl dgst -sha384 -verify` against the release signing key. The key is copied verbatim from `kmsp11/docs/user_guide.md` at tag `pkcs11-v1.9` (SHA-256 of the pem: 25d87b5c...ddd0). Both builds print "Verified OK".
- Built with `nix-build -A kmsp11 -A kmsp11-fips` (sandboxed): `/nix/store/z3kxyc11paqrypyihw3hp5n0y55ndp3f-kmsp11-1.9` and `/nix/store/6m9i8jz2yd02x21h2194mx02sihlydy5-kmsp11-fips-1.9`. autoPatchelf: 0 unsatisfied dependencies. The library dlopens, checked with Python ctypes resolving `C_GetFunctionList`. No C_Initialize against Cloud KMS: that needs a config file and GCP credentials.
- Formatted with the tree's own `ci` treefmt (nixfmt + nixf-diagnose): no changes. nixpkgs-vet was run with `nix-build ci -A nixpkgs-vet --arg base <upstream/master worktree> --arg head <this worktree>`. The first run flagged missing `strictDeps`/`__structuredAttrs` (NPV-164/166), which are now set. The re-run reports "Validated successfully".
- Possible reviewer question: pkgs/README.md says library packages should have a dependent, or failing that a minimal `passthru.tests`. Nothing in nixpkgs uses kmsp11, and no test was added, because a real test needs GCP credentials.
- No `passthru.updateScript`: nix-update would only refresh the default variant's hash, not the fips one.
- Disclosure: the commits carry `Assisted-by: Claude Code (Claude Opus 5.5)` as the policy requires, plus the `Co-Authored-By:` trailer you asked for. The policy says Co-authored-by does not satisfy it and that AI attributions in other formats can get a PR closed, so you may want to drop that trailer before pushing. The PR description also needs its own disclosure (policy, "Transparency").
