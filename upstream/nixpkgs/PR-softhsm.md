# Title

softhsm: backport fixes from upstream main, enable tests

# Body (paste below this line)

<!-- Write the summary yourself: nixpkgs' AI policy (CONTRIBUTING.md, "Use of LLM output in prose") bans LLM-written prose in PR descriptions. Facts to draw on are in the notes section of this file. The upstream PRs are https://github.com/softhsm/SoftHSMv2/pull/854, /857, /897 and /925. Upstream issues: #628 (CKA_VALUE_LEN), #780 (crash at exit). -->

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

- Branch `softhsm-backports` of Princemachiavelli/nixpkgs (pushed), based on upstream/master 35fb3ea7289d.
  - c2988875791f `softhsm: backport fixes from upstream main, enable tests`
  - softhsm has few reverse dependencies (openssh, esptool, pkcs11-provider, step-kms-plugin, pykcs11 tests), so master is the target.
- Patches, all merged on SoftHSMv2 main after 2.7.0, applied in this order:
  1. **#854** "check key type in C_SignInit/C_VerifyInit to prevent crash" (main 5a3466fb516b).
     - In-tree, `sign-verify-init-key-type.patch`. Upstream's patch fails 8 hunks on 2.7.0, all of them ML-DSA context, which 2.7.0 lacks.
     - The adapted patch drops the ML-DSA hunks and adds the `isGOST` declarations and the test registrations by hand. Everything else is upstream's text, including the new `testSignInitWrongKeyType`/`testVerifyInitWrongKeyType` cppunit tests.
  2. **#857** "Support multipart operation on hashed ECDSA" (main f59e8f47fbdc).
     - `fetchpatch` of the upstream commit, excluding `BotanECDSA.*` (nixpkgs builds the OpenSSL backend) and `OSSLECDSA.cpp`.
     - Two of that file's hunks fail on 2.7.0 because main's init functions take `MechanismParam` (#833).
     - `OSSLECDSA.cpp` therefore comes from in-tree `multipart-hashed-ecdsa-openssl.patch`, cakeys' adaptation, which uses 2.7.0's `(param, paramLen)`. I applied upstream's patch with rejects and diffed it against the adapted one: the remaining files are identical, and only the two rejected hunks differ.
  3. **#897** "Never destroy module-wide singletons via static teardown" (main 9ad87341c94f). `fetchpatch`, applies unchanged. Fixes #780, a crash at exit under OpenSSL's atexit cleanup (pkcs11-provider over SoftHSM).
  4. **#925** "C_UnwrapKey: set CKA_VALUE_LEN on the unwrapped secret key" (main e9f29f95de74).
     - `fetchpatch` with `excludes = [ "src/lib/test/SymmetricAlgorithmTests.*" ]`: that test file's hunk depends on a CKM_AES_CBC wrap test that 2.7.0 does not have.
     - The fix itself and the `AsymWrapUnwrapTests` check are applied.
     - Fixes #628.
  - #834 (private OpenSSL library context) is deliberately not included: it is not merged upstream.
- Tests:
  - `doCheck` is now on, with `pkg-config` in nativeCheckInputs and `cppunit` in checkInputs. configure finds cppunit only through pkg-config, and without it the test binaries fail to link.
  - All 7 suites pass on x86_64-linux: cryptotest, datamgrtest, objstoretest, sessionmgrtest, slotmgrtest, handlemgrtest, p11test.
  - `doCheck = !stdenv.hostPlatform.isDarwin`, based on cakeys' note that on darwin libtool builds libsofthsm2.so as an MH_BUNDLE and p11test cannot link against it. I did not verify this on darwin.
  - Output: `/nix/store/mf1nhfvg58pxzlhwvvbl07ly509invx6-softhsm-2.7.0`.
- Reproduction for #854 (cakeys `upstream/softhsm/repro-sign-mismatch/`): sign_mismatch.c calls C_SignInit with a P-256 private key under each listed signing mechanism, then C_Sign.
  - Unpatched 2.7.0 (`run-2.7.0.txt`):
    - CKM_DSA* and CKM_RSA_PKCS_PSS segfault.
    - CKM_RSA_X_509 calls exit(5).
    - The other RSA and EdDSA mechanisms init with CKR_OK, then C_Sign fails.
  - With this branch (`run-nixpkgs-softhsm-backports.txt`, saved beside the others), every non-EC mechanism returns 0x63 CKR_KEY_TYPE_INCONSISTENT from C_SignInit, and the ECDSA ones still sign. Every mechanism that both versions list gives the same result as main 8791ac1 (`run-main-8791ac1.txt`). Main additionally lists SHA3/ML-DSA/SLH-DSA mechanisms, which 2.7.0 does not have.
- Reverse dependencies built against this branch, with `nix-build -A pkcs11-provider -A python3Packages.pykcs11.tests.pytest -A esptool -A step-kms-plugin`. All succeeded:
  - pkcs11-provider 1.3.0: meson tests Ok 123, Fail 0.
  - python3Packages.pykcs11 passthru.tests.pytest.
  - esptool 5.7.0, including its SoftHSM-backed tests: 518 passed.
  - step-kms-plugin 0.17.0.
  - openssh (which also references softhsm) was not built. nixpkgs-review was not run.
- Disclosure: as for the other branches, the commit has both `Assisted-by:` and `Co-Authored-By:`. cakeys' original #925 patch (upstream/softhsm/0001) carried a Claude Co-Authored-By trailer. The two in-tree adapted patches here (#854, #857) were prepared with AI assistance, so you need to review them before submitting.
- Formatted with the tree's `ci` treefmt (no changes). nixpkgs-vet reports "Validated successfully".
