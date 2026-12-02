# Title

pkcs11-check: init at 0.3.2; python3Packages.pytest-reportlog: init at 1.0.0

# Body (paste below this line)

<!-- Write the summary yourself: nixpkgs' AI policy (CONTRIBUTING.md, "Use of LLM output in prose") bans LLM-written prose in PR descriptions. Facts to draw on are in the notes section of this file. Homepages: https://github.com/mingulov/pkcs11-check and https://github.com/pytest-dev/pytest-reportlog -->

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

- Branch `init-pkcs11-check` of Princemachiavelli/nixpkgs (pushed), based on upstream/master 35fb3ea7289d. The dependency is committed first so that each commit builds on its own.
  - 87ce64156457 `python3Packages.pytest-reportlog: init at 1.0.0`
  - 403eb067e421 `pkcs11-check: init at 0.3.2`
- Version: cakeys pins 0.2.3, but upstream is now at 0.3.2 (2026-11-29), so this inits at 0.3.2. Its runtime dependency names are the same 13 that cakeys lists for 0.2.3; cryptography>=49 is satisfied by nixpkgs' 50.0.2.
- pytest-reportlog:
  - Lives in `pkgs/development/python-modules/pytest-reportlog` with an entry in `python-packages.nix`. It is a library, so not by-name.
  - It is fetched from GitHub because the sdist ships only `src/` and no tests. `SETUPTOOLS_SCM_PRETEND_VERSION` is set for hatch-vcs.
  - Tests: 11 passed with pytest-xdist present (one test needs it). Output: `/nix/store/8ivypvm35jkdhyz72hxnkg2mns93mcmr-python3.14-pytest-reportlog-1.0.0`.
  - Also relevant to reviewers: `pkgs/development/python-modules/cloudpathlib/default.nix` has a comment "missing pytest-reportlog test dependency".
- pkcs11-check:
  - It runs its suite through `sys.executable -m pytest` subprocesses, which do not see the wrapper's site dirs. That is why `makeWrapperArgs` prefixes PYTHONPATH with `$out` plus `makePythonPath dependencies`, the same approach cakeys uses.
  - `strictDeps`/`__structuredAttrs` are set, because nixpkgs-vet requires both for new by-name packages.
  - Tests: upstream's meta-suite runs with pytestCheckHook + xdist. preCheck puts `src/` on PYTHONPATH because the tests address the suite by its `src/` paths. Result: 15459 passed, 373 skipped, 6 xfailed, in one build plus two `nix-build --check` reruns, all green.
  - 16 tests are disabled:
    - Four need `uv`.
    - Four replace PYTHONPATH for a subprocess that must import pkcs11_check.
    - One expects JSON parsing of 20000 nested lists to fail. Verified: Python 3.14.10 parses it, 3.13.18 raises RecursionError.
    - Five `test_mint_*` tests in test_token_admin_contract.py compare `os.listdir(tempfile.gettempdir())` before and after. Under xdist they see other workers' temporary files, which failed 3 of 5 runs.
    - Two `test_isolated_path_*` tests in test_call_counters_results.py exited 2 intermittently under xdist. Cause not established.
    - Upstream CI runs the suite without xdist. A serial run was not tried, because it would be far slower than the roughly 4 minutes the parallel run takes.
  - `versionCheckHook` passes (`pkcs11-check --version`).
  - Output: `/nix/store/fjsjbagz6rqs9prgbn2biss7nddy0rgj-pkcs11-check-0.3.2`.
  - Manual smoke test against SoftHSM: `pkcs11-check info --module .../libsofthsm2.so` listed the token and its 79 mechanisms.
  - The wrapper's PYTHONPATH lets the bare interpreter collect the bundled suite: 3491 tests collected.
  - `pkcs11-check test --category digest` against SoftHSM did start its `python -m pytest` subprocess on the bundled testcases, but I did not let it finish.
  - `pkcs11-check list-tests` printed "0 node-ids matched (all)", with and without `--module`. The cause is not established.
- nixpkgs-vet reports "Validated successfully". treefmt made no changes.
- Possible reviewer question (pkgs/README.md acceptance): pkcs11-check is "Development Status :: 4 - Beta" with frequent releases (0.3.0 to 0.3.2 in ten days).
- License: MIT OR Apache-2.0 (from pyproject), `mainProgram = "pkcs11-check"`. The second entry point, `pkcs11-check-report`, is also installed.
- Disclosure: as for the other branches, the commits have both `Assisted-by:` and `Co-Authored-By:`, and the policy says the latter does not satisfy it.
