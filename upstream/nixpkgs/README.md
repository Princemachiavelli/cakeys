# nixpkgs: the external packages cakeys builds itself

Status (2026-12-02): **branches pushed to Princemachiavelli/nixpkgs, no PR opened.** Each is
one or two commits on NixOS/nixpkgs master `35fb3ea7289d`, built in the sandbox on x86_64-linux
with its tests, formatted with the tree's treefmt and checked with `nixpkgs-vet`. The owner is in
`maintainers/maintainer-list.nix` (`princemachiavelli`) and maintains each package.

| Branch | Commits | cakeys file it replaces |
|---|---|---|
| `init-kani` | kani: init at 0.68.0 | `nix/kani.nix` (and the rust-overlay nightly) |
| `init-pkcs11-check` | python3Packages.pytest-reportlog: init at 1.0.0; pkcs11-check: init at 0.3.2 | `nix/pkcs11-check.nix` (cakeys pins 0.2.3) |
| `init-kmsp11` | kmsp11: init at 1.9; kmsp11-fips: init at 1.9 | `nix/kmsp11.nix` |
| `init-cloudhsm` | aws-cloudhsm-client: init at 5.18.1 (one package: the PKCS#11 library, the OpenSSL engine and provider, `cloudhsm-cli`) | `nix/cloudhsm.nix` |
| `softhsm-backports` | softhsm: backport fixes from upstream main, enable tests (#854, #857, #897, #925; not #834, unmerged) | `nix/softhsm-unwrap-value-len.nix`'s 0001–0003 |

- **mezura** is not here: NixOS/nixpkgs#587531 (`mezura: init at 3.4.0`, another contributor)
  is open; cakeys' `nix/mezura.nix` pins 3.5.0, so a bump there is the way in.
- **Kani** builds with nixpkgs' stable rustc 1.99.1 and `RUSTC_BOOTSTRAP=1`, no nightly: its
  pinned nightly-2026-08-21 is about six days after 1.99's branch point, and kani-compiler needs
  no source patch. It must move in lockstep with nixpkgs' rustc (1.100 will likely break it
  until a Kani release pins a matching nightly). A sample of 153 of Kani's own tests matched the
  nightly build's exit status in every case.
- **tpm2-pkcs11**, a possible small follow-up: nixpkgs' package excludes `pkcs11-tool.sh` and
  `pkcs-crypt.int` from its integration tests, but both pass in its build now (tested on the
  branches for upstream #957).

**Before opening a PR** (nixpkgs CONTRIBUTING.md, "Automation/AI policy"): the PR description and
commit bodies must not contain LLM output, AI use must be disclosed in the PR description as
well as by the commits' `Assisted-by:` trailer, and the submitter reviews and answers for the
change. The commits are subject plus trailers only. Each `PR-*.md` here is the PR template with
the checkboxes filled from what was run and an empty summary, followed by notes to write it
from. The commits also carry a `Co-Authored-By:` trailer, which the policy calls insufficient
on its own and a reviewer may read as an attribution in the wrong format; drop it before
opening the PR if so, on the branch:

    git rebase upstream/master --exec "git log -1 --format=%B | sed '/^Co-Authored-By: Claude/d' | git commit --amend -F -"
    git push --force-with-lease origin <branch>

Open each as a draft from the fork: `gh pr create -R NixOS/nixpkgs --draft --head
Princemachiavelli:<branch>`.
