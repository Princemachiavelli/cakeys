# Examples

Each directory is a keys.toml and a `run.sh` that plays it on throwaway tokens. Each step
requires its exit code, so an example that no longer matches cakeys fails. `checks.examples`
runs all of them in the build sandbox and evaluates their Nix files (`nix build
.#checks.x86_64-linux.examples -L` shows every step). The software TPM is swtpm.

| Example | Shows |
|---|---|
| [`every-object/`](every-object/keys.toml) | Every kind of object cakeys pins: EC (P-256/384/521), Ed25519, Ed448, RSA, AES, generic secret, HMAC and DES3 keys, a certificate, a public key and a data object. Each is born once, on SoftHSM (`create`) or in a file, then imported onto every other kind of token. To kryoptic it moves `enforced`: the keys are wrap-with-trusted, SoftHSM's SO trusts kryoptic's transport key, and SoftHSM then wraps them under that key and no other. The three keys a TPM also takes move `sealed` instead, because a wrap-with-trusted key has no host path, and tpm2-pkcs11 imports only through the host. A YubiKey's pairs are validated against its profile. The dry-run plans say which types a token refuses, and why. |
| [`two-hosts/`](two-hosts/keys.toml) | Secure Boot's PK, KEK and db born on an HSM on one host and mirrored `enforced` to a backup HSM on another host that the first cannot reach, from one keys.toml written up front and one keys.lock carried between the hosts. B makes the transport key (lock 1); A trusts it from the lock, makes the keys (lock 2) and exports a bundle; B imports it (lock 3); each host checks its token. `migrate`, which needs both tokens, is refused on A. |
| [`tls/`](tls/keys.toml) | A TLS server key born in a TPM. A CSR is made from it through pkcs11-provider, and a TLS 1.3 handshake runs on the key file `cakeys check` writes. A key swapped behind cakeys' back fails the check that gates the server. [`configuration.nix`](tls/configuration.nix) is the NixOS side: a check unit that the server's unit requires. The certificate is not pinned: it rotates, the key must not. |
| [`secure-boot/`](secure-boot/keys.toml) | UEFI Secure Boot keys: PK and KEK generated and attested on a YubiKey, db in the build host's TPM. db's certificate is issued from a CSR the TPM signs. `systemd-sbsign` signs an EFI binary with db through the checked URI, and `sbverify` checks it chains to KEK. [`sign.nix`](secure-boot/sign.nix) is that signing as a Nix build, which runs only on the host with the token and checks db first. |
| [`programs/`](programs/keys.toml) | A program in another language ([`sign.py`](programs/sign.py), Python with python-pkcs11). It names a cakeys object, gets the URI from `cakeys check`, and signs with its own PKCS#11 library. When the check fails, the program fails with the check's exit code and never uses the key. |
| [`inject/`](inject/keys.toml) | A program that takes its key as a file, unchanged: `openssl req -new -key signing.pem`. [`unotify-inject`](inject/unotify-inject) (Python, seccomp user notification) answers its open of that path with what a command prints, here `cakeys check signing --format pkcs11-provider-pem` (or the bare URI), as a memfd injected into the program. The command runs at each open, so the key is verified at each use; a failed check fails the open and the run with its exit code, and the number of opens each path gets can be asserted. Several paths, each with its own command and count, come from a rules file. A path holds nothing: no key file is ever written. x86-64 only: elsewhere `checks.examples` skips it and says so. |
| [`yubikey-secureboot.toml`](yubikey-secureboot.toml) | Adopting existing Secure Boot keys on a YubiKey, read-only, with [the lock](yubikey-secureboot.lock) a real device produced. |

To run one by hand outside Nix, put `cakeys`, `camigrate` and the token tools on `PATH`, and
set the variables its `run.sh` names. `KEEP=1` keeps the working directory, with its tokens,
keys.toml and keys.lock.

What the files mean: [docs/CONFIG.md](../docs/CONFIG.md) (keys.toml),
[docs/LOCK.md](../docs/LOCK.md) (keys.lock), [docs/CAMIGRATE.md](../docs/CAMIGRATE.md) (moves),
[docs/CAKEYS.md](../docs/CAKEYS.md) (programs, Nix and NixOS).
