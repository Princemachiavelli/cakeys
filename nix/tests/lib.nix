# Evaluation tests for `lib.cakeys.mkKeys` and `lib.cakeys.withConfig` (checks.lib).
#
# The configs and locks `mkKeys` reads here are fixture files, not `builtins.toFile` text:
# CI's `nix flake check --no-build` ran on Determinate Nix and failed with "path
# '/nix/store/...-keys.lock' is not valid" on a `toFile` path read back by `readFile`. We
# suspect a parallel-evaluation issue in DetSys Nix (unconfirmed; upstream Nix passes), and
# path literals do not hit it.
{
  pkgs,
  self,
  cakeys,
}:
let
  fixtures = ../../crates/cli/tests/fixtures;
  keys = self.lib.cakeys.mkKeys {
    config = fixtures + "/keys.toml";
    lock = fixtures + "/keys.lock";
    inherit cakeys;
    modules.softhsm = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
  };
  fails = e: !(builtins.tryEval e).success;
  # A config or lock a build writes is refused, never read: an evaluation that read this one
  # (IFD) would abort the check.
  unbuildable = pkgs.runCommand "cakeys-unbuildable" { } "exit 1";
  # keys.toml as data (keysToml.eval's `value`): a build writes the file `check` names.
  fromData = self.lib.cakeys.mkKeys {
    config = pkgs.lib.importTOML (fixtures + "/keys.toml");
    lock = fixtures + "/keys.lock";
    inherit cakeys pkgs;
    modules.softhsm = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
  };
  # One calling convention: the object is a function naming its (spec, token) pair.
  signing = keys.signing { token = "softhsm"; };
  shared-sign = keys.shared {
    token = "softhsm";
    spec = "shared-sign";
  };
  shared-nosign = keys.shared {
    token = "softhsm";
    spec = "shared-nosign";
  };
  signing-cert = keys.signing-cert { token = "softhsm"; };
  # The library reads keys.toml with fromTOML, not through cakeys' loader (which refuses
  # these names, 17): `check` still quotes every word it builds.
  odd =
    (self.lib.cakeys.mkKeys {
      config = fixtures + "/odd-names.toml";
      inherit cakeys;
    })."a b; echo pwned #"
      { };
  # An object born in a file (docs/FILE.md): its `migrate` table is camigrate's, not its type.
  fromFile =
    (self.lib.cakeys.mkKeys {
      config = fixtures + "/from-file.toml";
      inherit cakeys;
    }).k
      { };
in
assert signing.id.rfc7093m4 == "sha256-d3++Ph3T9bppuPnNz6blK4vDij+Swy9RMmKdfQnLmPk=";
assert signing.id.pubkeyhash == signing.id.rfc7093m4; # input alias
# The type is the material alone: `origin` sits on the pair, beside the locator.
assert
  signing.type == {
    class = "CKO_PRIVATE_KEY";
    keyType = "CKK_EC";
    curve = "secp256r1";
  };
assert
  fromFile.type == {
    class = "CKO_PRIVATE_KEY";
    keyType = "CKK_EC";
    curve = "secp256r1";
  };
# A curve's alias in keys.toml: the type is the lock's canonical one once the lock pins the
# object, keys.toml's as written before.
assert
  let
    aliased =
      lock:
      (self.lib.cakeys.mkKeys {
        inherit lock cakeys;
        config = p256Alias;
      }).signing
        { };
    p256Alias = fixtures + "/p256-alias.toml";
  in
  (aliased (fixtures + "/keys.lock")).type.curve == "secp256r1"
  && (aliased null).type.curve == "P-256";
assert signing.spec == "signing-soft" && signing.token == "softhsm";
assert signing.requiredSystemFeatures == [ "token-softhsm" ];
# Only what evaluation knows without the token: no URI or observation read from the lock
# unchecked (`check` prints the verified URI).
assert
  builtins.attrNames signing == [
    "check"
    "id"
    "requiredSystemFeatures"
    "spec"
    "token"
    "type"
  ];
# One object, two specs with different policy on the same token: one identity.
assert shared-sign.id == shared-nosign.id;
assert fails (keys.shared { token = "softhsm"; }); # ambiguous: several specs on one token
assert fails (keys.signing { token = "elsewhere"; }); # no such pair
# A lock of another version is not read.
assert fails
  (
    (self.lib.cakeys.mkKeys {
      config = fixtures + "/keys.toml";
      lock = fixtures + "/version-99.lock";
    }).signing
      { }
  ).id;
# A lock path that does not exist is an error, in `id` and in `check` alike, not a silent
# first use; `null` is the lock not yet recorded.
assert
  let
    missing =
      (self.lib.cakeys.mkKeys {
        inherit cakeys;
        config = fixtures + "/keys.toml";
        lock = fixtures + "/no-such.lock";
      }).signing
        { };
  in
  fails missing.id && fails missing.check;
# With `lock = null`, `check` names no lock and reads the absent one as empty (--new-lock): a
# first use, never cakeys' refusal of a missing lock (17).
assert
  let
    unlocked =
      (
        (self.lib.cakeys.mkKeys {
          inherit cakeys;
          config = fixtures + "/keys.toml";
        }).signing
          { }
      ).check;
  in
  !(pkgs.lib.hasInfix "--lock" unlocked) && pkgs.lib.hasInfix " --new-lock " unlocked;
# No scheme: the CLI verifies every ID the spec computes; a scheme also requires it.
assert pkgs.lib.hasInfix "check signing-cert --token softhsm" signing-cert.check;
assert pkgs.lib.hasInfix "check signing-cert.id.certhash"
  (keys.signing-cert { scheme = "certhash"; }).check;
# What `check` prints: the bare URI unless the call passes `check`'s own flags.
assert !(pkgs.lib.hasInfix "--format" signing.check || pkgs.lib.hasInfix "--uri-" signing.check);
assert pkgs.lib.hasSuffix
  "--spec signing-soft --format pkcs11-provider-pem --uri-module --uri-pin source"
  (keys.signing {
    checkArgs = [
      "--format"
      "pkcs11-provider-pem"
      "--uri-module"
      "--uri-pin"
      "source"
    ];
  }).check;
assert pkgs.lib.hasSuffix "check 'a b; echo pwned #' --token 'my token' --spec 'it'\\''s'"
  odd.check;
# Data gives the same view as the file it came from; the file `check` names is a build's.
assert
  let
    s = fromData.signing { token = "softhsm"; };
  in
  builtins.removeAttrs s [ "check" ] == builtins.removeAttrs signing [ "check" ]
  && builtins.match ".* --config /nix/store/[^ ]*-keys\\.toml --lock .*" s.check != null;
assert fromData._tools.cakeys.name == "keys-cakeys"; # its lock is keys.lock
# Writing the data needs pkgs.
assert fails
  (
    (self.lib.cakeys.mkKeys {
      config = pkgs.lib.importTOML (fixtures + "/keys.toml");
      inherit cakeys;
    }).signing
      { }
  ).check;
# withConfig takes the settings it knows, and refuses another name rather than ignore it.
assert (self.lib.cakeys.withConfig { allowUncheckedUri = true; }).withConfig { } ? keysToml;
assert fails (self.lib.cakeys.withConfig { allowUncheckedUris = true; }).keysToml;
# Never IFD: a config or lock a build writes throws before anything reads it.
assert fails (self.lib.cakeys.mkKeys { config = unbuildable; }).signing;
assert fails (self.lib.cakeys.mkKeys { config = "${unbuildable}/keys.toml"; }).signing;
assert fails
  (
    (self.lib.cakeys.mkKeys {
      config = fixtures + "/keys.toml";
      lock = unbuildable;
    }).signing
      { }
  ).id;
pkgs.runCommand "cakeys-lib-check" { } ''
  echo ${pkgs.lib.escapeShellArg (keys.signing { }).check} > $out
  echo ${pkgs.lib.escapeShellArg (fromData.signing { }).check} >> $out
''
