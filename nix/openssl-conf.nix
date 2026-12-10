# openssl.cnf for pkcs11-provider on one token of keys.toml: keysToml.opensslConf, and the
# `opensslConf` of nix/tools.nix and nix/keyring.nix. Takes nixpkgs' `lib`.
{ lib }:
/**
  opensslConf { keys, token, provider, settings ? { } } -> string

  An openssl.cnf that loads pkcs11-provider for one token of keys.toml, after OpenSSL's
  `default` provider, so that a program linked to OpenSSL 3 uses the token's keys by their
  URIs (`uri`, or `cakeys check`'s) or by the key files `check --format pkcs11-provider-pem`
  writes. Write it to a file and point a service's `OPENSSL_CONF` at it; it replaces the
  system's openssl.cnf for that service.

    keys      keys.toml: its data (`eval`'s `value`), or a path to read; never a file a
              build writes, which would be import-from-derivation (the call throws)
    token     the token's name in keys.toml; its `module` is `pkcs11-module-path`
    provider  pkcs11-provider's module: "${pkgs.pkcs11-provider}/lib/ossl-modules/pkcs11.so"
    settings  further `pkcs11-module-*` directives of provider-pkcs11(7), such as
              `pkcs11-module-load-behavior = "early"`; a boolean is written true or false

  The PIN: a pinFile is `pkcs11-module-token-pin = file:<pinFile>`, which reads the file's
  first line, as cakeys does. A pinEnv, which cakeys prefers to a pinFile, has no directive:
  the provider reads an environment PIN only from a URI's `pin-source=env:NAME`
  (`uri { pinSource = true; }`). A `$NAME` or `${NAME}` module or pinFile becomes
  `${ENV::NAME}`, which OpenSSL reads from the environment when it loads the file, as cakeys
  reads it when it runs. Without one of them set, OpenSSL refuses the file.
*/
{
  keys,
  token,
  provider,
  settings ? { },
}:
let
  cfg = (import ./read-toml.nix { inherit lib; }).read "keysToml.opensslConf: keys" keys;
  fail = msg: throw "keysToml.opensslConf: token '${token}': ${msg}";
  tok = cfg.tokens.${token} or (fail "no token '${token}' in keys.toml");
  # OpenSSL's configuration reads `\`, quotes, `#` and `$` specially; a backslash keeps each.
  escape = lib.replaceStrings [ "\\" "\"" "'" "#" "$" ] [ "\\\\" "\\\"" "\\'" "\\#" "\\$" ];
  # A path as cakeys reads it: `$NAME` or `${NAME}` from the environment, else literal.
  path =
    what: v:
    let
      ref = builtins.match "[$]([A-Za-z0-9_]+)" v;
      braced = builtins.match "[$][{]([A-Za-z0-9_]+)[}]" v;
    in
    if ref != null then
      "\${ENV::${builtins.head ref}}"
    else if braced != null then
      "\${ENV::${builtins.head braced}}"
    else if lib.hasPrefix "$" v then
      fail "${what} \"${v}\" is neither $NAME, \${NAME} nor a literal path"
    else
      escape v;
  module = tok.module or (fail "the token has no module");
  pinFile = tok.pinFile or null;
  pin =
    if (tok.pinEnv or null) != null || pinFile == null then
      [ ]
    else if !lib.hasPrefix "$" pinFile && !lib.hasPrefix "/" pinFile then
      fail "pinFile ${pinFile} is relative; cakeys makes it absolute against its working directory"
    else
      [ "pkcs11-module-token-pin = file:${path "pinFile" pinFile}" ];
  own = [
    "module"
    "pkcs11-module-path"
    "pkcs11-module-token-pin"
    "activate"
  ];
  setting =
    k: v:
    if builtins.elem k own then
      fail "settings.${k} is the token's own: keys.toml sets it"
    else
      "${k} = ${if builtins.isBool v then lib.boolToString v else escape (toString v)}";
in
lib.concatStringsSep "\n" (
  [
    "openssl_conf = openssl_init"
    ""
    "[openssl_init]"
    "providers = provider_sect"
    ""
    # `default` first: SoftHSM 2.7.0 deadlocks in C_Login with pkcs11 activated before it
    # (SoftHSMv2 #834).
    "[provider_sect]"
    "default = default_sect"
    "pkcs11 = pkcs11_sect"
    ""
    "[default_sect]"
    "activate = 1"
    ""
    "[pkcs11_sect]"
    "module = ${escape (toString provider)}"
    "pkcs11-module-path = ${path "module" module}"
  ]
  ++ pin
  ++ lib.mapAttrsToList setting settings
  ++ [
    "activate = 1"
    ""
  ]
)
