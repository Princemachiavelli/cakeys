# A spec's `tokenDefault` on its explicit pairs and on the tokens that place defaults, as cakeys
# expands it when it loads keys.toml (crates/core/src/config/default.rs; docs/CONFIG.md, "Token
# defaults"). keys.toml and the evaluated config keep the shorthand; what reads pairs (the checks,
# `uri`, the keyring and the tools) reads them through `expand`. Errors are left to the checks:
# a pair without a locator stays without one.
{ lib }:
{
  /**
    expand data -> data

    keys.toml's data with each spec's `tokens` expanded: a pair the spec writes takes each field
    it leaves out from `tokenDefault` (a locator is one field), and every token with
    `placeDefaults` or `createDefaults` gets the default. On the `createDefaults` token, a pair
    that writes no origin of its own says `create` when its object can be created there: a private
    or secret key, not `publicOnly`, not `CKA_TRUSTED`, without `migrate.file`. A spec without
    `tokenDefault` is as written, and expanding twice gives what expanding once gives.
  */
  expand =
    data:
    let
      tokens = data.tokens or { };
      objects = data.objects or { };
      placing = builtins.attrNames (
        lib.filterAttrs (_: t: (t.placeDefaults or false) || (t.createDefaults or false)) tokens
      );
      # crates/core/src/config/check.rs `not_created`.
      canCreate =
        spec: pair:
        let
          o = objects.${spec.object} or { };
        in
        builtins.elem (o.class or null) [
          "CKO_PRIVATE_KEY"
          "CKO_SECRET_KEY"
        ]
        && !(pair.publicOnly or false)
        && (o.migrate.file or null) == null
        && (spec.attributes.CKA_TRUSTED or null) != true;
      expandSpec =
        spec:
        let
          default = spec.tokenDefault;
          written = spec.tokens or { };
          pairOn =
            t:
            let
              own = written.${t} or { };
              pair = default // own;
              created = !(own ? origin) && (tokens.${t}.createDefaults or false) && canCreate spec pair;
            in
            pair // lib.optionalAttrs created { origin = "create"; };
        in
        if spec ? tokenDefault then
          spec // { tokens = lib.genAttrs (lib.unique (builtins.attrNames written ++ placing)) pairOn; }
        else
          spec;
    in
    data // lib.optionalAttrs (data ? specs) { specs = builtins.mapAttrs (_: expandSpec) data.specs; };
}
