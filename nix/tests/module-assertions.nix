# Evaluation tests for the NixOS module's assertions and warnings (checks.module-assertions):
# each configuration it must refuse is refused with its own message, and a sound one passes them
# all. No VM is built.
{
  pkgs,
  self,
  cakeys,
}:
let
  eval =
    m:
    (pkgs.nixos {
      imports = [
        self.nixosModules.default
        m
      ];
      services.cakeys.package = cakeys;
    }).config;
  # The failing assertions of the module's own (the rest of NixOS's minimal configuration
  # has its own complaints, a missing root file system among them).
  refused =
    m:
    map (a: a.message) (
      builtins.filter (a: !a.assertion && pkgs.lib.hasPrefix "services.cakeys" a.message)
        (eval m).assertions
    );
  check = extra: {
    services.cakeys.checks.k = {
      config = ../../crates/cli/tests/fixtures/keys.toml;
      lock = "/var/lib/cakeys/keys.lock";
      requiredBy = [ "signer.service" ];
    }
    // extra;
  };
  says = needle: m: builtins.any (pkgs.lib.hasInfix needle) (refused m);
  # The module's own warnings.
  warns = m: builtins.filter (pkgs.lib.hasPrefix "services.cakeys") (eval m).warnings;
  pcscd = names: {
    services.cakeys.sandbox.pcscd.enable = true;
    services.cakeys.tokens = pkgs.lib.genAttrs names (_: {
      pcscd = true;
    });
  };
in
assert refused (check { }) == [ ];
assert says "--uri-pin value" (check {
  args = [
    "--uri-pin"
    "value"
  ];
});
assert says "--uri-pin value" (check {
  args = [ "--uri-pin=value" ];
});
assert
  refused (check {
    args = [
      "--uri-pin"
      "value"
    ];
    outputFile = "/run/cakeys/k.pem";
  }) == [ ];
assert says "requiredBy is empty" (check {
  requiredBy = [ ];
});
assert says "sandbox.pcscd.enable" { services.cakeys.tokens.p.pcscd = true; };
assert
  refused {
    services.cakeys.sandbox.pcscd.enable = true;
    services.cakeys.tokens.p.pcscd = true;
  } == [ ];
# pcscd serves every reader: two tokens granted it share every card, which is said; one token
# alone is not.
assert warns (pcscd [ "p" ]) == [ ];
assert builtins.any (pkgs.lib.hasInfix "serves every reader") (
  warns (pcscd [
    "a"
    "b"
  ])
);
pkgs.runCommand "cakeys-module-assertions" { } "touch $out"
