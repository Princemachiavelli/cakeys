//! A spec's `tokenDefault`, placed by `placeDefaults` and `createDefaults` (docs/CONFIG.md,
//! "Token defaults"): the pairs that the load expands it to, and the refusals that name the
//! setting that made a pair.

use cakeys_core::config::{Config, SpecTokenCfg, parse_config_with};
use std::path::Path;

fn load(text: &str) -> cakeys_core::Result<Config> {
    parse_config_with(text, Path::new("keys.toml"), &|_| None)
}

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A pair as `token-default.pairs.toml` writes it: its fields, a false flag left out.
fn pair(on: &SpecTokenCfg) -> toml::Value {
    let mut t = toml::Table::new();
    t.insert("locator".into(), toml::Value::try_from(&on.locator).unwrap());
    if let Some(origin) = on.origin {
        t.insert("origin".into(), origin.name().into());
    }
    if on.public_only {
        t.insert("publicOnly".into(), true.into());
    }
    if let Some(binding) = on.binding {
        t.insert("binding".into(), toml::Value::try_from(binding).unwrap());
    }
    if on.attestation {
        t.insert("attestation".into(), true.into());
    }
    toml::Value::Table(t)
}

/// The fixture expands to the pairs that its companion file lists, which the Nix library's
/// `keysToml.expand` is held to as well (nix/tests/keys-toml/default.nix): a pair that writes only
/// an origin keeps the default's locator, a written locator replaces the whole default one, and
/// the `createDefaults` token creates the keys among the defaults and nothing else.
#[test]
fn the_fixture_expands_to_its_pairs() {
    let cfg = load(&fixture("token-default.toml")).unwrap_or_else(|e| panic!("{e}"));
    let got: toml::Table = cfg
        .specs()
        .iter()
        .map(|(s, spec)| {
            (s.clone(), toml::Value::Table(spec.tokens.iter().map(|(t, on)| (t.clone(), pair(on))).collect()))
        })
        .collect();
    let want: toml::Table = toml::from_str(&fixture("token-default.pairs.toml")).unwrap();
    assert_eq!(got, want);
}

/// One token and a default without an origin: the token creates the key, so a host with one
/// token needs to say nothing more.
#[test]
fn one_creating_token_needs_no_origin() {
    let cfg = load(
        "[tokens.t]\ntokenLabel = \"t\"\ncreateDefaults = true\n\n\
         [objects.o]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.s]\nobject = \"o\"\nattributes = { CKA_SIGN = true }\ntokenDefault = { locator = { CKA_LABEL = \"o\" } }\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cfg.specs()["s"].tokens["t"].origin, Some(cakeys_core::config::KeyOrigin::Create));
}

/// What the expansion refuses, and what a later rule refuses in a pair that the expansion made:
/// each message names the setting.
#[test]
fn defaults_that_cannot_hold_are_refused_with_the_setting() {
    let ec = "[objects.o]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n";
    let spec = |default: &str, rest: &str| {
        format!("[specs.s]\nobject = \"o\"\nattributes = {{ CKA_SIGN = true }}\ntokenDefault = {default}\n{rest}")
    };
    let label = "{ locator = { CKA_LABEL = \"o\" } }";
    let cases = [
        (
            format!(
                "[tokens.a]\ntokenLabel = \"a\"\ncreateDefaults = true\n\n[tokens.b]\ntokenLabel = \"b\"\n\
                 createDefaults = true\n\n{ec}{}",
                spec(label, "")
            ),
            "tokens 'a' and 'b' say createDefaults",
        ),
        (
            format!(
                "[tokens.a]\ntokenLabel = \"a\"\nplaceDefaults = true\n\n[tokens.b]\ntokenLabel = \"b\"\n\
                 placeDefaults = true\n\n{ec}{}",
                spec("{ locator = { CKA_LABEL = \"o\" }, origin = \"create\" }", "")
            ),
            "spec 's' on token 'a' was placed from tokenDefault by placeDefaults",
        ),
        (
            format!("[tokens.f]\ndirectory = \"/srv/keys\"\nplaceDefaults = true\n\n{ec}"),
            "so placeDefaults does not apply",
        ),
        (
            format!("[tokens.f]\ndirectory = \"/srv/keys\"\ncreateDefaults = true\n\n{ec}"),
            "so createDefaults does not apply",
        ),
        (
            format!(
                "[tokens.t]\ntokenLabel = \"t\"\nplaceDefaults = true\n\n{ec}{}",
                spec("{ locator = { fromFile = \"o.pem\" }, origin = \"adopt\" }", "")
            ),
            "tokenDefault's locator fromFile = \"o.pem\" could only go on a file token",
        ),
        (
            format!(
                "[tokens.t]\ntokenLabel = \"t\"\n\n{ec}{}",
                spec("{ origin = \"adopt\" }", "tokens.t = { binding = \"pop-sign\" }\n")
            ),
            "spec 's' on token 't': a pair needs a locator",
        ),
        // A placed pair that another rule refuses: a key states its origin.
        (
            format!("[tokens.t]\ntokenLabel = \"t\"\nplaceDefaults = true\n\n{ec}{}", spec(label, "")),
            "a private or secret key states its origin",
        ),
    ];
    for (text, why) in cases {
        let e = load(&text).map(|_| ()).expect_err(&text).to_string();
        assert!(e.contains(why), "{e}\n  does not say: {why}\n{text}");
        assert_eq!(cakeys_core::KmError::exit_code(&load(&text).unwrap_err()), 17, "{e}");
    }
    // The last refusal names where the pair came from.
    let e = load(&format!("[tokens.t]\ntokenLabel = \"t\"\nplaceDefaults = true\n\n{ec}{}", spec(label, "")))
        .unwrap_err()
        .to_string();
    assert!(e.contains("spec 's' on token 't' was placed from tokenDefault by placeDefaults"), "{e}");
}

/// A plan that refuses a pair made from the default names the pair as a target does, and says
/// that the creating token placed it; the default's `binding` and `attestation` reach the pair.
#[test]
fn a_planned_pair_names_the_creating_token_that_placed_it() {
    let text = "[tokens.t]\ntokenLabel = \"t\"\ncreateDefaults = true\n\n\
                [objects.o]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
                [specs.s]\nobject = \"o\"\nattributes = { CKA_SIGN = true }\n\
                tokenDefault = { locator = { CKA_LABEL = \"o\" }, binding = \"pop-ecdh\", attestation = true }\n";
    let e = load(text).map(|_| ()).expect_err(text).to_string();
    assert!(e.contains("(spec 's') on token 't'"), "{e}");
    assert!(e.contains("placed from tokenDefault by createDefaults, origin = \"create\" by createDefaults"), "{e}");
}

/// A pair that the spec writes on a token that places nothing takes every field it leaves out
/// from the default: here all of them, as an empty pair.
#[test]
fn a_written_pair_takes_every_field_it_leaves_out() {
    let cfg = load(
        "[tokens.u]\ntokenLabel = \"u\"\n\n\
         [objects.o]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.s]\nobject = \"o\"\nattributes = { CKA_SIGN = true }\n\
         tokenDefault = { locator = { CKA_LABEL = \"o\" }, origin = \"adopt\", binding = \"pop-sign\", attestation = true }\n\
         tokens.u = {}\n\n\
         [specs.p]\nobject = \"o\"\ntokenDefault = { locator = { CKA_LABEL = \"o\" }, publicOnly = true }\ntokens.u = {}\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let s = &cfg.specs()["s"].tokens["u"];
    assert_eq!(
        (s.origin, s.binding, s.attestation),
        (Some(cakeys_core::config::KeyOrigin::Adopt), Some(cakeys_core::config::Binding::PopSign), true)
    );
    assert!(cfg.specs()["p"].tokens["u"].public_only);
}
