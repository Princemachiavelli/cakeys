//! A spec's `tokenDefault` and the tokens that place it (docs/CONFIG.md, "Token defaults"). A
//! spec that names no token gives its pair once, as `tokenDefault`, and every token that says
//! `placeDefaults` or `createDefaults` realises it with that pair. An explicit pair of the spec
//! starts from the default, and the fields that it writes replace the default's. The load expands
//! both before any rule is checked, so every verb, the lock and every rule see the expanded
//! (spec, token) pairs, as if they had been written by hand.

use super::check::can_create;
use super::{
    AttrValue, BTreeMap, Binding, Deserialize, KeyOrigin, Locator, Parsed, SpecCfg, SpecMigrateCfg, SpecTokenCfg,
    TokenCfg,
};

/// A spec as keys.toml writes it (`[specs.<name>]`): a [`SpecCfg`] before its pairs are filled in
/// from its `tokenDefault` and placed on the tokens that place defaults.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", bound(deserialize = "L: Deserialize<'de>"))]
pub(super) struct RawSpec<L = Locator> {
    pub object: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
    #[serde(default)]
    pub public_attributes: BTreeMap<String, AttrValue>,
    #[serde(default)]
    pub migrate: SpecMigrateCfg,
    /// The pair on every token that places defaults, and the base of every explicit pair.
    #[serde(default)]
    pub token_default: Option<RawPair<L>>,
    #[serde(default)]
    pub tokens: BTreeMap<String, RawPair<L>>,
}

impl<L> RawSpec<L> {
    /// Returns the spec with each locator, its `tokenDefault`'s and each pair's, replaced by
    /// `f(token, locator)`; `token` is `None` for the `tokenDefault`.
    pub(super) fn map_locators<M, E>(
        self,
        mut f: impl FnMut(Option<&str>, L) -> Result<M, E>,
    ) -> Result<RawSpec<M>, E> {
        let RawSpec { object, attributes, public_attributes, migrate, token_default, tokens } = self;
        let mut pair = |token: Option<&str>, p: RawPair<L>| {
            let RawPair { locator, origin, public_only, binding, attestation } = p;
            let locator = locator.map(|l| f(token, l)).transpose()?;
            Ok(RawPair { locator, origin, public_only, binding, attestation })
        };
        let token_default = token_default.map(|p| pair(None, p)).transpose()?;
        let tokens = tokens.into_iter().map(|(t, p)| Ok((t.clone(), pair(Some(&t), p)?))).collect::<Result<_, E>>()?;
        Ok(RawSpec { object, attributes, public_attributes, migrate, token_default, tokens })
    }
}

/// A pair as keys.toml writes it, in `tokenDefault` or under `tokens`: the fields of
/// [`SpecTokenCfg`], each of which may be left to the spec's `tokenDefault`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", bound(deserialize = "L: Deserialize<'de>"))]
pub(super) struct RawPair<L = Locator> {
    #[serde(default)]
    locator: Option<L>,
    #[serde(default)]
    origin: Option<KeyOrigin>,
    #[serde(default)]
    public_only: Option<bool>,
    #[serde(default)]
    binding: Option<Binding>,
    #[serde(default)]
    attestation: Option<bool>,
}

impl RawPair {
    /// Returns this pair with each field that it leaves out taken from `base`. A locator is one
    /// field: a pair that writes one replaces the default's whole locator.
    fn over(&self, base: &RawPair) -> RawPair {
        RawPair {
            locator: self.locator.clone().or_else(|| base.locator.clone()),
            origin: self.origin.or(base.origin),
            public_only: self.public_only.or(base.public_only),
            binding: self.binding.or(base.binding),
            attestation: self.attestation.or(base.attestation),
        }
    }
}

/// The specs with their pairs expanded, and, for each pair that took anything from a
/// `tokenDefault`, a note that says what, for the load's error messages.
pub(super) struct Expanded {
    pub specs: BTreeMap<String, SpecCfg>,
    pub notes: BTreeMap<(String, String), String>,
}

/// Expands each spec's `tokenDefault` onto its explicit pairs and onto the tokens that place
/// defaults (module docs). The origin of a pair is its own, or else `create` on the token that
/// says `createDefaults` when the object can be created there ([`can_create`]), or else the
/// default's. A spec without a `tokenDefault` is as written.
///
/// # Errors
///
/// Returns a message for two tokens with `createDefaults`, a `tokenDefault` whose locator names a
/// file, and a pair left without a locator.
pub(super) fn expand(
    specs: BTreeMap<String, RawSpec>,
    tokens: &BTreeMap<String, TokenCfg>,
    objects: &BTreeMap<String, Parsed>,
    files: &dyn Fn(&str) -> bool,
) -> std::result::Result<Expanded, String> {
    let creators: Vec<&str> = tokens.iter().filter(|(_, t)| t.create_defaults).map(|(n, _)| n.as_str()).collect();
    if creators.len() > 1 {
        return Err(format!(
            "tokens {} say createDefaults: each would create every defaulted key, and a key is created once; \
             keep createDefaults on one token",
            creators.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(" and ")
        ));
    }
    let placing: Vec<&String> =
        tokens.iter().filter(|(_, t)| t.place_defaults || t.create_defaults).map(|(n, _)| n).collect();
    let mut out = Expanded { specs: BTreeMap::new(), notes: BTreeMap::new() };
    for (name, raw) in specs {
        let RawSpec { object, attributes, public_attributes, migrate, token_default, tokens: written } = raw;
        let mut spec = SpecCfg { object, attributes, public_attributes, migrate, tokens: BTreeMap::new() };
        let Some(default) = token_default else {
            for (token, pair) in written {
                let on = finish(&name, &token, pair)?;
                spec.tokens.insert(token, on);
            }
            out.specs.insert(name, spec);
            continue;
        };
        if let Some(file) = default.locator.as_ref().and_then(Locator::file) {
            return Err(format!(
                "spec '{name}': tokenDefault's locator fromFile = {file:?} could only go on a file token, and a file \
                 token never places defaults; list the pair under the spec's tokens"
            ));
        }
        let class = objects.get(&spec.object).map(|o| o.cfg.class);
        let trusted = spec.flag("CKA_TRUSTED") == Some(true);
        let mut names: Vec<String> = written.keys().cloned().collect();
        names.extend(placing.iter().filter(|t| !written.contains_key(**t)).map(|t| (*t).clone()));
        for token in names {
            let own = written.get(&token);
            let mut pair = own.map_or_else(|| default.clone(), |p| p.over(&default));
            let mut note =
                if own.is_some() { "filled in from tokenDefault".to_string() } else { placed_by(&tokens[&token]) };
            if own.and_then(|p| p.origin).is_none()
                && tokens.get(&token).is_some_and(|t| t.create_defaults)
                && class.is_some_and(|c| can_create(c, pair.public_only.unwrap_or(false), files(&spec.object), trusted))
            {
                pair.origin = Some(KeyOrigin::Create);
                note.push_str(", origin = \"create\" by createDefaults");
            }
            let on = finish(&name, &token, pair)?;
            spec.tokens.insert(token.clone(), on);
            out.notes.insert((name.clone(), token), note);
        }
        out.specs.insert(name, spec);
    }
    Ok(out)
}

/// What placed a pair that the spec does not write: the token's `placeDefaults`, or its
/// `createDefaults`.
fn placed_by(t: &TokenCfg) -> String {
    let by = if t.create_defaults { "createDefaults" } else { "placeDefaults" };
    format!("placed from tokenDefault by {by}")
}

/// Returns the pair as the rest of cakeys reads it, with the defaults that a pair has when it
/// leaves a field out.
fn finish(spec: &str, token: &str, p: RawPair) -> std::result::Result<SpecTokenCfg, String> {
    let Some(locator) = p.locator else {
        return Err(format!(
            "spec '{spec}' on token '{token}': a pair needs a locator, and neither the pair nor a tokenDefault \
             of the spec gives one"
        ));
    };
    Ok(SpecTokenCfg {
        locator,
        origin: p.origin,
        public_only: p.public_only.unwrap_or(false),
        binding: p.binding,
        attestation: p.attestation.unwrap_or(false),
    })
}

/// Appends to a load error the note of each pair that the error names and that took anything
/// from a `tokenDefault`, so that the error points at the setting that made the pair.
pub(super) fn annotate(notes: &BTreeMap<(String, String), String>, message: &str) -> String {
    let named: Vec<String> = notes
        .iter()
        .filter(|((s, t), _)| {
            message.contains(&format!("spec '{s}' on token '{t}'"))
                || message.contains(&format!("(spec '{s}') on token '{t}'"))
        })
        .map(|((s, t), note)| format!("spec '{s}' on token '{t}' was {note}"))
        .collect();
    if named.is_empty() { message.to_string() } else { format!("{message} ({})", named.join("; ")) }
}
