//! The `cakeys` command line (README.md, "Three tools"), which pins and verifies the identity of
//! PKCS#11 objects. It is built as a library, so that a downstream binary can link extra provider
//! crates: `cakeys::main(&cakeys::default_registry().with(MyProvider))`.

mod cli;

use cakeys_cli_common::{
    DeferredRow, DryPlan, Opener, Outcome, Ran, Realisation, RefusalRow, print, read_lock, refused, save_changed,
    token_cfg,
};
use cakeys_core::KmError;
use cakeys_core::config::{Config, Lock, TokenCfg, gc, save_lock};
use cakeys_core::files::{self, FileToken};
use cakeys_core::types::ObjectClass;
use cakeys_pkcs11::Registry;
use cakeys_pkcs11::ops::{self, LockWrite, Notes, Target};
use cakeys_pkcs11::token::{Access, certificate_pem, pin_ref, provider_pem, with_query};
use cli::{Address, Addresses, Cli, Cmd, Format, UriPin};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

pub use cakeys_cli_common::default_registry;
pub use cli::command;

/// Returns whether keys.toml's token `name` is a file token (`directory`).
fn is_files(cfg: &Config, name: &str) -> bool {
    cfg.tokens().get(name).is_some_and(TokenCfg::is_files)
}

/// Prints a value that `check` verified, in the value format `format`.
fn print_value(format: Format, value: &[u8]) -> anyhow::Result<()> {
    if format == Format::CertificatePem {
        print!("{}", certificate_pem(value)?);
    } else {
        println!("{}", cakeys_core::hex::encode(value));
    }
    Ok(())
}

/// Runs the command line with the given providers, and maps errors to the documented exit codes.
#[must_use]
pub fn main(registry: &Registry) -> ExitCode {
    cakeys_cli_common::main(|notes| dispatch(registry, notes))
}

/// Parses the arguments, loads keys.toml and the lock, and runs the verb. Before any token is
/// opened, it refuses a run that would write a lock that it cannot write, and it refuses a
/// missing lock file unless --new-lock is given.
fn dispatch(registry: &Registry, notes: &mut Notes) -> Ran {
    let cli: Cli = cakeys_cli_common::parse(command());
    let dry_run = matches!(
        cli.cmd,
        Cmd::Create { dry_run: true, .. }
            | Cmd::Lock { dry_run: true, .. }
            | Cmd::Delete { dry_run: true, .. }
            | Cmd::Gc { dry_run: true }
    );
    let (mut run, _update_guard) = match start(&cli, registry, notes) {
        Ok(started) => started,
        Err(e) => return Ran { wrote_lock: false, dry_run, result: Err(e) },
    };
    let result = run.verb(&cli.cmd, notes);
    Ran { wrote_lock: run.wrote_lock, dry_run, result }
}

/// Loads keys.toml and the lock for `cli`'s verb. It also returns the guard that holds the lock
/// file for a verb that writes it, which the run keeps until its end.
fn start<'a>(
    cli: &Cli,
    registry: &'a Registry,
    notes: &mut Notes,
) -> anyhow::Result<(Run<'a>, Option<cakeys_core::config::UpdateGuard>)> {
    let mut opener = Opener::load(&cli.common.config, &cli.common.modules, registry, notes)?;
    let lock_path = cli.common.lock_path();
    let (writes, instead) = match &cli.cmd {
        Cmd::Create { dry_run, no_update_lock, .. } => {
            (!dry_run && !no_update_lock, "pass --no-update-lock to create without recording, or --dry-run")
        }
        Cmd::Lock { dry_run, .. } | Cmd::Delete { dry_run, .. } | Cmd::Gc { dry_run } => {
            (!dry_run, "pass --dry-run to compare without writing")
        }
        _ => (false, ""),
    };
    let (lock, update_guard) = read_lock(&lock_path, cli.common.new_lock, writes, instead)?;
    // `create`'s gate and its generation decide by what earlier runs on the token itself
    // demonstrated (the observations in the lock), as `validate` does. No other verb's verdict
    // uses an observation (docs/LOCK.md).
    if matches!(cli.cmd, Cmd::Create { .. }) {
        opener.recall(&lock);
    }
    Ok((Run { opener, lock, lock_path, json: cli.common.json, wrote_lock: false }, update_guard))
}

/// The state that a verb works with after the arguments are parsed: keys.toml, the lock, the path
/// where the lock is saved, and the way in which tokens are opened.
struct Run<'a> {
    opener: Opener<'a>,
    lock: Lock,
    lock_path: PathBuf,
    /// `--json`: print the reports as JSON.
    json: bool,
    /// Whether the run has written the lock.
    wrote_lock: bool,
}

impl Run<'_> {
    fn verb(&mut self, cmd: &Cmd, notes: &mut Notes) -> anyhow::Result<()> {
        match cmd {
            Cmd::Validate => self.validate(notes),
            Cmd::Resolve { at } => {
                let (spec, token) = at.pair(&self.opener.cfg)?;
                let cfg = &self.opener.cfg;
                let t = Target::new(cfg, &spec, &token)?;
                let r = if is_files(cfg, &token) {
                    files::resolve(cfg, &t, &FileToken::open(cfg, &token)?)?.map(|f| f.resolved)
                } else {
                    let tok = self.opener.open(&token, Access::Read, notes)?;
                    ops::resolve(&t, &tok, &self.lock, notes)?
                };
                let r = r.ok_or_else(|| KmError::NotFound(format!("{} on {token}", t.object_name).into()))?;
                print(&r)
            }
            Cmd::Lock { at, dry_run } => {
                let pairs = at.pairs(&self.opener.cfg)?;
                let write = if *dry_run { LockWrite::Compare } else { LockWrite::Record };
                let mut locked = Vec::new();
                let result = self.each(&pairs, &mut locked, notes, |opener, lock, t, notes| {
                    // `lock` never creates an object. It opens the token read-write where the
                    // token allows it, because a wrap-rebind copy or a proof creates session
                    // objects, and read-only on a write-protected token. A file token's file is
                    // only read.
                    let (r, changed) = if is_files(&opener.cfg, t.token_name) {
                        let ft = FileToken::open(&opener.cfg, t.token_name)?;
                        files::lock(&opener.cfg, t, &ft, lock, write, notes)?
                    } else {
                        let tok = opener.open(t.token_name, Access::Scratch, notes)?;
                        ops::lock(t, &tok, lock, write, notes)?
                    };
                    let word = if *dry_run { "compared" } else { "locked" };
                    let row = Outcome::passed(t.object_name, t.spec_name, t.token_name, word);
                    Ok((row.with(Some(Realisation::from(r))), changed))
                });
                print(&locked)?;
                result
            }
            Cmd::Create { at, dry_run, skip_unsupported, no_update_lock } => {
                let write = if *no_update_lock { LockWrite::Compare } else { LockWrite::Record };
                let how = CreateHow { dry_run: *dry_run, skip_unsupported: *skip_unsupported, write };
                self.create(at, how, notes)
            }
            Cmd::Delete { at, if_match, dry_run } => {
                let pairs = at.pairs(&self.opener.cfg)?;
                if if_match.is_some() && pairs.len() > 1 {
                    return Err(KmError::Validation(
                        "--if-match is one object's identity: name one object, or leave it out to expect each \
                         one's locked identity"
                            .into(),
                    )
                    .into());
                }
                let access = if *dry_run { Access::DryWrite } else { Access::Write };
                let mut deleted = Vec::new();
                let result = self.each(&pairs, &mut deleted, notes, |opener, lock, t, notes| {
                    let tok = opener.open(t.token_name, access, notes)?;
                    let (outcome, changed) = ops::delete(t, &tok, lock, if_match.as_deref(), *dry_run, notes)?;
                    Ok((Outcome::passed(t.object_name, t.spec_name, t.token_name, outcome.name()), changed))
                });
                print(&deleted)?;
                result
            }
            Cmd::Gc { dry_run } => {
                let stale = gc(&self.opener.cfg, &mut self.lock, !dry_run);
                if self.json {
                    print(&stale)?;
                } else {
                    for entry in &stale {
                        println!("{entry}");
                    }
                }
                if stale.is_empty() {
                    notes.note("gc: nothing to collect: every lock entry is named by the config");
                } else if *dry_run {
                    notes.note(format_args!("gc: {} stale entries; run without --dry-run to remove them", stale.len()));
                } else {
                    notes.say(format!("gc: removed {} stale entries", stale.len()));
                }
                self.save(!dry_run && !stale.is_empty(), notes)
            }
            Cmd::Check { at, format, uri_module, uri_pin, validity } => {
                let when = validity.chain_time(notes)?;
                self.check(at, *format, *uri_module, *uri_pin, when, notes)
            }
        }
    }

    /// `check`: prints the verified URI in the form that the consumer asked for. The lock's URI
    /// stays the bare locator. The module path and the PIN are added only here, and only on
    /// request.
    fn check(
        &self,
        at: &Address,
        format: Format,
        uri_module: bool,
        uri_pin: Option<UriPin>,
        when: cakeys_pkcs11::ChainTime,
        notes: &mut Notes,
    ) -> anyhow::Result<()> {
        let (cfg, opener) = (&self.opener.cfg, &self.opener);
        let (reference, spec, token) = (at.object.as_deref(), at.spec.as_deref(), at.token.as_deref());
        if let (None, None, Some(token)) = (reference, spec, token) {
            if format != Format::Uri || uri_module || uri_pin.is_some() {
                return Err(KmError::Validation(
                    "check --token alone prints the module file, not a URI: --format, --uri-module and --uri-pin \
                     need an object"
                        .into(),
                )
                .into());
            }
            return self.check_token(token, when, notes);
        }
        // These checks refuse a bad address, and an output format that cannot hold the result,
        // before any token is opened.
        let object = reference.map(|r| ops::split_reference(r).0);
        let (spec_name, token_name) = cfg.address(object, spec, token)?;
        let object = &cfg.specs()[&spec_name].object;
        let key_file = format == Format::Pkcs11ProviderPem;
        if key_file && cfg.object(object).is_some_and(|o| o.class() != ObjectClass::PrivateKey) {
            return Err(KmError::Unsupported(
                format!(
                    "--format pkcs11-provider-pem for '{object}': pkcs11-provider's key files name private keys only"
                )
                .into(),
            )
            .into());
        }
        // A value format prints one class's `CKA_VALUE`, which is not a URI.
        let value_of = format.value_of();
        if let Some((class, _)) = value_of {
            if cfg.object(object).is_some_and(|o| o.class() != class) {
                return Err(KmError::Unsupported(
                    format!("--format {} for '{object}': only a {class} object has that value", format.name()).into(),
                )
                .into());
            }
            if uri_module || uri_pin.is_some() {
                return Err(KmError::Validation(
                    format!(
                        "--format {} prints a value, not a URI: --uri-module and --uri-pin do not apply",
                        format.name()
                    )
                    .into(),
                )
                .into());
            }
        }
        if is_files(cfg, &token_name) {
            return self.check_file(reference, &spec_name, &token_name, format, uri_module || uri_pin.is_some(), notes);
        }
        let pin = match uri_pin {
            None => None,
            Some(how) => Some(pin_ref(&token_name, token_cfg(cfg, &token_name)?, how == UriPin::Value)?),
        };
        let open = |name: &str, access| opener.open_quiet(name, access, when);
        // Pass the pair that was resolved above, so that `check_open` cannot choose another pair.
        let (spec, token) = (Some(spec_name.as_str()), Some(token_name.as_str()));
        let (r, tok) = ops::check_open(cfg, reference, spec, token, open, &self.lock, notes)?;
        if let Some((_, scheme)) = value_of {
            let t = Target::new(cfg, &r.spec, &r.token)?;
            let value = tok.value(t.object.cfg(), &t.on_token.locator)?;
            let read = cakeys_core::id::sri(&value);
            let verified = r.ids.get(scheme.name());
            if verified != Some(&read) {
                return Err(KmError::HashMismatch {
                    what: format!("'{object}' (the value read after the check)"),
                    expected: verified.map(ToString::to_string).unwrap_or_default(),
                    got: read.to_string(),
                    check: cakeys_core::Check::IdentityMaterial,
                }
                .into());
            }
            return print_value(format, &value);
        }
        let uri = with_query(&r.uri, uri_module.then_some(tok.module.path.as_str()), pin.as_ref());
        if !key_file {
            println!("{uri}");
            return Ok(());
        }
        // pkcs11-provider finds a private key's public half by CKA_ID alone. Without a CKA_ID, a
        // module whose private key holds no public point (SoftHSM) gives OpenSSL no public key.
        let t = Target::new(cfg, &r.spec, &r.token)?;
        if tok.key_id(t.object.cfg(), &t.on_token.locator, t.on_token.public_only)?.is_none() {
            notes.warn(format!(
                "'{object}' on '{}' has no CKA_ID: pkcs11-provider finds a private key's public half by \
                 CKA_ID, so unless the module puts the public key on the private object, OpenSSL cannot \
                 get the public key from this key file (to match a certificate, or `openssl pkey -pubout`)",
                r.token
            ));
        }
        print!("{}", provider_pem(&uri)?);
        Ok(())
    }

    /// `check` of a pair on a file token: prints the verified file's path, or its value in a value
    /// format. A key file for pkcs11-provider and the URI's query (`uri_query`: `--uri-module`,
    /// `--uri-pin`) name a PKCS#11 token, so they are refused.
    fn check_file(
        &self,
        reference: Option<&str>,
        spec: &str,
        token: &str,
        format: Format,
        uri_query: bool,
        notes: &mut Notes,
    ) -> anyhow::Result<()> {
        if format == Format::Pkcs11ProviderPem {
            return Err(KmError::Unsupported(
                format!(
                    "--format pkcs11-provider-pem names a PKCS#11 key, and '{token}' is a file token: check prints \
                     the key's file"
                )
                .into(),
            )
            .into());
        }
        if uri_query {
            return Err(KmError::Validation(
                format!(
                    "'{token}' is a file token, and check prints its file, not a URI: --uri-module and --uri-pin \
                     do not apply"
                )
                .into(),
            )
            .into());
        }
        let found = files::check(&self.opener.cfg, reference, Some(spec), Some(token), &self.lock, notes)?;
        if format.value_of().is_some() {
            let value = found.value.as_deref().ok_or_else(|| {
                KmError::Unsupported(
                    format!("--format {}: file token object has no value bytes", format.name()).into(),
                )
            })?;
            return print_value(format, value);
        }
        println!("{}", found.path.display());
        Ok(())
    }

    /// `check --token`: checks every object that keys.toml places on the token, in one session.
    /// If all objects pass, it prints the module file that the check loaded on stdout. If any
    /// object fails, it prints nothing on stdout, prints each failure on stderr after its own
    /// exit code, and exits 20.
    fn check_token(&self, token: &str, when: cakeys_pkcs11::ChainTime, notes: &mut Notes) -> anyhow::Result<()> {
        let (cfg, opener) = (&self.opener.cfg, &self.opener);
        // A file token prints its directory where a PKCS#11 token prints its module file.
        let (checked, printed) = if is_files(cfg, token) {
            let (checked, ft) = files::check_token(cfg, token, &self.lock, notes)?;
            (checked, ft.directory.display().to_string())
        } else {
            let open = |name: &str, access| opener.open_quiet(name, access, when);
            let (checked, tok) = ops::check_token(cfg, token, open, &self.lock, notes)?;
            (checked, tok.module.path.clone())
        };
        let failed: Vec<(&ops::PairCheck, &KmError)> =
            checked.iter().filter_map(|c| c.result.as_ref().err().map(|e| (c, e))).collect();
        if failed.is_empty() {
            println!("{printed}");
            return Ok(());
        }
        for (c, e) in &failed {
            eprintln!("exit {}: '{}' (spec '{}'): {e}", e.exit_code(), c.object, c.spec);
        }
        Err(KmError::ObjectsFailed(
            format!("{} of {} on token '{token}', each listed above with its exit code", failed.len(), checked.len())
                .into(),
        )
        .into())
    }

    /// Save the lock if the verb changed it.
    fn save(&mut self, changed: bool, notes: &mut Notes) -> anyhow::Result<()> {
        self.wrote_lock |= save_changed(&self.lock_path, &self.lock, changed, notes)?;
        Ok(())
    }

    /// Runs `verb` on each `(spec, token)` pair in `pairs`, in order. For each pair, it pushes the
    /// pair's row to `out`, and it saves the lock if the verb changed it, before it moves to the
    /// next pair. The first failure ends the run, after the work on the earlier pairs, and the
    /// failed pair's row is pushed too ([`Outcome::failed`]). The caller therefore prints every
    /// pair's outcome in the same form, whatever ended the run. If an earlier pair wrote the lock
    /// and a later pair fails, the run exits 24 (`LOCK_PARTIAL`), and the failed pair's row holds
    /// the failure's code (`cakeys_cli_common::main`). A failed row holds the default of the verb's
    /// own fields `X`.
    fn each<X: Default>(
        &mut self,
        pairs: &[(String, String)],
        out: &mut Vec<Outcome<X>>,
        notes: &mut Notes,
        mut verb: impl FnMut(&Opener<'_>, &mut Lock, &Target, &mut Notes) -> anyhow::Result<(Outcome<X>, bool)>,
    ) -> anyhow::Result<()> {
        let Run { opener, lock, lock_path, wrote_lock, .. } = self;
        for (spec, token) in pairs {
            let t = Target::new(&opener.cfg, spec, token)?;
            let done = verb(opener, lock, &t, notes).and_then(|(v, changed)| {
                *wrote_lock |= save_changed(lock_path, lock, changed, notes)?;
                Ok(v)
            });
            match done {
                Ok(v) => out.push(v),
                Err(e) => {
                    out.push(Outcome::failed(t.object_name, spec, token, &e).with(X::default()));
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// `validate`: checks each token's options (for a token with a named provider), and then runs
    /// the static gate (docs/CAPROBE.md). The gate checks each target's needs against its token's
    /// capability profiles, which are resolved from keys.toml and the lock. No token is opened.
    /// Each pair's mode is printed on stdout only when the run passes.
    fn validate(&self, notes: &mut Notes) -> anyhow::Result<()> {
        let cfg = &self.opener.cfg;
        for (name, t) in cfg.tokens() {
            let Some(p) = t.named_provider() else { continue };
            // A named provider also checks the token's options here. An auto-detected provider is
            // known only after the token is opened, so it can check the options only then.
            let provider = self.opener.registry.require_named(p).map_err(|e| match e {
                KmError::Validation(m) => KmError::Validation(format!("token '{name}': {m}").into()),
                other => other,
            })?;
            provider.check_options(name, &t.options)?;
        }
        // A token whose stack does not resolve also goes through the gate. Each pair on it defers
        // its rules by name and says why.
        // A file token has no capability profile: its pairs are only read, and the load's rules
        // are all that applies to them.
        let mut stacks = BTreeMap::new();
        for (name, t) in cfg.tokens().iter().filter(|(_, t)| !t.is_files()) {
            stacks.insert(name.as_str(), cakeys_pkcs11::gate::stack(name, t, &self.lock)?);
        }
        let (mut refusals, mut modes) = (Vec::new(), Vec::new());
        for (spec_name, spec) in self.opener.cfg.specs() {
            for token in spec.tokens.keys() {
                let t = Target::new(&self.opener.cfg, spec_name, token)?;
                let mode = ops::plan_mode(&t)?;
                modes.push((spec_name, token, mode.to_string()));
                let Some(stack) = stacks.get(token.as_str()) else { continue };
                let verb = ops::Verb::of(&t, &self.lock);
                let v = cakeys_pkcs11::gate::check(&t, mode, stack, self.opener.registry, verb)?;
                for d in ops::deferred_lines(&v.deferred) {
                    notes.note(format_args!("validate: {d}"));
                }
                refusals.extend(v.refusals.into_iter().map(KmError::from));
            }
        }
        for (name, stack) in stacks.iter().filter_map(|(name, s)| Some((name, s.resolved()?))) {
            for n in &stack.resolved.notes {
                notes.note(format_args!("validate: token '{name}' ({}): {n}", stack.source));
            }
        }
        // stdout holds only the result: the modes of a run that passes, and nothing for a run
        // that fails.
        let mut refusals = refusals.into_iter();
        let Some(first) = refusals.next() else {
            if self.json {
                let rows: Vec<serde_json::Value> = modes
                    .iter()
                    .map(|(spec, token, mode)| serde_json::json!({"spec": spec, "token": token, "mode": mode}))
                    .collect();
                return print(&rows);
            }
            for (spec, token, mode) in &modes {
                println!("{spec} on {token}: mode {mode}");
            }
            return Ok(());
        };
        // The exit code is the refusal's own code when there is one refusal, or 20 when there are
        // several, and then each refusal is listed with its code.
        Err(refused(first, refusals, "refusals by the static gate").into())
    }

    /// `create`: decides what each selected pair gets before any token is opened
    /// ([`ops::plan_create`]). A pair that the profiles refuse ends the run at that point, unless
    /// `--skip-unsupported` is given. Then it creates or verifies the pairs. The lock file
    /// records each key as soon as it is created, so a later pair's failure, a failed save or a
    /// killed run never loses a key that was made earlier.
    fn create(&mut self, at: &Addresses, how: CreateHow, notes: &mut Notes) -> anyhow::Result<()> {
        let (cfg, opener) = (&self.opener.cfg, &self.opener);
        let mut planned: Vec<ops::Planned> = Vec::new();
        for (object, spec) in at.units(cfg)? {
            for p in ops::plan_create(cfg, object, spec, at.token.as_deref(), &self.lock, opener.registry)? {
                if !planned.iter().any(|q| q.spec == p.spec && q.token == p.token) {
                    planned.push(p);
                }
            }
        }
        let refusing = planned.iter().filter(|p| p.action == ops::Action::Refuse).count();
        // The profiles' refusals stop the run unless --skip-unsupported is given: the first one,
        // and the others after it.
        let stop = if how.skip_unsupported {
            None
        } else {
            let mut errors = planned.iter().flat_map(|p| &p.refusals).map(|r| r.error.clone());
            errors.next().map(|first| (first, errors.collect::<Vec<_>>()))
        };
        let stopped = stop.is_some();
        for p in &planned {
            for r in &p.reasons() {
                match p.action {
                    ops::Action::Skip => notes.note(format_args!(
                        "create: skipped '{}' (spec '{}') on token '{}': {r}",
                        p.object, p.spec, p.token
                    )),
                    ops::Action::Create | ops::Action::Verify => notes.note(format_args!("create: {r}")),
                    ops::Action::Refuse if how.skip_unsupported => {
                        notes.warn(format!("create: skipped, unsupported: {r}"));
                    }
                    // A refusal is reported once: as the run's error, or as one line with its
                    // code for each refusal ([`refused`]).
                    ops::Action::Refuse => {}
                }
            }
        }
        if how.dry_run {
            // The dry run also checks what the run would refuse after a token opens. For each pair
            // that the run would create or verify, it opens the token read-only, refuses it where
            // the write's open would refuse it (a write-protected token, 15), and asks the token
            // the same questions that the write asks. A run that the profiles stop opens no token,
            // and neither does its dry run. A token that fails (at its open, a login or a search)
            // ends the dry run at that pair, as it would end the run (16), and the pair's row says
            // so.
            if !stopped {
                let open = |name: &str, notes: &mut Notes| opener.open(name, Access::DryWrite, notes);
                ops::plan_on_tokens(cfg, &mut planned, &open, &self.lock, notes);
            }
            let rows: Vec<Outcome<DryPlan>> = planned.iter().map(dry_row).collect();
            print(&rows)?;
            if let Some(e) = planned.iter_mut().find_map(|p| p.failed.take()) {
                return Err(e.into());
            }
        }
        if let Some((first, rest)) = stop {
            let one = refusing == 1;
            notes.note(format_args!(
                "create: {refusing} pair{} cannot be created, as the capability profiles say{}; pass \
                 --skip-unsupported to create the others",
                if one { "" } else { "s" },
                if how.dry_run { "" } else { ": nothing was created" }
            ));
            return Err(refused(first, rest, "refusals").into());
        }
        if how.dry_run {
            // The first refusal that the run would meet ends the dry run with its own exit code.
            // The other refusals are printed on stderr.
            let mut on_token = planned.into_iter().filter(|p| p.on_token).flat_map(|p| p.refusals);
            let first = on_token.next();
            for r in on_token {
                eprintln!("{r}");
            }
            return first.map_or(Ok(()), |r| Err(KmError::from(r).into()));
        }
        let ready: Vec<ops::Ready> = planned.iter().filter_map(ops::Planned::ready).collect();
        let open = |name: &str, notes: &mut Notes| opener.open(name, Access::Write, notes);
        // Each created key is recorded before the next pair is touched. What was created is
        // printed whatever ended the run, because that output is the only machine-readable
        // record of it.
        let lock_path = &self.lock_path;
        let mut persist = |lock: &Lock| save_lock(lock_path, lock).map_err(cakeys_cli_common::lock_rule);
        let done = ops::create_selected(cfg, &ready, &open, &mut self.lock, how.write, &mut persist, notes);
        if done.changed {
            self.wrote_lock = true;
            cakeys_cli_common::updated(lock_path, notes);
        }
        // One row for each pair that the run reached, including the pair that failed.
        let (mut rows, mut failure) = (Vec::new(), None);
        for r in done.reached {
            let object = cfg.specs()[r.spec].object.as_str();
            let (word, made) = match r.made {
                Some(ops::Made::Created(res, _)) => ("created", Some(Realisation::from(res))),
                Some(ops::Made::Verified(res)) => ("verified", Some(Realisation::from(res))),
                None => ("failed", None),
            };
            let mut row = Outcome::passed(object, r.spec, r.token, word).with(made);
            if let Some(e) = r.failed {
                let e = anyhow::Error::from(e);
                row = Outcome::failed(object, r.spec, r.token, &e).with(row.more);
                failure = Some(e);
            }
            rows.push(row);
        }
        print(&rows)?;
        failure.map_or(Ok(()), Err)
    }
}

/// Builds a `create --dry-run` row. The row holds what the run would do with the pair. When a
/// refusal applies, it holds the first refusal's exit code, rule and message. When the pair's
/// token failed, it holds `failed` with the failure's exit code, rule and device bit, as the
/// run's row would. It also holds the rules that only the run decides.
fn dry_row(p: &ops::Planned<'_>) -> Outcome<DryPlan> {
    let mut row = Outcome::passed(p.object, p.spec, p.token, p.action.name());
    if let Some(r) = p.refusals.first() {
        row = Outcome { error: Some(r.error.to_string()), ..row.refused_by(Some(&r.error)) };
    }
    if let Some(e) = &p.failed {
        row = Outcome { outcome: "failed".to_owned(), error: Some(e.to_string()), ..row.refused_by(Some(e)) };
    }
    row.deferred =
        p.deferred.iter().map(|d| DeferredRow { rule: d.rule.name().to_owned(), why: d.why.clone() }).collect();
    let refusals = p
        .refusals
        .iter()
        .map(|r| RefusalRow { error: r.error.to_string(), exit: r.error.exit_code(), rule: r.rule.name().to_owned() })
        .collect();
    row.with(DryPlan { action: p.action.name().to_owned(), reasons: p.reasons(), refusals })
}

/// How `create` runs: its flags.
#[derive(Clone, Copy)]
struct CreateHow {
    dry_run: bool,
    skip_unsupported: bool,
    write: LockWrite,
}
