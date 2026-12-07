//! File tokens (docs/FILE.md "File tokens"): a token whose objects are files in one directory,
//! for a platform that holds a key but cannot hold its certificate, or for material that has to
//! live as a file. cakeys reads a pair's file and computes the IDs that a PKCS#11 object of the
//! same material gives, so one lock entry pins the object wherever it is realised. It never writes
//! a file. The verbs `resolve`, `check` and `lock` read file tokens. Every other verb refuses
//! them where it would open the token (`Token::open`, 15).

use crate::ops::{PairCheck, requested_scheme, scheme_locked, split_reference};
use cakeys_core::config::{Binding, Config, Lock, Observation, Observed, Session};
use cakeys_core::id::{self, Scheme};
use cakeys_core::plan::{Target, plan_mode};
use cakeys_core::reconcile::{self, Facts, LockWrite, Notes, Resolved};
use cakeys_core::types::ObjectClass as Class;
use cakeys_core::{Check, KmError, Reason, Result};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// The provider name that a file token's observations record.
pub const PROVIDER: &str = "file";

/// A file token with its directory resolved.
pub struct FileToken {
    /// The token's name in keys.toml.
    pub name: String,
    /// The directory that holds the token's files.
    pub directory: PathBuf,
}

impl FileToken {
    /// Returns the file token `name` of `cfg`, with its `directory` resolved from the
    /// environment now.
    ///
    /// # Errors
    ///
    /// `NotFound` for a token that keys.toml does not name, `Unsupported` (15) for a PKCS#11
    /// token, and `Unavailable` (16) for a `$NAME` directory whose variable is not set.
    pub fn open(cfg: &Config, name: &str) -> Result<FileToken> {
        let t = cfg.tokens().get(name).ok_or_else(|| KmError::NotFound(format!("token '{name}'").into()))?;
        let directory = t.directory_path(name, &|var| std::env::var(var).ok())?.ok_or_else(|| {
            KmError::Unsupported(format!("token '{name}' is a PKCS#11 token, not a file token").into())
        })?;
        Ok(FileToken { name: name.to_owned(), directory })
    }

    /// The file of `t`'s pair on this token: its locator's file under the directory.
    #[must_use]
    pub fn path(&self, t: &Target) -> PathBuf {
        self.directory.join(t.on_token.locator.file().unwrap_or_default())
    }
}

/// What a pair's file holds, as [`resolve`] read it.
pub struct Found {
    /// The realisation, as `ops::resolve` reports a PKCS#11 object's. Its `uri` is the locator's
    /// file, relative to the directory, so that the lock records the same text on every host: a
    /// `$NAME` directory differs between hosts, and a different path would rewrite the lock.
    pub resolved: Resolved,
    /// The file that was read: what `check` prints.
    pub path: PathBuf,
    /// The value that the IDs hash: a certificate's DER or a data object's bytes. It is `None` for
    /// a key, whose IDs hash its public key.
    pub value: Option<Zeroizing<Vec<u8>>>,
}

/// Returns whether `t`'s file is private material: a private key, or a data object that is not
/// declared public ([`Config::secret_material`]). The load allows such a pair only on a token with
/// `hostPlaintext`.
fn private(cfg: &Config, t: &Target) -> bool {
    cfg.secret_material(t.object_name)
}

/// The GET verb of a file token. It reads `t`'s file and computes the IDs that a PKCS#11 object of
/// the same material gives. Returns `None` when there is no file.
///
/// # Errors
///
/// - `Conflict` (13) for a file that does not hold one object of `t`'s class and type.
/// - `Unsupported` (15) for a key in a format that cakeys does not read, or a secret key.
/// - `Validation` (17) for a private file in the Nix store, and `Unavailable` (16) for a file that
///   is there but cannot be read.
pub fn resolve(cfg: &Config, t: &Target, ft: &FileToken) -> Result<Option<Found>> {
    let mode = plan_mode(t)?;
    let path = ft.path(t);
    let what = format!("{t}: {}", path.display());
    let bytes = if private(cfg, t) {
        cakeys_core::secret::read_file(&what, &path)?
    } else {
        match std::fs::read(&path) {
            Ok(b) => Some(Zeroizing::new(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(KmError::Unavailable(format!("{what}: {e}").into())),
        }
    };
    let Some(bytes) = bytes else { return Ok(None) };
    let (ids, value) = material(t, &bytes).map_err(|e| e.prefixed(&what))?;
    // The host holds a private key itself, so it needs no proof of possession, and the lock
    // records that it read the key.
    let binding = (t.object.class() == Class::PrivateKey).then_some(Binding::HostPlaintext);
    Ok(Some(Found {
        resolved: Resolved {
            object: t.object_name.into(),
            spec: t.spec_name.into(),
            token: t.token_name.into(),
            uri: t.on_token.locator.file().unwrap_or_default().to_owned(),
            mode,
            public_only: false,
            spec_digest: id::spec_digest(t.object.cfg(), t.spec),
            ids,
            binding,
            assurance: cakeys_core::plan::assurance(t.object.class(), binding, None),
            policy: std::collections::BTreeMap::new(),
            immutables: cakeys_core::config::Immutables::default(),
            commitment_label: None,
            attestation: None,
            public_key: None,
        },
        value,
        path,
    }))
}

type Ids = std::collections::BTreeMap<id::SchemeKey, id::Sri>;

/// Computes the IDs of `t`'s object from its file's `bytes`, and returns the value that they hash
/// for a certificate or a data object.
fn material(t: &Target, bytes: &[u8]) -> Result<(Ids, Option<Zeroizing<Vec<u8>>>)> {
    let mut ids = Ids::new();
    let class = t.object.class();
    if class == Class::Data {
        ids.insert(Scheme::Valuehash.into(), id::sri(bytes));
        return Ok((ids, Some(Zeroizing::new(bytes.to_vec()))));
    }
    let der = one_block(class, bytes)?;
    match class {
        Class::Certificate => {
            ids.insert(Scheme::Certhash.into(), id::sri(&der));
            ids.insert(Scheme::Rfc7093m4.into(), id::sri(&id::cert_spki(&der)?));
            Ok((ids, Some(der)))
        }
        Class::PublicKey | Class::PrivateKey => {
            let spki =
                if class == Class::PublicKey { der.to_vec() } else { cakeys_core::plaintext::spki_of_pkcs8(&der)? };
            let spki = id::spki_canonical(&spki)?;
            id::spki_fits(&spki, t.object.cfg())
                .map_err(|e| KmError::Conflict(Reason::check(Check::PublicKeyType, e)))?;
            ids.insert(Scheme::Rfc7093m4.into(), id::sri(&spki));
            Ok((ids, None))
        }
        _ => Err(KmError::Unsupported(format!("a {class} object has no file form").into())),
    }
}

/// The PEM label of each class's one block, and the DER form that a file without PEM holds.
fn label_of(class: Class) -> &'static str {
    match class {
        Class::Certificate => "CERTIFICATE",
        Class::PublicKey => "PUBLIC KEY",
        _ => "PRIVATE KEY",
    }
}

/// Returns the DER of the one object of `class` in `bytes`: the one PEM block with its label, or
/// the whole file when it is not PEM. A public object's file holds no private key. A key in a
/// format other than PKCS#8 or SPKI is refused, with the command that converts it.
fn one_block(class: Class, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let label = label_of(class);
    let Some(text) = std::str::from_utf8(bytes).ok().filter(|t| t.contains("-----BEGIN ")) else {
        return Ok(Zeroizing::new(bytes.to_vec()));
    };
    let mut found = Vec::new();
    for (got, der) in pem_blocks(text)? {
        if let Some(how) = converted(&got) {
            return Err(KmError::Unsupported(
                format!("it holds a {got} block, which cakeys does not read; {how}").into(),
            ));
        }
        if got == "PRIVATE KEY" && class != Class::PrivateKey {
            return Err(KmError::Conflict(Reason::check(
                Check::ObjectType,
                format!("it holds a private key beside the {class}; keep the {class} in a file of its own"),
            )));
        }
        if got == label {
            found.push(der);
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        n => Err(KmError::Conflict(Reason::check(
            Check::ObjectType,
            format!("it holds {n} {label} blocks, and a {class} object's file holds one"),
        ))),
    }
}

/// Returns how to convert a key block that cakeys does not read into one that it does.
fn converted(label: &str) -> Option<&'static str> {
    Some(match label {
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" => "write it as PKCS#8: openssl pkcs8 -topk8 -nocrypt -in <file>",
        "ENCRYPTED PRIVATE KEY" => {
            "a file token reads no passphrase: decrypt it (openssl pkcs8 -in <file>), or keep the key on a token"
        }
        "OPENSSH PRIVATE KEY" => "write it as PKCS#8: ssh-keygen -p -m PKCS8 -f <file>",
        _ => return None,
    })
}

/// Splits PEM text into its blocks, each as its label and its DER.
fn pem_blocks(text: &str) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>> {
    let bad = |e: String| KmError::Conflict(Reason::check(Check::ObjectType, format!("its PEM does not read: {e}")));
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let block = &rest[start..];
        let label = block["-----BEGIN ".len()..].split("-----").next().unwrap_or_default();
        let end_line = format!("-----END {label}-----");
        let end = block.find(&end_line).ok_or_else(|| bad(format!("no {end_line}")))? + end_line.len();
        let (got, der) = der::pem::decode_vec(&block.as_bytes()[..end]).map_err(|e| bad(e.to_string()))?;
        out.push((got.to_owned(), Zeroizing::new(der)));
        rest = &block[end..];
    }
    Ok(out)
}

/// What a run of a file token records about it: the locator's file as the URI, no session, and
/// the `file` provider. There is no module and no token to observe.
fn facts(r: &Resolved) -> Facts {
    Facts {
        observed: Observed { uri: r.uri.clone(), session: Session::Public },
        observation: Observation {
            provider: Some(PROVIDER.to_owned()),
            cakeys_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            profile: None,
            mechanisms: Vec::new(),
            module: None,
            token: None,
            capabilities: std::collections::BTreeMap::new(),
            extra: std::collections::BTreeMap::new(),
        },
        origin: None,
    }
}

/// Returns the `NotFound` error for `t` when its file is not there.
fn absent(t: &Target, ft: &FileToken) -> KmError {
    KmError::NotFound(
        format!("{t}: {} is not there; it is adopted, and nothing cakeys runs writes it", ft.path(t).display()).into(),
    )
}

/// `ops::verify` for a file token: it reads the file and compares it with the lock. It never
/// writes.
///
/// # Errors
///
/// Every error of [`resolve`]; `NotFound` (11) when there is no file; and every rejection of
/// `reconcile::compare`.
pub fn verify(cfg: &Config, t: &Target, ft: &FileToken, lock: &Lock, notes: &mut Notes) -> Result<Found> {
    let found = resolve(cfg, t, ft)?.ok_or_else(|| absent(t, ft))?;
    reconcile::compare(t, &found.resolved, lock, &facts(&found.resolved), LockWrite::Compare, notes)?;
    Ok(found)
}

/// `ops::lock` for a file token: it reads the file, compares it with the lock, and records what
/// the lock does not hold yet.
///
/// # Errors
///
/// Every error of [`resolve`]; `NotFound` (11) when there is no file; and every rejection of
/// `reconcile::reconcile`.
pub fn lock(
    cfg: &Config,
    t: &Target,
    ft: &FileToken,
    lock: &mut Lock,
    write: LockWrite,
    notes: &mut Notes,
) -> Result<(Resolved, bool)> {
    let found = resolve(cfg, t, ft)?.ok_or_else(|| absent(t, ft))?;
    let changed = reconcile::reconcile(t, &found.resolved, lock, &facts(&found.resolved), write, notes)?;
    Ok((found.resolved, changed))
}

/// `ops::check` for a pair on a file token: the pseudo-FOD check before use. It selects the pair
/// as `ops::check` does, and checks it with [`verify`]. A requested scheme must be one that the
/// spec computes, and one that the lock records.
///
/// # Errors
///
/// The errors of `ops::check`, with [`verify`] for the token's.
pub fn check(
    cfg: &Config,
    reference: Option<&str>,
    spec: Option<&str>,
    token: Option<&str>,
    lock: &Lock,
    notes: &mut Notes,
) -> Result<Found> {
    let (object, requested) = reference.map_or((None, None), |r| {
        let (object, scheme) = split_reference(r);
        (Some(object), scheme)
    });
    let (spec_name, token_name) = cfg.address(object, spec, token)?;
    let t = Target::new(cfg, &spec_name, &token_name)?;
    let scheme = requested.map(|name| requested_scheme(&t, name, Some(&t.schemes()))).transpose()?;
    let ft = FileToken::open(cfg, &token_name)?;
    let found = verify(cfg, &t, &ft, lock, notes)?;
    if let Some(s) = scheme {
        scheme_locked(&t, lock, s, &found.resolved)?;
    }
    Ok(found)
}

/// `ops::check_token` for a file token: [`verify`] of every pair that keys.toml places on it. A
/// pair that fails does not stop the others.
///
/// # Errors
///
/// `Validation` (17) for a token on which no spec places an object, and the errors of
/// [`FileToken::open`].
pub fn check_token(cfg: &Config, token: &str, lock: &Lock, notes: &mut Notes) -> Result<(Vec<PairCheck>, FileToken)> {
    let pairs = cfg.select(None, None, Some(token))?;
    if pairs.is_empty() {
        return Err(KmError::Validation(format!("no spec places an object on token '{token}'").into()));
    }
    let ft = FileToken::open(cfg, token)?;
    let checked = pairs
        .into_iter()
        .map(|(spec, _)| {
            let object = cfg.specs()[spec].object.clone();
            let result =
                Target::new(cfg, spec, token).and_then(|t| verify(cfg, &t, &ft, lock, notes).map(|f| f.resolved));
            PairCheck { spec: spec.to_owned(), object, result }
        })
        .collect();
    Ok((checked, ft))
}
