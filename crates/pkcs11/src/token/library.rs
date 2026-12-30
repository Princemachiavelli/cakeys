//! The loaded PKCS#11 libraries and what `C_GetInfo` reports about each of them. The process
//! loads one library per module file and module environment, and every token of the process with
//! both shares it.
//!
//! A module reads where its tokens are from the environment (`SOFTHSM2_CONF`,
//! `P11_KIT_SERVER_ADDRESS`), and it keeps that, and whether it is initialized, in its own global
//! state. The loader maps a file once, so a second location needs a second mapping: a private
//! copy of the file ([`Instances`]).

use super::{Arc, BTreeMap, CInitializeArgs, CInitializeFlags, KmError, ModuleInfo, Pkcs11, Result, Zeroizing, ck, id};

/// An initialized module library. Every `Token` of the module that is open at the same time
/// shares it, and it is finalized when the last of them is dropped, because cryptoki 0.12 never
/// finalizes. Without this, a module library may stay loaded after its last handle is gone
/// (`SoftHSM` does this), and another of its tokens that the process opens later would then fail
/// `C_Initialize` with `CKR_CRYPTOKI_ALREADY_INITIALIZED`.
///
/// After it is finalized, the module stays mapped until the process exits. A module's own threads
/// may still be stopping when `C_Finalize` returns, and unloading the module while they run
/// crashes the process after its work is done (libkmsp11's gRPC threads \[run\] did this in about
/// one run in twenty, with exit code 139 instead of the run's own code). Opening the module again
/// maps the same library and initializes it again.
pub(super) struct Library {
    /// The initialized module.
    pub(super) ctx: Pkcs11,
    /// The module's file, which the lock records. For a private copy, it is the file copied.
    pub(super) path: String,
    /// The library's key in [`LIBRARIES`] ([`key_of`]).
    key: String,
    /// For each slot, the user PIN with which a token of this process logged in.
    pub(super) logins: Logins,
}

/// For each slot, the user PIN with which a `Token` of this process logged in. When the module
/// answers "already logged in" at open, the configured PIN is checked against this record,
/// because that answer validates no PIN by itself. The login state belongs to the process
/// (PKCS #11 §5.6), so no other program can have logged in.
pub(super) type Logins = std::sync::Mutex<BTreeMap<u64, Zeroizing<String>>>;

impl Drop for Library {
    /// Finalizes the library while the registry lock is held, and then removes its entry. Until
    /// the entry is removed, a call to [`library()`] for the module on another thread waits
    /// ([`settled`]). Without the wait, that thread could initialize the module again before this
    /// `C_Finalize`, which the module refuses with `CKR_CRYPTOKI_ALREADY_INITIALIZED`, or this
    /// `C_Finalize` could tear down the library that the other thread just initialized. No
    /// `Library` is dropped while the lock is held (`library` only upgrades, waits and inserts),
    /// so this cannot deadlock.
    fn drop(&mut self) {
        let mut open = LIBRARIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = self.ctx.clone().finalize();
        std::mem::forget(self.ctx.clone());
        if open.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
            open.remove(&self.key);
        }
        FINALIZED.notify_all();
    }
}

/// The registry of initialized libraries. It maps each key to the library that a token holds.
pub(super) type Libraries<T> = BTreeMap<String, std::sync::Weak<T>>;

/// The libraries that this process initialized, by module file and environment. When another open token has
/// already initialized a token's module (for example, the two sides of a move between tokens of
/// one module), the token shares that library instead of initializing it a second time.
pub(super) static LIBRARIES: std::sync::Mutex<Libraries<Library>> = std::sync::Mutex::new(BTreeMap::new());

/// Signalled when a finalized library's entry is removed from [`LIBRARIES`].
pub(super) static FINALIZED: std::sync::Condvar = std::sync::Condvar::new();

/// Returns the library under `key` that a token still holds, or `None` when there is none. When
/// the last holder of the library is finalizing it, the function waits until `finalized` signals
/// the removal of the entry, because the module can be initialized again only after that.
pub(super) fn settled<'a, T>(
    mut open: std::sync::MutexGuard<'a, Libraries<T>>,
    finalized: &std::sync::Condvar,
    key: &str,
) -> (std::sync::MutexGuard<'a, Libraries<T>>, Option<Arc<T>>) {
    loop {
        match open.get(key).map(std::sync::Weak::upgrade) {
            Some(Some(live)) => return (open, Some(live)),
            Some(None) => open = finalized.wait(open).unwrap_or_else(std::sync::PoisonError::into_inner),
            None => return (open, None),
        }
    }
}

/// The variables of a token's `moduleEnvironment` that differ from the process's own.
type Environment = BTreeMap<String, String>;

/// Which mapping of one module file serves which environment. The first environment gets the file
/// itself, for the life of the process, and each other one gets a private copy, which is mapped
/// once and initialized again at each later open.
struct Instances {
    /// The environment that the file itself serves.
    first: Environment,
    /// The private copies, by environment.
    copies: BTreeMap<Environment, Pkcs11>,
}

/// The mappings of each module file. It is locked only while [`LIBRARIES`] is.
static INSTANCES: std::sync::Mutex<BTreeMap<String, Instances>> = std::sync::Mutex::new(BTreeMap::new());

/// Returns the key in [`LIBRARIES`] of the module file `path` in `environment`. No path, name or
/// value holds a NUL, so two different pairs have two keys.
fn key_of(path: &str, environment: &Environment) -> String {
    let mut key = path.to_owned();
    for (name, value) in environment {
        key.extend(["\0", name, "=", value]);
    }
    key
}

/// Runs `step` with the variables of `environment` set in the process, and then restores them,
/// also when `step` panics. The caller holds [`LIBRARIES`], so no two steps run at once.
#[expect(unsafe_code, reason = "a module reads its location only from the process's environment")]
fn in_environment<T>(environment: &Environment, step: impl FnOnce() -> T) -> T {
    struct Restore<'a>(Vec<(&'a String, Option<std::ffi::OsString>)>);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            for (name, value) in &self.0 {
                // SAFETY: as for the `set_var` below.
                match value {
                    Some(v) => unsafe { std::env::set_var(name, v) },
                    None => unsafe { std::env::remove_var(name) },
                }
            }
        }
    }
    let _restore = Restore(environment.keys().map(|name| (name, std::env::var_os(name))).collect());
    for (name, value) in environment {
        // SAFETY: Rust's own readers of the environment share its lock. cakeys starts no thread,
        // so only a thread of a module that is already open could read it without that lock
        // (`getenv`) at this moment. glibc never frees a value that `getenv` returned.
        unsafe { std::env::set_var(name, value) };
    }
    step()
}

/// Maps a private copy of the module file `path`. The loader tells files apart by name and inode,
/// so a copy is a library of its own, with its own global state. The copy keeps the file's name,
/// in a new directory that only this user can enter, and it is removed once it is mapped.
fn private_copy(path: &str) -> Result<Pkcs11> {
    let failed = |e: std::io::Error| {
        KmError::Unavailable(format!("copying {path} for a token at a second location (moduleEnvironment): {e}").into())
    };
    let dir = tempfile::Builder::new().prefix("cakeys-module-").tempdir().map_err(failed)?;
    let name = std::path::Path::new(path).file_name().unwrap_or(std::ffi::OsStr::new("module.so"));
    let copy = dir.path().join(name);
    std::fs::copy(path, &copy).map_err(failed)?;
    Pkcs11::new(&copy).map_err(ck(&format!("loading a copy of {path}")))
}

/// Returns the initialized library of `module` in the environment that the token names
/// (`moduleEnvironment`). That is the library that an open token holds, or otherwise a library
/// that is newly loaded and initialized.
pub(super) fn library(module: &str, environment: &Environment) -> Result<Arc<Library>> {
    // The path is the file that a name leads to, as the loader maps it. Two spellings of one
    // module (relative and absolute, or a symlink) are one library, and a second `C_Initialize` on
    // it would be refused. A bare name is left to the loader's own search, and it stays as
    // written.
    let path = module
        .contains('/')
        .then(|| std::fs::canonicalize(module).ok()?.into_os_string().into_string().ok())
        .flatten()
        .unwrap_or_else(|| module.to_owned());
    let open = LIBRARIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // A variable that the process already has with that value changes nothing, so a token that
    // names it and a token that inherits it share one library.
    let environment: Environment = environment
        .iter()
        .filter(|(name, value)| std::env::var_os(name).as_deref() != Some(std::ffi::OsStr::new(value)))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let (open, found) = settled(open, &FINALIZED, &key_of(&path, &environment));
    if let Some(library) = found {
        return Ok(library);
    }
    // p11-kit's client reads its address here, when the function list is asked for, and most
    // other modules read theirs in `C_Initialize`.
    let mut ctx = in_environment(&environment, || Pkcs11::new(module)).map_err(ck(&format!("loading {module}")))?;
    // After the load, look the library up again by the file that the loader mapped, so that a
    // bare name and a path to that file are also one library. When the library is found open,
    // `ctx` is dropped without being initialized, and it releases only its loader reference.
    let path = loaded_path(module).unwrap_or(path);
    let key = key_of(&path, &environment);
    let (mut open, found) = settled(open, &FINALIZED, &key);
    if let Some(library) = found {
        return Ok(library);
    }
    {
        let mut instances = INSTANCES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let of_file = instances
            .entry(path.clone())
            .or_insert_with(|| Instances { first: environment.clone(), copies: BTreeMap::new() });
        if of_file.first != environment {
            ctx = if let Some(copy) = of_file.copies.get(&environment) {
                copy.clone()
            } else {
                let copy = in_environment(&environment, || private_copy(&path))?;
                of_file.copies.insert(environment.clone(), copy.clone());
                copy
            };
        }
    }
    in_environment(&environment, || ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)))
        .map_err(ck("C_Initialize"))?;
    let library = Arc::new(Library { ctx, path, key: key.clone(), logins: Logins::default() });
    open.insert(key, Arc::downgrade(&library));
    Ok(library)
}

/// Returns the text of a fixed-width `CK_INFO` or `CK_TOKEN_INFO` field. The function drops the
/// padding (blanks, as the specification says, and NULs, which some modules use), and it turns a
/// run of NULs inside the text into one blank. For example, tpm2-pkcs11 fills the token's model
/// from the TPM's four 4-byte vendor strings, so swtpm reports `SW   TPM` and eight NULs \[run\].
/// This is the only spelling of these fields. The open reads it, the lock records it, and caprobe
/// writes it as a profile's match keys, which resolution compares with what the open read.
#[must_use]
pub fn unpadded(field: &str) -> String {
    field.split('\0').filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ").trim().to_owned()
}

/// Returns what a module reports about itself (`C_GetInfo`), and the file that the loader mapped
/// for `module` with its hash. The lock records this as the module's provenance.
///
/// From this point on, the manufacturer and the description are compared exactly as they are
/// returned here: every provider's `matches` and the profiles' `[match]` compare them exactly.
pub(super) fn module_info(ctx: &Pkcs11, path: String) -> Result<ModuleInfo> {
    let lib = ctx.get_library_info().map_err(ck("C_GetInfo"))?;
    Ok(ModuleInfo {
        hash: std::fs::read(&path).ok().map(|bytes| id::sri(&bytes)),
        path,
        description: unpadded(lib.library_description()),
        manufacturer: unpadded(lib.manufacturer_id()),
        version: lib.library_version().to_string(),
        cryptoki: lib.cryptoki_version().to_string(),
    })
}

/// Returns the file that the dynamic loader mapped for `module`, with symlinks resolved. The lock
/// records this file as provenance, whether `module` is a bare file name (found by the loader's
/// library search), a `/run/current-system` symlink or a store path. The function asks the loader
/// itself (`dladdr` on the module's `C_GetFunctionList`), so the result is the file whose code
/// runs. Returns `None` when the loader cannot tell.
#[expect(unsafe_code, reason = "dlopen(RTLD_NOLOAD)/dlsym/dladdr only look up the loaded module")]
pub(super) fn loaded_path(module: &str) -> Option<String> {
    let name = std::ffi::CString::new(module).ok()?;
    // SAFETY: `name` is a valid NUL-terminated string. With RTLD_NOLOAD, `dlopen` returns the
    // library that `Pkcs11::new` already loaded and adds a reference to it, which is released
    // below. It never loads or initializes anything.
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` is a live handle, and the symbol name is NUL-terminated. The address is
    // only looked up, and it is never called.
    let symbol = unsafe { libc::dlsym(handle, c"C_GetFunctionList".as_ptr()) };
    // SAFETY: an all-zero `Dl_info` is valid, because all its pointers are null. `dladdr` fills
    // it for `symbol`.
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    // SAFETY: the same reasons as above apply. `dli_fname` is a NUL-terminated string that the
    // loader owns, and it is copied out before the handle is released. The module also stays
    // loaded through cryptoki's handle.
    let file = (!symbol.is_null() && unsafe { libc::dladdr(symbol, &raw mut info) } != 0 && !info.dli_fname.is_null())
        .then(|| unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }.to_string_lossy().into_owned());
    // SAFETY: releases only the reference taken above.
    unsafe { libc::dlclose(handle) };
    std::fs::canonicalize(file?).ok()?.into_os_string().into_string().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixed-width fields of `C_GetInfo` and `C_GetTokenInfo` have one normalization, so
    /// that every provider and every match key compares them exactly.
    #[test]
    fn info_fields_lose_blank_and_nul_padding() {
        assert_eq!(unpadded("Google\0\0\0"), "Google");
        assert_eq!(unpadded("CloudHSM      \0 "), "CloudHSM");
        assert_eq!(unpadded("Yubico (www.yubico.com)"), "Yubico (www.yubico.com)");
        assert_eq!(unpadded("SW   TPM\0\0\0\0\0\0\0\0"), "SW   TPM");
        assert_eq!(unpadded("AMD\0\0\0\0"), "AMD");
        assert_eq!(unpadded("A\0\0B"), "A B");
        assert_eq!(unpadded("2.7\0\0"), "2.7");
    }

    /// A lookup that finds a library whose last holder is finalizing it waits until its entry is
    /// removed, so the module is initialized again only after that `C_Finalize`. A library that
    /// is still held is shared, and a missing entry returns `None`.
    #[test]
    fn a_library_being_finalized_is_waited_for() {
        let open = Arc::new(std::sync::Mutex::new(Libraries::<u8>::new()));
        let finalized = Arc::new(std::sync::Condvar::new());
        let held = Arc::new(7);
        let dying = Arc::new(8);
        open.lock().unwrap().insert("held".into(), Arc::downgrade(&held));
        open.lock().unwrap().insert("dying".into(), Arc::downgrade(&dying));
        assert_eq!(settled(open.lock().unwrap(), &finalized, "held").1.as_deref(), Some(&7));
        assert!(settled(open.lock().unwrap(), &finalized, "none").1.is_none());
        // The last holder is gone, but its finalize is not done, so the lookup waits for the
        // removal.
        drop(dying);
        let removed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let lookup = {
            let (open, finalized, removed) = (Arc::clone(&open), Arc::clone(&finalized), Arc::clone(&removed));
            std::thread::spawn(move || {
                let (_open, found) = settled(open.lock().unwrap(), &finalized, "dying");
                (found.is_none(), removed.load(std::sync::atomic::Ordering::SeqCst))
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        {
            let mut libraries = open.lock().unwrap();
            removed.store(true, std::sync::atomic::Ordering::SeqCst);
            libraries.remove("dying");
            finalized.notify_all();
        }
        assert_eq!(lookup.join().unwrap(), (true, true), "returned before the finalize was done");
    }
}
