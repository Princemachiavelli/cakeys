//! Stateful tracking and small pure helpers for `p11-fault` hooks: per-session search tracking,
//! replayed outputs, flag rewriting, and GCM IV generation.

use crate::Shim;
use crate::plan::{Action, Call};
use cryptoki_sys::{CK_GCM_PARAMS, CK_MECHANISM, CK_OBJECT_HANDLE, CK_SESSION_HANDLE, CK_ULONG, CKM_AES_GCM};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

/// Rewrites `flags` according to every matching `Flags` rule in plan order.
pub(super) fn flags(shim: &Shim, call: &Call, flags: &mut CK_ULONG) -> Option<usize> {
    let mut fired = None;
    for (i, rule) in shim.plan.matching(call) {
        if let Action::Flags { set, clear } = rule.action {
            *flags = (*flags | set) & !clear;
            fired.get_or_insert(i);
        }
    }
    fired
}

/// What the open search of each caller session has returned so far. This is kept while a plan
/// adds objects to searches (`add_label`), so that an added object is found once per search: it
/// is not found again in a later batch, and it is not added when an earlier batch already
/// returned it. PKCS#11 lets a module return a search's matches over several batches, and a
/// client that reads until a batch comes back empty would otherwise see the object twice. The
/// record is cleared when the session starts or ends a search.
#[derive(Default)]
pub(crate) struct Searches(Mutex<BTreeMap<CK_SESSION_HANDLE, BTreeSet<CK_OBJECT_HANDLE>>>);

impl Searches {
    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<CK_SESSION_HANDLE, BTreeSet<CK_OBJECT_HANDLE>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn returned(&self, session: CK_SESSION_HANDLE) -> BTreeSet<CK_OBJECT_HANDLE> {
        self.held().get(&session).cloned().unwrap_or_default()
    }

    pub(super) fn add(&self, session: CK_SESSION_HANDLE, handles: &[CK_OBJECT_HANDLE]) {
        self.held().entry(session).or_default().extend(handles);
    }

    pub(super) fn end(&self, session: CK_SESSION_HANDLE) {
        self.held().remove(&session);
    }
}

/// Returns the caller's room behind `len`. It must be read before the real module overwrites it
/// with the length that the module wrote.
///
/// # Safety
///
/// `len` is null or readable.
pub(super) unsafe fn room(len: *const CK_ULONG) -> usize {
    // SAFETY: `len` is read only when it is not null.
    if len.is_null() { 0 } else { usize::try_from(unsafe { *len }).unwrap_or(0) }
}

/// What the functions that a `replay_output` rule names have returned, in order, for each
/// function.
#[derive(Default)]
pub(crate) struct Outputs(Mutex<BTreeMap<usize, Vec<Vec<u8>>>>);

impl Outputs {
    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<usize, Vec<Vec<u8>>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns what `function` returned `k` calls ago (1 means the latest call), if it has
    /// returned that many times.
    pub(super) fn earlier(&self, function: crate::Fn, k: usize) -> Option<Vec<u8>> {
        let held = self.held();
        let kept = held.get(&(function as usize))?;
        kept.len().checked_sub(k).map(|at| kept[at].clone())
    }

    pub(super) fn keep(&self, function: crate::Fn, output: Vec<u8>) {
        self.held().entry(function as usize).or_default().push(output);
    }
}

/// Returns a copy of `mechanism` and its `CK_GCM_PARAMS` when it is `CKM_AES_GCM` with parameters
/// of that size and an IV.
///
/// # Safety
///
/// `mechanism` is null or a mechanism whose parameters are `ulParameterLen` readable bytes.
pub(super) unsafe fn gcm_params(mechanism: *const CK_MECHANISM) -> Option<(CK_MECHANISM, CK_GCM_PARAMS)> {
    // SAFETY: read only when not null, as the caller's contract allows.
    let m = unsafe { mechanism.as_ref() }?;
    let sized = usize::try_from(m.ulParameterLen).ok() == Some(std::mem::size_of::<CK_GCM_PARAMS>());
    if m.mechanism != CKM_AES_GCM || m.pParameter.is_null() || !sized {
        return None;
    }
    // SAFETY: parameters of the size of `CK_GCM_PARAMS`, as the mechanism says.
    let p = unsafe { m.pParameter.cast::<CK_GCM_PARAMS>().read_unaligned() };
    (!p.pIv.is_null() && p.ulIvLen > 0).then_some((*m, p))
}

/// The IV of `len` bytes that a `module_iv` rule's module makes for the `n`-th `C_WrapKey`: never
/// zeros, and another for each call, as an HSM's generated IV would be.
#[must_use]
pub(super) fn module_iv(len: usize, n: u64) -> Vec<u8> {
    (0..len).map(|k| 0x3c ^ k.to_le_bytes()[0] ^ n.to_le_bytes()[0].rotate_left(4)).collect()
}
