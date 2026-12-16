//! What the plan's rules do besides changing a return value: the few functions whose arguments
//! or outputs a rule changes. Each function forwards the call to the real module itself and
//! returns what the caller sees, with the number of the rule (counted from 1) that changed it, if
//! a rule did.
//!
//! Rules name objects by `CKA_LABEL`. The shim resolves a label through its own session on the
//! caller's slot, so a search that the caller has open is never disturbed.

mod attrs;
mod state;
#[cfg(test)]
mod tests;

pub(crate) use attrs::{attribute_value, class_of, is_of};
pub(crate) use state::{Outputs, Searches};

use crate::plan::{Action, Call};
use crate::{Fatal, Shim};
use attrs::named;
use cryptoki_sys::{
    CK_ATTRIBUTE, CK_BYTE, CK_GCM_PARAMS, CK_MECHANISM, CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_RV, CK_SESSION_HANDLE,
    CK_SLOT_ID, CK_SLOT_INFO, CK_TOKEN_INFO, CK_ULONG, CKR_MECHANISM_PARAM_INVALID, CKR_OK,
};
use state::{flags, gcm_params, module_iv, room};
use std::collections::BTreeSet;

/// What a hooked call returns: the value for the caller, and the rule that changed something.
pub(crate) type Outcome = Result<(CK_RV, Option<usize>), Fatal>;

/// `CK_UNAVAILABLE_INFORMATION`, which is the length of an attribute that cannot be given.
const UNAVAILABLE: CK_ULONG = CK_ULONG::MAX;

/// Returns the real module's function `$name`, or the reason why the call cannot be
/// forwarded.
macro_rules! real {
    ($shim:expr, $name:ident) => {
        $shim.real.$name.ok_or_else(|| Fatal(format!("{} has no function", stringify!($name))))?
    };
}
pub(crate) use real;

/// `C_GetTokenInfo`: returns the real answer with a rule's flags set and cleared.
pub(crate) unsafe fn token_info(shim: &Shim, call: &Call, slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> Outcome {
    // SAFETY: the caller's arguments, forwarded unchanged.
    let rv = unsafe { real!(shim, C_GetTokenInfo)(slot, info) };
    if rv != CKR_OK || info.is_null() {
        return Ok((rv, None));
    }
    // SAFETY: not null, and the real module just filled it.
    Ok((rv, flags(shim, call, unsafe { &mut (*info).flags })))
}

/// `C_GetSlotInfo`: returns the real answer with a rule's flags set and cleared.
pub(crate) unsafe fn slot_info(shim: &Shim, call: &Call, slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> Outcome {
    // SAFETY: the caller's arguments, forwarded unchanged.
    let rv = unsafe { real!(shim, C_GetSlotInfo)(slot, info) };
    if rv != CKR_OK || info.is_null() {
        return Ok((rv, None));
    }
    // SAFETY: not null, and the real module just filled it.
    Ok((rv, flags(shim, call, unsafe { &mut (*info).flags })))
}

/// `C_FindObjects`: the objects of a `hide_label` rule are not found, and the objects of a
/// `replace_label` rule are replaced by other objects. When the real search found something and
/// there is room, the objects of an `add_label` rule are also found. (They are not added when the
/// search found nothing, because a client reads until a call returns no object, and it would
/// never stop.)
pub(crate) unsafe fn find_objects(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    out: *mut CK_OBJECT_HANDLE,
    max: CK_ULONG,
    count: *mut CK_ULONG,
) -> Outcome {
    let room = usize::try_from(max).unwrap_or(0);
    // What the search returned in earlier batches, which is tracked only when a rule adds to the
    // search or replaces objects in it.
    let adds = shim.plan.rules().iter().any(|r| matches!(r.action, Action::AddLabel(_) | Action::ReplaceLabel { .. }));
    let earlier = if adds { shim.searches.returned(session) } else { BTreeSet::new() };
    let mut fired = None;
    loop {
        // SAFETY: the caller's arguments, forwarded unchanged.
        let rv = unsafe { real!(shim, C_FindObjects)(session, out, max, count) };
        if rv != CKR_OK || out.is_null() || count.is_null() {
            return Ok((rv, fired));
        }
        // SAFETY: `count` is not null and the real module wrote it. `out` holds `max` handles, of
        // which the first `*count` are set. A count above `max` from the module is not trusted.
        let set = usize::try_from(unsafe { *count }).unwrap_or(0).min(room);
        let mut found = unsafe { std::slice::from_raw_parts(out, set).to_vec() };
        for (i, rule) in shim.plan.matching(call) {
            match &rule.action {
                Action::HideLabel(label) => {
                    // SAFETY: real-module calls on the caller's session.
                    let hidden = unsafe { named(shim, session, label, None)? };
                    let before = found.len();
                    found.retain(|h| !hidden.contains(h));
                    if found.len() != before {
                        fired.get_or_insert(i);
                    }
                }
                Action::ReplaceLabel { of, by } => {
                    // SAFETY: real-module calls on the caller's session and the handles it found.
                    unsafe {
                        for h in named(shim, session, of, None)? {
                            let Some(at) = found.iter().position(|f| *f == h) else { continue };
                            // A label with no object is an error in the plan, as for `use_label`.
                            let other = named(shim, session, by, class_of(shim, session, h))?.first().copied();
                            let other = other.ok_or_else(|| {
                                let by = String::from_utf8_lossy(by);
                                Fatal(format!(
                                    "replace_label: no object labelled {by} of the class of the one replaced"
                                ))
                            })?;
                            // The replacement is found once per search, as an added object is.
                            if found.contains(&other) || earlier.contains(&other) {
                                found.remove(at);
                            } else {
                                found[at] = other;
                            }
                            fired.get_or_insert(i);
                        }
                    }
                }
                Action::AddLabel(label) if !found.is_empty() => {
                    // SAFETY: real-module calls on the caller's session.
                    for h in unsafe { named(shim, session, label, None)? } {
                        if found.len() < room && !found.contains(&h) && !earlier.contains(&h) {
                            found.push(h);
                            fired.get_or_insert(i);
                        }
                    }
                }
                _ => {}
            }
        }
        // If rules emptied a non-empty batch, continue fetching so the caller does not see `*count
        // == 0` (end of search) while later real objects remain.
        if found.is_empty() && set > 0 {
            continue;
        }
        if fired.is_some() {
            // SAFETY: `found` holds at most `max` handles, which `out` has room for.
            unsafe {
                std::ptr::copy_nonoverlapping(found.as_ptr(), out, found.len());
                *count = found.len() as CK_ULONG;
            }
        }
        if adds {
            shim.searches.add(session, &found);
        }
        return Ok((rv, fired));
    }
}

/// `C_FindObjectsInit`: starts a new search on the session, which has returned nothing yet.
pub(crate) unsafe fn find_objects_init(
    shim: &Shim,
    _call: &Call,
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> Outcome {
    shim.searches.end(session);
    // SAFETY: the caller's arguments, forwarded unchanged.
    Ok((unsafe { real!(shim, C_FindObjectsInit)(session, template, count) }, None))
}

/// `C_FindObjectsFinal`: ends the session's search.
pub(crate) unsafe fn find_objects_final(shim: &Shim, _call: &Call, session: CK_SESSION_HANDLE) -> Outcome {
    shim.searches.end(session);
    // SAFETY: the caller's argument, forwarded unchanged.
    Ok((unsafe { real!(shim, C_FindObjectsFinal)(session) }, None))
}

/// `C_GetMechanismList`: returns the real list without the mechanisms of a `hide_mechanisms`
/// rule.
pub(crate) unsafe fn mechanism_list(
    shim: &Shim,
    call: &Call,
    slot: CK_SLOT_ID,
    list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> Outcome {
    // This reads the caller's room before the real module overwrites `count` with the length.
    // SAFETY: `count` is read only when it is not null.
    let room = unsafe { room(count) };
    // SAFETY: the caller's arguments, forwarded unchanged.
    let rv = unsafe { real!(shim, C_GetMechanismList)(slot, list, count) };
    if rv != CKR_OK || list.is_null() || count.is_null() {
        // A length query returns the real module's length, which a shorter list may not fill.
        return Ok((rv, None));
    }
    // SAFETY: `count` is not null, and the real module wrote it and that many mechanisms. `list`
    // holds `room` entries. A count above `room` from the module is not trusted.
    let written = usize::try_from(unsafe { *count }).unwrap_or(0).min(room);
    let mut listed = unsafe { std::slice::from_raw_parts(list, written).to_vec() };
    let mut fired = None;
    for (i, rule) in shim.plan.matching(call) {
        if let Action::HideMechanisms(hidden) = &rule.action {
            let before = listed.len();
            listed.retain(|m| !hidden.contains(m));
            if listed.len() != before {
                fired.get_or_insert(i);
            }
        }
    }
    if fired.is_some() {
        // SAFETY: no more mechanisms than the real module wrote there.
        unsafe {
            std::ptr::copy_nonoverlapping(listed.as_ptr(), list, listed.len());
            *count = listed.len() as CK_ULONG;
        }
    }
    Ok((rv, fired))
}

/// The value that `transcode` XORs into every byte of a wrapped key, and that `C_UnwrapKey`
/// removes again.
const PAD: u8 = 0x5a;

/// Forwards a function that returns bytes into the caller's buffer `out` of `*len` bytes, with
/// `real`, and changes what it returned where a rule says so ([`change_output`]).
///
/// # Safety
///
/// `len` is null or readable and writable, and `out` is null or `*len` writable bytes, as the
/// function's contract requires. `real` makes the real call with them.
pub(crate) unsafe fn corrupt_output(
    shim: &Shim,
    call: &Call,
    out: *mut u8,
    len: *mut CK_ULONG,
    real: impl FnOnce() -> CK_RV,
) -> (CK_RV, Option<usize>) {
    // SAFETY: the caller's arguments, under its contract.
    unsafe {
        let room = room(len);
        let rv = real();
        (rv, change_output(shim, call, out, len, room, rv))
    }
}

/// Changes what a call that returned `rv` wrote into the caller's buffer `out` (of `room` bytes,
/// with `*len` bytes written), by the rules that `call` meets, in plan order. `corrupt` changes
/// the last byte. `replay_output` puts back what the function returned that many calls before,
/// when there was such a call and its output fits the room. `transcode` XORs every byte with
/// [`PAD`]. Returns the first rule that changed the output, if one did. A length query (no
/// buffer) is left unchanged, and so is a length that the caller's buffer cannot hold, because a
/// count above the given room from the module is not trusted, as in `find_objects`. What the
/// module really returned is kept for a later replay when a rule names the function.
///
/// # Safety
///
/// As [`corrupt_output`], once the real call has returned `rv`.
unsafe fn change_output(
    shim: &Shim,
    call: &Call,
    out: *mut u8,
    len: *mut CK_ULONG,
    room: usize,
    rv: CK_RV,
) -> Option<usize> {
    if rv != CKR_OK || out.is_null() || len.is_null() {
        return None;
    }
    // SAFETY: not null; the real module wrote the length there.
    let n = usize::try_from(unsafe { *len }).unwrap_or(0);
    if n == 0 || n > room {
        return None;
    }
    // SAFETY: the first `n` bytes of the caller's buffer, which the module filled.
    let real = unsafe { std::slice::from_raw_parts(out, n) }.to_vec();
    let mut output = real.clone();
    let mut fired = None;
    for (i, rule) in shim.plan.matching(call) {
        let changed = match rule.action {
            Action::Corrupt => {
                if let Some(last) = output.last_mut() {
                    *last ^= 0x01;
                    true
                } else {
                    false
                }
            }
            Action::ReplayOutput(k) => match shim.outputs.earlier(call.function, k) {
                Some(earlier) if earlier.len() <= room => {
                    output = earlier;
                    true
                }
                _ => false,
            },
            Action::Transcode => {
                for b in &mut output {
                    *b ^= PAD;
                }
                true
            }
            _ => false,
        };
        if changed {
            fired.get_or_insert(i);
        }
    }
    if shim.plan.replays(call.function) {
        shim.outputs.keep(call.function, real);
    }
    if fired.is_some() {
        // SAFETY: `output` holds at most `room` bytes, which the caller's buffer has.
        unsafe {
            std::ptr::copy_nonoverlapping(output.as_ptr(), out, output.len());
            *len = output.len() as CK_ULONG;
        }
    }
    fired
}

/// Returns the key that a function that takes a key uses: the caller's key, or the object that a
/// `use_label` rule names (of the class of the caller's key).
pub(crate) unsafe fn substitute_key(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
) -> Result<(CK_OBJECT_HANDLE, Option<usize>), Fatal> {
    fn used(action: &Action) -> Option<&[u8]> {
        match action {
            Action::UseLabel(label) => Some(label.as_slice()),
            _ => None,
        }
    }
    // SAFETY: the caller's session and handle.
    unsafe { substitute(shim, call, session, key, "use_label", used) }
}

/// `C_EncryptInit`: applies `use_label` key substitution, and for `CKM_AES_GCM` with a `module_iv`
/// rule, refuses a non-zero caller IV with `CKR_MECHANISM_PARAM_INVALID` and writes a freshly
/// generated IV into `params.pIv` before calling the real module (zeroing it back on failure so
/// the caller's live buffer always holds the IV the module used).
pub(crate) unsafe fn encrypt_init(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> Outcome {
    // SAFETY: real-module calls on the caller's session and key handle.
    let (key, used) = unsafe { substitute_key(shim, call, session, key)? };
    let rule = shim.plan.matching(call).find_map(|(i, r)| (r.action == Action::ModuleIv).then_some(i));
    // SAFETY: the caller's mechanism, as `C_EncryptInit` requires it.
    let gcm = rule.and_then(|i| unsafe { gcm_params(mechanism) }.map(|(_, p)| (i, p)));
    let Some((i, params)) = gcm else {
        // SAFETY: the caller's arguments, with the substituted key if any.
        return Ok((unsafe { real!(shim, C_EncryptInit)(session, mechanism, key) }, used));
    };
    let iv_len = usize::try_from(params.ulIvLen).unwrap_or(0);
    // SAFETY: read `params.pIv` only in a short-lived borrow dropped before writing or calling C.
    let nonzero = unsafe { std::slice::from_raw_parts(params.pIv, iv_len) }.iter().any(|b| *b != 0);
    if nonzero {
        return Ok((CKR_MECHANISM_PARAM_INVALID, Some(i)));
    }
    let own = module_iv(iv_len, call.n);
    // SAFETY: `params.pIv` is writable for `iv_len` bytes, and writing into the caller's live
    // buffer avoids any dangling pointer if the real module retains `pIv` until `C_Encrypt`.
    let rv = unsafe {
        std::ptr::copy_nonoverlapping(own.as_ptr(), params.pIv, iv_len);
        let rv = real!(shim, C_EncryptInit)(session, mechanism, key);
        if rv != CKR_OK {
            std::ptr::write_bytes(params.pIv, 0, iv_len);
        }
        rv
    };
    Ok((rv, used.or(Some(i))))
}

/// `C_WrapKey`: uses the wrapping key that a `use_label` rule names, and wraps the key that a
/// `wrap_label` rule names, each of the class of the caller's key, in place of the caller's keys.
/// A `wrap_label` rule's `of_label` names the key that is wrapped, and the blob then holds a
/// different key from the one that the caller sees. A `module_iv` rule makes the IV of a
/// `CKM_AES_GCM` wrap the module's own ([`module_iv`]).
#[expect(clippy::too_many_arguments, reason = "C_WrapKey's arguments, after the shim and the call")]
pub(crate) unsafe fn wrap_key(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    wrapped: CK_OBJECT_HANDLE,
    out: *mut CK_BYTE,
    len: *mut CK_ULONG,
) -> Outcome {
    fn other(action: &Action) -> Option<&[u8]> {
        match action {
            Action::WrapLabel(label) => Some(label.as_slice()),
            _ => None,
        }
    }
    // SAFETY: real-module calls on the caller's session and handles.
    let ((key, used), (wrapped, swapped)) = unsafe {
        (substitute_key(shim, call, session, key)?, substitute(shim, call, session, wrapped, "wrap_label", other)?)
    };
    let rule = shim.plan.matching(call).find_map(|(i, r)| (r.action == Action::ModuleIv).then_some(i));
    // SAFETY: the caller's mechanism, as `C_WrapKey` requires it.
    let gcm = rule.and_then(|i| unsafe { gcm_params(mechanism) }.map(|(m, p)| (i, m, p)));
    let Some((i, mut own_mechanism, params)) = gcm else {
        // SAFETY: the caller's arguments, with the handles the rules name in place of the
        // caller's; then the blob it returned, as `corrupt_output` reads it.
        return unsafe {
            let room = room(len);
            let rv = real!(shim, C_WrapKey)(session, mechanism, key, wrapped, out, len);
            Ok((rv, used.or(swapped).or(change_output(shim, call, out, len, room, rv))))
        };
    };
    let iv_len = usize::try_from(params.ulIvLen).unwrap_or(0);
    // SAFETY: read `params.pIv` only in a short-lived borrow dropped before calling into C.
    let nonzero = unsafe { std::slice::from_raw_parts(params.pIv, iv_len) }.iter().any(|b| *b != 0);
    if nonzero {
        return Ok((CKR_MECHANISM_PARAM_INVALID, Some(i)));
    }
    let mut own = module_iv(iv_len, call.n);
    let mut own_params = CK_GCM_PARAMS { pIv: own.as_mut_ptr(), ..params };
    own_mechanism.pParameter = (&raw mut own_params).cast();
    // SAFETY: the caller's arguments, with the module's IV in place of the caller's, which lives
    // past the call.
    let (rv, changed) = unsafe {
        let room = room(len);
        let rv = real!(shim, C_WrapKey)(session, &raw mut own_mechanism, key, wrapped, out, len);
        if rv == CKR_OK && !out.is_null() {
            std::ptr::copy_nonoverlapping(own.as_ptr(), params.pIv, iv_len);
        }
        let changed = change_output(shim, call, out, len, room, rv);
        (rv, changed)
    };
    Ok((rv, used.or(swapped).or(Some(i)).or(changed)))
}

/// `C_UnwrapKey`: uses the key that a `use_label` rule names in place of the unwrapping key.
/// When the plan transcodes what `C_WrapKey` returns, the transcoding is first undone on a copy
/// of the caller's blob, and the caller's blob is left as it was.
#[expect(clippy::too_many_arguments, reason = "C_UnwrapKey's arguments, after the shim and the call")]
pub(crate) unsafe fn unwrap_key(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    blob: *mut CK_BYTE,
    blob_len: CK_ULONG,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
    unwrapped: *mut CK_OBJECT_HANDLE,
) -> Outcome {
    // SAFETY: real-module calls on the caller's session and handle.
    let (key, used) = unsafe { substitute_key(shim, call, session, key)? };
    let undone = shim.plan.transcoder().filter(|_| !blob.is_null()).map(|i| {
        // SAFETY: the caller's blob of `blob_len` bytes, as `C_UnwrapKey` requires.
        let blob = unsafe { std::slice::from_raw_parts(blob, usize::try_from(blob_len).unwrap_or(0)) };
        (blob.iter().map(|b| b ^ PAD).collect::<Vec<u8>>(), i)
    });
    let (mut copy, transcoded) = undone.map_or((None, None), |(copy, i)| (Some(copy), Some(i)));
    let blob = copy.as_mut().map_or(blob, Vec::as_mut_ptr);
    // SAFETY: the caller's arguments, with the key a rule names and the blob undone in place of
    // the caller's; the copy lives past the call.
    let rv = unsafe { real!(shim, C_UnwrapKey)(session, mechanism, key, blob, blob_len, template, count, unwrapped) };
    Ok((rv, used.or(transcoded)))
}

/// Returns the handle that a function uses in place of the caller's `handle`: the caller's
/// handle, or the object of the same class that the first matching rule names. `label_of`
/// returns the label of a rule's action, and `what` is the kind of rule, for the message.
unsafe fn substitute(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    handle: CK_OBJECT_HANDLE,
    what: &str,
    label_of: fn(&Action) -> Option<&[u8]>,
) -> Result<(CK_OBJECT_HANDLE, Option<usize>), Fatal> {
    for (i, rule) in shim.plan.matching(call) {
        let Some(label) = label_of(&rule.action) else { continue };
        // SAFETY: real-module calls on the caller's session and handles.
        unsafe {
            // A label with no object is an error in the plan, as for `from_label`. If the caller's
            // own key were used under a rule that the trace reports as fired, a test would pass
            // for the wrong reason.
            let class = class_of(shim, session, handle);
            let other = named(shim, session, label, class)?.first().copied().ok_or_else(|| {
                Fatal(format!("{what}: no object labelled {} of the key's class", String::from_utf8_lossy(label)))
            })?;
            return Ok((other, Some(i)));
        }
    }
    Ok((handle, None))
}
