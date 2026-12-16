//! Attribute-value fault hooks and label resolution on the shim's own session.

use super::{Outcome, UNAVAILABLE, real};
use crate::plan::{Action, AttributeChange, Call};
use crate::{Fatal, Shim};
use cryptoki_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_OBJECT_CLASS, CK_OBJECT_HANDLE, CK_RV, CK_SESSION_HANDLE, CK_SESSION_INFO,
    CK_ULONG, CKA_CLASS, CKA_LABEL, CKF_RW_SESSION, CKF_SERIAL_SESSION, CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL, CKR_OK, CKR_SESSION_READ_WRITE_SO_EXISTS,
};
use std::os::raw::c_void;

/// `C_GetAttributeValue`: the shim answers the attributes that a rule names, and the real module
/// answers the other attributes, in the caller's template.
pub(crate) unsafe fn attribute_value(
    shim: &Shim,
    call: &Call,
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> Outcome {
    let get = real!(shim, C_GetAttributeValue);
    let mut rules = Vec::new();
    for (i, rule) in shim.plan.matching(call) {
        if let Action::Attribute { attribute, change } = &rule.action {
            rules.push((i, *attribute, change));
        }
    }
    let n = usize::try_from(count).unwrap_or(0);
    if rules.is_empty() || template.is_null() || n == 0 {
        // SAFETY: the caller's arguments, forwarded unchanged.
        return Ok((unsafe { get(session, object, template, count) }, None));
    }
    // SAFETY: the caller's template of `count` entries, as PKCS#11 requires of it.
    let entries = unsafe { std::slice::from_raw_parts_mut(template, n) };
    let rule_for = |ty: CK_ATTRIBUTE_TYPE| rules.iter().find(|(_, attribute, _)| *attribute == ty);
    // The real module answers the entries that no rule names, through a template that holds
    // only those entries.
    let (mut rest, mut at) = (Vec::new(), Vec::new());
    for (i, e) in entries.iter().enumerate() {
        if rule_for(e.type_).is_none() {
            rest.push(*e);
            at.push(i);
        }
    }
    if rest.len() == n {
        // SAFETY: the caller's arguments, forwarded unchanged.
        return Ok((unsafe { get(session, object, template, count) }, None));
    }
    let mut rv = if rest.is_empty() {
        CKR_OK
    } else {
        // SAFETY: a template of the caller's own entries (their buffers and lengths).
        unsafe { get(session, object, rest.as_mut_ptr(), rest.len() as CK_ULONG) }
    };
    for (e, i) in rest.iter().zip(at) {
        entries[i].ulValueLen = e.ulValueLen;
    }
    let mut fired = None;
    for e in entries.iter_mut() {
        let Some((i, _, change)) = rule_for(e.type_) else { continue };
        fired.get_or_insert(*i);
        // SAFETY: real-module calls on the caller's session and handles.
        let value = unsafe {
            match change {
                AttributeChange::Drop => Err(CKR_ATTRIBUTE_TYPE_INVALID),
                AttributeChange::Unavailable => Err(CKR_OK),
                AttributeChange::Value(v) => Ok(v.clone()),
                AttributeChange::FromLabel(label) => {
                    let class = class_of(shim, session, object);
                    let mut others = named(shim, session, label, class)?;
                    if others.is_empty() && class.is_some() {
                        others = named(shim, session, label, None)?;
                    }
                    let other = others.first().ok_or_else(|| {
                        Fatal(format!("from_label: no object labelled {}", String::from_utf8_lossy(label)))
                    })?;
                    value_of(shim, session, *other, e.type_)
                }
                AttributeChange::Truncate(keep) => value_of(shim, session, object, e.type_).map(|mut v| {
                    v.truncate(*keep);
                    v
                }),
            }
        };
        let status = match value {
            // SAFETY: the caller's entry: its buffer holds the `ulValueLen` bytes it came with.
            Ok(v) => unsafe { serve(e, &v) },
            Err(status) => {
                e.ulValueLen = UNAVAILABLE;
                status
            }
        };
        if rv == CKR_OK {
            rv = status;
        }
    }
    Ok((rv, fired))
}

/// Answers the caller's entry with `value`: its length, and its bytes where the caller gave a
/// buffer that holds them. When the buffer is too small, the answer is `CKR_BUFFER_TOO_SMALL`
/// with an unavailable length.
///
/// # Safety
///
/// `entry.pValue` is null or points to `entry.ulValueLen` writable bytes.
pub(super) unsafe fn serve(entry: &mut CK_ATTRIBUTE, value: &[u8]) -> CK_RV {
    let len = value.len() as CK_ULONG;
    if entry.pValue.is_null() {
        entry.ulValueLen = len;
        return CKR_OK;
    }
    if entry.ulValueLen < len {
        entry.ulValueLen = UNAVAILABLE;
        return CKR_BUFFER_TOO_SMALL;
    }
    // SAFETY: the buffer holds at least `len` bytes (checked above), and `value` is ours.
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), entry.pValue.cast::<u8>(), value.len()) };
    entry.ulValueLen = len;
    CKR_OK
}

/// Returns the real value of `attribute` on `object`, or the real module's refusal.
unsafe fn value_of(
    shim: &Shim,
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<Vec<u8>, CK_RV> {
    let Some(get) = shim.real.C_GetAttributeValue else { return Err(CKR_ATTRIBUTE_TYPE_INVALID) };
    let mut entry = CK_ATTRIBUTE { type_: attribute, pValue: std::ptr::null_mut(), ulValueLen: 0 };
    // SAFETY: a one-entry template of ours: first for the length, then with a buffer of it.
    unsafe {
        let rv = get(session, object, &raw mut entry, 1);
        if rv != CKR_OK || entry.ulValueLen == UNAVAILABLE {
            return Err(if rv == CKR_OK { CKR_ATTRIBUTE_TYPE_INVALID } else { rv });
        }
        let len = usize::try_from(entry.ulValueLen).unwrap_or(0);
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut value = vec![0u8; len];
        entry.pValue = value.as_mut_ptr().cast::<c_void>();
        let rv = get(session, object, &raw mut entry, 1);
        if rv != CKR_OK || entry.ulValueLen == UNAVAILABLE {
            return Err(if rv == CKR_OK { CKR_ATTRIBUTE_TYPE_INVALID } else { rv });
        }
        value.truncate(usize::try_from(entry.ulValueLen).unwrap_or(0).min(len));
        Ok(value)
    }
}

/// Returns the `CKA_CLASS` of `object`, if the real module gives it.
///
/// # Safety
///
/// As `value_of`: a real-module call on the caller's session and handle.
pub(crate) unsafe fn class_of(
    shim: &Shim,
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
) -> Option<CK_OBJECT_CLASS> {
    // SAFETY: as `value_of`.
    let value = unsafe { value_of(shim, session, object, CKA_CLASS) }.ok()?;
    Some(CK_OBJECT_CLASS::from_ne_bytes(value.try_into().ok()?))
}

/// Returns whether one of `objects` has the label `label` on the token that `session` is open
/// on (for an `of_label` matcher). It returns false when the call names no session.
///
/// # Safety
///
/// As `named`.
pub(crate) unsafe fn is_of(
    shim: &Shim,
    session: Option<CK_SESSION_HANDLE>,
    objects: &[CK_OBJECT_HANDLE],
    label: &[u8],
) -> Result<bool, Fatal> {
    let Some(session) = session.filter(|_| !objects.is_empty()) else { return Ok(false) };
    // SAFETY: as `named`.
    let named = unsafe { named(shim, session, label, None)? };
    Ok(objects.iter().any(|o| named.contains(o)))
}

/// Returns the objects with the label `label` (of `class`, when it is given) on the token that
/// `session` is open on, found through the shim's own session. Returns no objects when the
/// caller's session is not a valid session.
pub(super) unsafe fn named(
    shim: &Shim,
    session: CK_SESSION_HANDLE,
    label: &[u8],
    class: Option<CK_OBJECT_CLASS>,
) -> Result<Vec<CK_OBJECT_HANDLE>, Fatal> {
    let failed = |what: &str, rv: CK_RV| Fatal(format!("resolving a label: {what} returned {rv:#x}"));
    let mut class = class;
    let mut template = vec![CK_ATTRIBUTE {
        type_: CKA_LABEL,
        pValue: label.as_ptr().cast_mut().cast(),
        ulValueLen: label.len() as CK_ULONG,
    }];
    if let Some(class) = &mut class {
        template.push(CK_ATTRIBUTE {
            type_: CKA_CLASS,
            pValue: std::ptr::from_mut(class).cast(),
            ulValueLen: size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
        });
    }
    // Resolve every function pointer before opening a session so a missing pointer never leaks one.
    let get_info = real!(shim, C_GetSessionInfo);
    let open = real!(shim, C_OpenSession);
    let find_init = real!(shim, C_FindObjectsInit);
    let find = real!(shim, C_FindObjects);
    let find_final = real!(shim, C_FindObjectsFinal);
    let close = real!(shim, C_CloseSession);
    // SAFETY: real-module calls with arguments of ours, on a session opened and closed here.
    unsafe {
        let mut info = std::mem::zeroed::<CK_SESSION_INFO>();
        if get_info(session, &raw mut info) != CKR_OK {
            return Ok(Vec::new());
        }
        let mut own = 0;
        let mut rv = open(info.slotID, CKF_SERIAL_SESSION, std::ptr::null_mut(), None, &raw mut own);
        // A read-only session is refused while the caller holds an SO session (PKCS #11,
        // C_OpenSession), and a read-write session reads the same objects.
        if rv == CKR_SESSION_READ_WRITE_SO_EXISTS {
            rv = open(info.slotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, std::ptr::null_mut(), None, &raw mut own);
        }
        if rv != CKR_OK {
            return Err(failed("C_OpenSession", rv));
        }
        let mut found = Vec::new();
        let mut what = "C_FindObjectsInit";
        let mut overrun = None;
        let mut rv = find_init(own, template.as_mut_ptr(), template.len() as CK_ULONG);
        if rv == CKR_OK {
            what = "C_FindObjects";
            loop {
                let mut batch = [0 as CK_OBJECT_HANDLE; 16];
                let mut n = 0;
                rv = find(own, batch.as_mut_ptr(), batch.len() as CK_ULONG, &raw mut n);
                if rv != CKR_OK || n == 0 {
                    break;
                }
                // A count beyond the batch is the module's fault. It is reported by name, and it
                // never causes a panic that the guard would turn into a bare CKR_GENERAL_ERROR.
                let Some(got) = usize::try_from(n).ok().and_then(|n| batch.get(..n)) else {
                    overrun = Some(n);
                    break;
                };
                found.extend_from_slice(got);
            }
            find_final(own);
        }
        close(own);
        if let Some(n) = overrun {
            return Err(Fatal(format!("resolving a label: C_FindObjects returned {n} handles into room for 16")));
        }
        if rv == CKR_OK { Ok(found) } else { Err(failed(what, rv)) }
    }
}
