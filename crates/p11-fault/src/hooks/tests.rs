use super::attrs::serve;
use super::*;
use crate::{Fn, fake};
use cryptoki_sys::{
    CK_FLAGS, CK_NOTIFY, CK_SESSION_INFO, CKA_LABEL, CKF_RW_SESSION, CKM_AES_GCM, CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR, CKR_SESSION_READ_WRITE_SO_EXISTS,
};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::os::raw::c_void;

/// The caller's session, the shim's own session (opened to resolve a label), and the one
/// object with the label that the rules name.
const CALLER: CK_SESSION_HANDLE = 1;
const OWN: CK_SESSION_HANDLE = 99;
const LABELLED: CK_OBJECT_HANDLE = 7;

thread_local! {
    /// The batches that the caller's search returns, in turn, and then no more batches.
    static BATCHES: RefCell<VecDeque<Vec<CK_OBJECT_HANDLE>>> = const { RefCell::new(VecDeque::new()) };
    /// What the shim's own search still has to return.
    static OWN_LEFT: RefCell<Vec<CK_OBJECT_HANDLE>> = const { RefCell::new(Vec::new()) };
    /// The value that `C_FindObjectsInit` on the shim's own session returns.
    static OWN_INIT: Cell<CK_RV> = const { Cell::new(CKR_OK) };
    /// Whether the caller holds an SO session, in which case a read-only session is
    /// refused.
    static SO_HELD: Cell<bool> = const { Cell::new(false) };
    /// A count that `C_FindObjects` reports on the shim's own session instead of the length
    /// of its batch.
    static OWN_COUNT: Cell<CK_ULONG> = const { Cell::new(0) };
    /// The objects under each label, when a test names them. The shim's own search then
    /// finds the objects of the label in its template. When this is empty, the search
    /// finds [`LABELLED`] for any label.
    static LABELS: RefCell<Vec<(&'static [u8], Vec<CK_OBJECT_HANDLE>)>> = const { RefCell::new(Vec::new()) };
    /// The wrapping key and the wrapped key that the last `C_WrapKey` received.
    static WRAPPED: Cell<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE)> = const { Cell::new((0, 0)) };
    /// The blob that the last `C_UnwrapKey` received.
    static UNWRAPPED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// The IV of the `CK_GCM_PARAMS` that the last `C_WrapKey` received, if it had any.
    static WRAP_IV: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

unsafe extern "C" fn get_session_info(_: CK_SESSION_HANDLE, info: *mut CK_SESSION_INFO) -> CK_RV {
    // SAFETY: the shim's own `CK_SESSION_INFO`.
    unsafe { (*info).slotID = 0 };
    CKR_OK
}

unsafe extern "C" fn open_session(
    _: CK_SLOT_ID,
    flags: CK_FLAGS,
    _: *mut c_void,
    _: CK_NOTIFY,
    out: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    if SO_HELD.get() && flags & CKF_RW_SESSION == 0 {
        return CKR_SESSION_READ_WRITE_SO_EXISTS;
    }
    // SAFETY: the shim's own handle.
    unsafe { *out = OWN };
    CKR_OK
}

unsafe extern "C" fn session_ok(_: CK_SESSION_HANDLE) -> CK_RV {
    CKR_OK
}

unsafe extern "C" fn find_init(session: CK_SESSION_HANDLE, template: *mut CK_ATTRIBUTE, n: CK_ULONG) -> CK_RV {
    if session != OWN {
        return CKR_OK;
    }
    let rv = OWN_INIT.get();
    if rv == CKR_OK {
        // SAFETY: the shim's own template of `n` entries, each value as long as it says.
        let label = unsafe { std::slice::from_raw_parts(template, usize::try_from(n).unwrap()) }
            .iter()
            .find(|e| e.type_ == CKA_LABEL)
            .map(|e| unsafe {
                std::slice::from_raw_parts(e.pValue.cast::<u8>(), usize::try_from(e.ulValueLen).unwrap()).to_vec()
            });
        let found = LABELS.with_borrow(|labels| {
            if labels.is_empty() {
                return vec![LABELLED];
            }
            labels.iter().find(|(l, _)| Some(*l) == label.as_deref()).map(|(_, h)| h.clone()).unwrap_or_default()
        });
        OWN_LEFT.set(found);
    }
    rv
}

/// A `CKM_AES_KEY_WRAP` mechanism, without parameters, for the wraps of the fake module.
fn key_wrap() -> CK_MECHANISM {
    CK_MECHANISM { mechanism: cryptoki_sys::CKM_AES_KEY_WRAP, pParameter: std::ptr::null_mut(), ulParameterLen: 0 }
}

unsafe extern "C" fn wrap(
    _: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    wrapped: CK_OBJECT_HANDLE,
    out: *mut CK_BYTE,
    len: *mut CK_ULONG,
) -> CK_RV {
    WRAPPED.set((key, wrapped));
    // SAFETY: the caller's mechanism, null or with parameters of the size it says.
    WRAP_IV.set(
        unsafe { gcm_params(mechanism) }
            .map(|(_, p)| unsafe { std::slice::from_raw_parts(p.pIv, usize::try_from(p.ulIvLen).unwrap()).to_vec() }),
    );
    // SAFETY: the caller's length, and its buffer of that many bytes where it gave one.
    unsafe {
        if !out.is_null() && *len >= 4 {
            std::ptr::copy_nonoverlapping([1u8, 2, 3, 4].as_ptr(), out, 4);
        }
        *len = 4;
    }
    CKR_OK
}

unsafe extern "C" fn unwrap(
    _: CK_SESSION_HANDLE,
    _: *mut CK_MECHANISM,
    _: CK_OBJECT_HANDLE,
    blob: *mut CK_BYTE,
    len: CK_ULONG,
    _: *mut CK_ATTRIBUTE,
    _: CK_ULONG,
    _: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    // SAFETY: the caller's blob of `len` bytes.
    UNWRAPPED.set(unsafe { std::slice::from_raw_parts(blob, usize::try_from(len).unwrap()) }.to_vec());
    CKR_OK
}

unsafe extern "C" fn find(
    session: CK_SESSION_HANDLE,
    out: *mut CK_OBJECT_HANDLE,
    max: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
    if session == OWN && OWN_COUNT.get() > 0 {
        // SAFETY: the shim's own count.
        unsafe { *count = OWN_COUNT.get() };
        return CKR_OK;
    }
    let batch =
        if session == OWN { OWN_LEFT.take() } else { BATCHES.with_borrow_mut(VecDeque::pop_front).unwrap_or_default() };
    assert!(batch.len() <= usize::try_from(max).unwrap(), "a batch the test's caller has no room for");
    // SAFETY: `out` holds `max` handles, at least the batch.
    unsafe {
        std::ptr::copy_nonoverlapping(batch.as_ptr(), out, batch.len());
        *count = batch.len() as CK_ULONG;
    }
    CKR_OK
}

/// Returns a module that holds the one labeled object, and whose searches by the caller
/// return [`BATCHES`].
fn module() -> cryptoki_sys::CK_FUNCTION_LIST {
    let mut m = crate::empty_table();
    m.C_GetSessionInfo = Some(get_session_info);
    m.C_OpenSession = Some(open_session);
    m.C_CloseSession = Some(session_ok);
    m.C_FindObjectsInit = Some(find_init);
    m.C_FindObjects = Some(find);
    m.C_FindObjectsFinal = Some(session_ok);
    m
}

/// Runs one whole search by the caller, reading three handles at a time until a batch comes
/// back empty, and returns each batch that the caller got.
fn search(shim: &Shim, batches: &[&[CK_OBJECT_HANDLE]]) -> Vec<Vec<CK_OBJECT_HANDLE>> {
    BATCHES.set(batches.iter().map(|b| b.to_vec()).collect());
    let mut got = Vec::new();
    // SAFETY: a search of the fake module, into buffers of ours.
    unsafe {
        let init = shim.plan.count(Fn::C_FindObjectsInit);
        assert_eq!(find_objects_init(shim, &init, CALLER, std::ptr::null_mut(), 0).unwrap().0, CKR_OK);
        loop {
            let (mut out, mut n) = ([0; 3], 0);
            let call = shim.plan.count(Fn::C_FindObjects);
            assert_eq!(find_objects(shim, &call, CALLER, out.as_mut_ptr(), 3, &raw mut n).unwrap().0, CKR_OK);
            if n == 0 {
                break;
            }
            got.push(out[..usize::try_from(n).unwrap()].to_vec());
        }
        let fin = shim.plan.count(Fn::C_FindObjectsFinal);
        assert_eq!(find_objects_final(shim, &fin, CALLER).unwrap().0, CKR_OK);
    }
    got
}

/// `add_label` adds its object once per search. A search that the module returns over
/// several batches gets the object in the first batch that finds anything, not in each
/// batch, and the next search gets it again.
#[test]
fn an_added_object_is_found_once_per_search() {
    let shim = fake(&module(), "[[rule]]\nfn = \"C_FindObjects\"\nadd_label = \"decoy\"\n", None);
    assert_eq!(search(&shim, &[&[1, 2], &[3]]), [vec![1, 2, LABELLED], vec![3]]);
    assert_eq!(search(&shim, &[&[4]]), [vec![4, LABELLED]]);
    // The object is not added when an earlier batch of the search already returned it.
    assert_eq!(search(&shim, &[&[LABELLED], &[5]]), [vec![LABELLED], vec![5]]);
}

/// A label that cannot be resolved names the call that failed: the start of the search, not
/// its batches.
#[test]
fn a_failed_search_start_is_named_as_such() {
    let shim = fake(&module(), "[[rule]]\nfn = \"C_FindObjects\"\nhide_label = \"decoy\"\n", None);
    OWN_INIT.set(CKR_DEVICE_ERROR);
    BATCHES.set(VecDeque::from([vec![1]]));
    let (mut out, mut n) = ([0; 3], 0);
    let call = shim.plan.count(Fn::C_FindObjects);
    // SAFETY: a search of the fake module, into buffers of ours.
    let fatal = unsafe { find_objects(&shim, &call, CALLER, out.as_mut_ptr(), 3, &raw mut n) }.unwrap_err();
    OWN_INIT.set(CKR_OK);
    assert!(fatal.0.contains("C_FindObjectsInit returned 0x30"), "{}", fatal.0);
}

/// A module that reports more handles than the shim's batch holds produces a fault that
/// names the count, never a panic that the guard answers as a bare `CKR_GENERAL_ERROR`.
#[test]
fn a_count_past_the_batch_is_named() {
    let shim = fake(&module(), "[[rule]]\nfn = \"C_FindObjects\"\nhide_label = \"decoy\"\n", None);
    OWN_COUNT.set(17);
    BATCHES.set(VecDeque::from([vec![1]]));
    let (mut out, mut n) = ([0; 3], 0);
    let call = shim.plan.count(Fn::C_FindObjects);
    // SAFETY: a search of the fake module, into buffers of ours.
    let fatal = unsafe { find_objects(&shim, &call, CALLER, out.as_mut_ptr(), 3, &raw mut n) }.unwrap_err();
    OWN_COUNT.set(0);
    assert!(fatal.0.contains("C_FindObjects returned 17 handles into room for 16"), "{}", fatal.0);
}

/// A label resolves while the caller holds an SO session, when the module refuses the shim a
/// read-only session: the shim reads through a read-write session.
#[test]
fn a_label_resolves_beside_an_so_session() {
    let shim = fake(&module(), "[[rule]]\nfn = \"C_FindObjects\"\nadd_label = \"decoy\"\n", None);
    SO_HELD.set(true);
    let got = search(&shim, &[&[1]]);
    SO_HELD.set(false);
    assert_eq!(got, [vec![1, LABELLED]]);
}

/// `wrap_label` wraps the object that its label names in place of the wrapped key, when
/// `of_label` names the wrapped key. It does not do so when `of_label` names the wrapping key
/// or another wrapped key. A label that names nothing is an error in the plan, and the shim
/// never wraps the caller's key under a rule that it reports as fired.
#[test]
fn a_wrap_label_wraps_another_key() {
    let mut m = module();
    m.C_WrapKey = Some(wrap);
    LABELS.set(vec![(b"shown", vec![10]), (b"other", vec![11])]);
    let wrap_of = |shim: &Shim, key, wrapped| {
        let mut about = crate::trace::Detail::default();
        about.session(CALLER);
        about.object(key);
        about.object(wrapped);
        let (call, chosen) = shim.select(Fn::C_WrapKey, &about);
        chosen?;
        let (mut len, mut mechanism) = (0, key_wrap());
        // SAFETY: the fake module's function, with a mechanism of ours.
        let out = unsafe {
            wrap_key(shim, &call, CALLER, &raw mut mechanism, key, wrapped, std::ptr::null_mut(), &raw mut len)
        };
        out.map(|(rv, fired)| (rv, fired, WRAPPED.get()))
    };
    let shim = fake(&m, "[[rule]]\nfn = \"C_WrapKey\"\nof_label = \"shown\"\nwrap_label = \"other\"\n", None);
    assert_eq!(wrap_of(&shim, 5, 10).unwrap(), (CKR_OK, Some(1), (5, 11)));
    assert_eq!(wrap_of(&shim, 10, 12).unwrap(), (CKR_OK, None, (10, 12)));
    let shim = fake(&m, "[[rule]]\nfn = \"C_WrapKey\"\nwrap_label = \"none\"\n", None);
    let fatal = wrap_of(&shim, 5, 10).unwrap_err();
    LABELS.set(Vec::new());
    assert!(fatal.0.contains("wrap_label: no object labelled none"), "{}", fatal.0);
}

/// `transcode` changes what `C_WrapKey` returns (never its length query), and every
/// `C_UnwrapKey` undoes the change on a copy of the caller's blob. The blob round-trips
/// through the module, but it is not the blob that the module made. Without such a rule,
/// both calls pass unchanged.
#[test]
fn transcode_round_trips() {
    use std::ptr::null_mut as null;
    let mut m = module();
    m.C_WrapKey = Some(wrap);
    m.C_UnwrapKey = Some(unwrap);
    for (plan, fired) in [("[[rule]]\nfn = \"C_WrapKey\"\ntranscode = true\n", Some(1)), ("", None)] {
        let shim = fake(&m, plan, None);
        let (mut blob, mut len, mut mechanism) = ([0u8; 8], 0, key_wrap());
        // SAFETY: the fake module's functions, into buffers of ours.
        unsafe {
            let call = shim.plan.count(Fn::C_WrapKey);
            let asked = wrap_key(&shim, &call, CALLER, &raw mut mechanism, 5, 6, null(), &raw mut len).unwrap();
            assert_eq!((asked, len), ((CKR_OK, None), 4), "{plan}: the length query");
            len = 8;
            let wrapped =
                wrap_key(&shim, &call, CALLER, &raw mut mechanism, 5, 6, blob.as_mut_ptr(), &raw mut len).unwrap();
            let pad = if fired.is_some() { PAD } else { 0 };
            assert_eq!((wrapped, &blob[..4]), ((CKR_OK, fired), &[1 ^ pad, 2 ^ pad, 3 ^ pad, 4 ^ pad][..]));
            let call = shim.plan.count(Fn::C_UnwrapKey);
            let unwrapped = unwrap_key(&shim, &call, CALLER, null(), 5, blob.as_mut_ptr(), 4, null(), 0, null());
            assert_eq!(unwrapped.unwrap(), (CKR_OK, fired), "{plan}");
        }
        assert_eq!(UNWRAPPED.take(), [1, 2, 3, 4], "{plan}: what the module unwrapped");
        assert_eq!(blob[0], 1 ^ if fired.is_some() { PAD } else { 0 }, "{plan}: the caller's blob");
    }
}

/// `module_iv` makes a `CKM_AES_GCM` wrap's IV the module's own, as an HSM that expects a
/// zeroed `pIv` and fills it does. A zero IV is replaced by the module's for the real call,
/// and the caller's `pIv` holds that IV after the wrap (never after its length query). An IV
/// that is not zeros is refused before the module sees it. Another mechanism passes
/// unchanged.
#[test]
fn a_module_iv_replaces_a_zero_iv_and_refuses_another() {
    use std::ptr::null_mut as null;
    unsafe extern "C" fn enc_init(_: CK_SESSION_HANDLE, mechanism: *mut CK_MECHANISM, _: CK_OBJECT_HANDLE) -> CK_RV {
        // SAFETY: test-owned mechanism and GCM parameter buffer.
        let iv = unsafe { gcm_params(mechanism) }.map(|(_, p)| {
            // SAFETY: readable for `ulIvLen` bytes.
            unsafe { std::slice::from_raw_parts(p.pIv, usize::try_from(p.ulIvLen).unwrap_or(0)) }.to_vec()
        });
        WRAP_IV.set(iv);
        CKR_OK
    }
    let mut m = module();
    m.C_WrapKey = Some(wrap);
    let shim = fake(&m, "[[rule]]\nfn = \"C_WrapKey\"\nmodule_iv = true\n", None);
    let wrap_with = |mechanism: CK_MECHANISM_TYPE, iv: &mut [u8; 12], out: *mut CK_BYTE| {
        let mut params = CK_GCM_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: 12,
            ulIvBits: 96,
            pAAD: null(),
            ulAADLen: 0,
            ulTagBits: 128,
        };
        let mut mech = CK_MECHANISM {
            mechanism,
            pParameter: (&raw mut params).cast(),
            ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
        };
        let mut len = if out.is_null() { 0 } else { 8 };
        WRAP_IV.set(None);
        let call = shim.plan.count(Fn::C_WrapKey);
        // SAFETY: the fake module's function, with a mechanism and buffers of ours.
        let rv = unsafe { wrap_key(&shim, &call, CALLER, &raw mut mech, 5, 6, out, &raw mut len) }.unwrap();
        (rv, WRAP_IV.take())
    };
    let mut blob = [0u8; 8];
    let mut iv = [0u8; 12];
    let (asked, seen) = wrap_with(CKM_AES_GCM, &mut iv, null());
    assert_eq!(asked, (CKR_OK, Some(1)), "the length query");
    assert!(seen.as_ref().is_some_and(|s| s.iter().any(|b| *b != 0)), "{seen:?}");
    assert_eq!(iv, [0; 12], "a length query writes no IV");
    let (wrapped, seen) = wrap_with(CKM_AES_GCM, &mut iv, blob.as_mut_ptr());
    assert_eq!(wrapped, (CKR_OK, Some(1)));
    assert_eq!(seen.as_deref(), Some(&iv[..]), "the caller holds the IV that the module wrapped under");
    assert_ne!(iv, [0; 12]);
    let mut patterned = [0xa5; 12];
    assert_eq!(
        wrap_with(CKM_AES_GCM, &mut patterned, blob.as_mut_ptr()),
        ((CKR_MECHANISM_PARAM_INVALID, Some(1)), None)
    );
    assert_eq!(patterned, [0xa5; 12]);
    let mut other = [0xa5; 12];
    let (rv, _) = wrap_with(cryptoki_sys::CKM_AES_KEY_WRAP, &mut other, blob.as_mut_ptr());
    assert_eq!((rv, other), ((CKR_OK, None), [0xa5; 12]));

    // The same rule on `C_EncryptInit` rejects a non-zero IV and fills a zeroed `pIv` in place
    // before invoking the real module.
    let mut m_enc = module();
    m_enc.C_EncryptInit = Some(enc_init);
    let shim_enc = fake(&m_enc, "[[rule]]\nfn = \"C_EncryptInit\"\nmodule_iv = true\n", None);
    let enc_with = |iv: &mut [u8; 12]| {
        let mut params = CK_GCM_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: 12,
            ulIvBits: 96,
            pAAD: null(),
            ulAADLen: 0,
            ulTagBits: 128,
        };
        let mut mech = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: (&raw mut params).cast(),
            ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
        };
        WRAP_IV.set(None);
        let call = shim_enc.plan.count(Fn::C_EncryptInit);
        // SAFETY: test-owned mechanism and live IV buffer.
        let rv = unsafe { encrypt_init(&shim_enc, &call, CALLER, &raw mut mech, 5) }.unwrap();
        (rv, WRAP_IV.take())
    };
    let mut zero = [0u8; 12];
    let (ok, seen) = enc_with(&mut zero);
    assert_eq!(ok, (CKR_OK, Some(1)));
    assert_eq!(seen.as_deref(), Some(&zero[..]));
    assert_ne!(zero, [0; 12]);
    let mut nonzero = [0x99; 12];
    assert_eq!(enc_with(&mut nonzero), ((CKR_MECHANISM_PARAM_INVALID, Some(1)), None));
    assert_eq!(nonzero, [0x99; 12]);
}

/// `replay_output` returns what the function returned that many calls before. It does not do
/// so when no call came before, or when the earlier output does not fit the caller's buffer.
/// The shim keeps what the module really returned, never what was replayed.
#[test]
fn an_output_is_replayed_from_an_earlier_call() {
    let shim = fake(&crate::empty_table(), "[[rule]]\nfn = \"C_Sign\"\nreplay_output = 1\n", None);
    let sign = |wrote: &[u8], room: usize| {
        let (mut out, mut len) = ([0u8; 4], room as CK_ULONG);
        let (at, call) = (&raw mut len, shim.plan.count(Fn::C_Sign));
        // SAFETY: a buffer of four bytes, of which the caller offers `room`.
        let (_, fired) = unsafe {
            corrupt_output(&shim, &call, out.as_mut_ptr(), at, || {
                std::ptr::copy_nonoverlapping(wrote.as_ptr(), out.as_mut_ptr(), wrote.len());
                *at = wrote.len() as CK_ULONG;
                CKR_OK
            })
        };
        (fired, out[..usize::try_from(len).unwrap()].to_vec())
    };
    assert_eq!(sign(&[1, 2, 3], 4), (None, vec![1, 2, 3]));
    assert_eq!(sign(&[4, 5, 6], 4), (Some(1), vec![1, 2, 3]));
    assert_eq!(sign(&[7, 8], 2), (None, vec![7, 8]), "[4, 5, 6] does not fit");
    assert_eq!(sign(&[9], 4), (Some(1), vec![7, 8]));
}

/// `replace_label` finds another object (with the label `by`, of the class of the replaced
/// object) in place of each object with the label `of`, once per search. When nothing has the
/// label `by`, the call fails.
#[test]
fn a_found_object_is_replaced() {
    LABELS.set(vec![(b"shown", vec![7]), (b"other", vec![8])]);
    let shim =
        fake(&module(), "[[rule]]\nfn = \"C_FindObjects\"\nof_label = \"shown\"\nreplace_label = \"other\"\n", None);
    assert_eq!(search(&shim, &[&[5, 7]]), [[5, 8]]);
    assert_eq!(search(&shim, &[&[8], &[7]]), [[8]], "found once");
    let shim =
        fake(&module(), "[[rule]]\nfn = \"C_FindObjects\"\nof_label = \"shown\"\nreplace_label = \"none\"\n", None);
    BATCHES.set([vec![7]].into());
    let (mut out, mut n) = ([0; 3], 0);
    let call = shim.plan.count(Fn::C_FindObjects);
    // SAFETY: a search of the fake module, into buffers of ours.
    let fatal = unsafe { find_objects(&shim, &call, CALLER, out.as_mut_ptr(), 3, &raw mut n) }.unwrap_err();
    LABELS.set(Vec::new());
    assert!(fatal.0.contains("replace_label: no object labelled none"), "{}", fatal.0);
}

/// `corrupt` changes the last byte that the module returned, inside the caller's buffer. A
/// byte count above the caller's room from the module is not trusted, and nothing past the
/// buffer is touched.
#[test]
fn corruption_stays_inside_the_callers_buffer() {
    let shim = fake(&crate::empty_table(), "[[rule]]\nfn = \"C_Sign\"\ncorrupt = true\n", None);
    for (wrote, fired, buffer) in [(3, Some(1), [0, 0, 1, 0, 0, 0, 0, 0]), (8, None, [0; 8])] {
        let mut out = [0u8; 8];
        let mut len: CK_ULONG = 4;
        let at = &raw mut len;
        let call = shim.plan.count(Fn::C_Sign);
        // SAFETY: a buffer of eight bytes, of which the caller offers four.
        let (rv, rule) = unsafe {
            corrupt_output(&shim, &call, out.as_mut_ptr(), at, || {
                *at = wrote;
                CKR_OK
            })
        };
        assert_eq!((rv, rule, out), (CKR_OK, fired, buffer), "a module that wrote {wrote}");
    }
}

/// An attribute that a rule names is served as PKCS#11 serves any attribute: only the length
/// without a buffer, the bytes into a buffer that holds them, and a refusal for a buffer
/// that is too small.
#[test]
fn a_value_is_served_into_the_callers_entry() {
    let entry = |buffer: Option<&mut [u8]>| CK_ATTRIBUTE {
        type_: CKA_LABEL,
        ulValueLen: buffer.as_ref().map_or(0, |b| b.len() as CK_ULONG),
        pValue: buffer.map_or(std::ptr::null_mut(), |b| b.as_mut_ptr().cast()),
    };
    let mut length_only = entry(None);
    // SAFETY: a null buffer.
    assert_eq!(unsafe { serve(&mut length_only, b"abc") }, CKR_OK);
    assert_eq!(length_only.ulValueLen, 3);
    let mut buffer = [0u8; 4];
    let mut fits = entry(Some(&mut buffer));
    // SAFETY: a buffer of the four bytes the entry says.
    assert_eq!(unsafe { serve(&mut fits, b"abc") }, CKR_OK);
    assert_eq!((fits.ulValueLen, &buffer[..3]), (3, &b"abc"[..]));
    let mut small = [0u8; 2];
    let mut short = entry(Some(&mut small));
    // SAFETY: a buffer of the two bytes the entry says.
    assert_eq!(unsafe { serve(&mut short, b"abc") }, CKR_BUFFER_TOO_SMALL);
    assert_eq!((short.ulValueLen, small), (UNAVAILABLE, [0, 0]));
}
