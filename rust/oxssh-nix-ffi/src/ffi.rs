//! Thin C ABI shims matching `include/oxssh_nix_ffi.h`.
#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;

use crate::bridge::OxsshClientBridge;
use crate::channel::OxsshChannel;
use crate::error::{Error, FfiStatus, Result};
use crate::probe;
use crate::sys;

mod channel_ops;
pub use channel_ops::*;

pub type InterruptFn = Option<unsafe extern "C" fn(*mut c_void) -> bool>;
pub type PeerReadyFn = Option<unsafe extern "C" fn(*mut c_void, *mut c_char, usize) -> c_int>;

#[repr(C)]
pub struct CProbeResult {
    pub supported: bool,
    pub version: u8,
    pub has_splice: bool,
    pub has_objects: bool,
    pub has_fdpass: bool,
    pub program_path: *mut c_char,
}

impl CProbeResult {
    pub(crate) const fn empty() -> Self {
        Self {
            supported: false,
            version: 0,
            has_splice: false,
            has_objects: false,
            has_fdpass: false,
            program_path: ptr::null_mut(),
        }
    }
}

#[repr(C)]
pub struct CAcceptInfo {
    pub version: u8,
    pub has_splice: bool,
    pub has_objects: bool,
    pub has_fdpass: bool,
    pub max_tx_ram: u64,
    pub max_rx_ram: u64,
    pub path_count: u16,
    pub initial_credit: u64,
}

impl CAcceptInfo {
    pub(crate) const fn empty() -> Self {
        Self {
            version: 0,
            has_splice: false,
            has_objects: false,
            has_fdpass: false,
            max_tx_ram: 0,
            max_rx_ram: 0,
            path_count: 0,
            initial_credit: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CEventKind {
    None = 0,
    ObjIncoming = 1,
    ObjData = 2,
    ObjComplete = 3,
    ObjAbort = 4,
    ObjCommitted = 5,
    Decline = 6,
    Commit = 7,
}

#[repr(C)]
pub struct CEvent {
    pub kind: CEventKind,
    pub obj_id: u64,
    pub offset: u64,
    pub has_total_len: bool,
    pub total_len: u64,
    pub delivery_mode: u8,
    pub prio: u32,
    pub ok: bool,
    pub blake3: [u8; 32],
    pub data: *mut u8,
    pub data_len: usize,
}

impl CEvent {
    pub(crate) const fn empty() -> Self {
        Self {
            kind: CEventKind::None,
            obj_id: 0,
            offset: 0,
            has_total_len: false,
            total_len: 0,
            delivery_mode: 0,
            prio: 0,
            ok: false,
            blake3: [0u8; 32],
            data: ptr::null_mut(),
            data_len: 0,
        }
    }
}

pub(crate) unsafe fn write_err(err_buf: *mut c_char, err_cap: usize, msg: &str) {
    if err_buf.is_null() || err_cap == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let mut take = bytes.len().min(err_cap - 1);
    while take > 0 && !msg.is_char_boundary(take) {
        take -= 1;
    }
    // SAFETY: Caller guarantees `err_buf` is valid for `err_cap` writable bytes.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), err_buf, take);
        *err_buf.add(take) = 0;
    }
}

pub(crate) unsafe fn map_result(
    res: Result<()>,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    match res {
        Ok(()) => FfiStatus::Ok,
        Err(err) => {
            // SAFETY: Forwarded from FFI caller's error buffer.
            unsafe { write_err(err_buf, err_cap, &err.to_string()) };
            err.status()
        }
    }
}

pub(crate) fn make_interrupt_check(
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
) -> impl Fn() -> bool {
    move || {
        if let Some(f) = interrupt_fn {
            // SAFETY: Caller guarantees `interrupt_fn` and `interrupt_ctx` are valid for the call duration.
            unsafe { f(interrupt_ctx) }
        } else {
            false
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn oxssh_ffi_env_disabled() -> bool {
    probe::is_env_disabled()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_resolve_ssh_program(
    explicit_program: *const c_char,
    out_result: *mut CProbeResult,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    if out_result.is_null() {
        // SAFETY: Validated non-null inside `write_err`.
        unsafe { write_err(err_buf, err_cap, "out_result is null") };
        return FfiStatus::InvalidArg;
    }
    // SAFETY: `out_result` is non-null and writable.
    unsafe { *out_result = CProbeResult::empty() };
    let explicit = if explicit_program.is_null() {
        None
    } else {
        // SAFETY: Caller passes a valid NUL-terminated C string.
        match unsafe { CStr::from_ptr(explicit_program) }.to_str() {
            Ok(s) => Some(s),
            Err(e) => {
                // SAFETY: Validated non-null inside `write_err`.
                unsafe { write_err(err_buf, err_cap, &format!("invalid UTF-8 ssh_program: {e}")) };
                return FfiStatus::InvalidArg;
            }
        }
    };
    let resolved = probe::resolve_ssh_program(explicit);
    let path_str = resolved.program_path.to_string_lossy();
    let c_path = match CString::new(path_str.as_ref()) {
        Ok(c) => c.into_raw(),
        Err(e) => {
            // SAFETY: Validated non-null inside `write_err`.
            unsafe { write_err(err_buf, err_cap, &format!("NUL byte in ssh path: {e}")) };
            return FfiStatus::InvalidArg;
        }
    };
    // SAFETY: `out_result` is non-null and writable.
    unsafe {
        *out_result = CProbeResult {
            supported: resolved.capability.supported,
            version: resolved.capability.version,
            has_splice: resolved.capability.has_feature("splice"),
            has_objects: resolved.capability.has_feature("objects"),
            has_fdpass: resolved.capability.has_feature("fdpass"),
            program_path: c_path,
        };
    }
    FfiStatus::Ok
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_probe_free(result: *mut CProbeResult) {
    if result.is_null() {
        return;
    }
    // SAFETY: `program_path` was allocated by `CString::into_raw` in `oxssh_ffi_resolve_ssh_program`.
    unsafe {
        let ptr = (*result).program_path;
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
            (*result).program_path = ptr::null_mut();
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_handshake(
    rich_fd: c_int,
    stdout_fd: c_int,
    require_rich: bool,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    out_bridge: *mut *mut OxsshClientBridge,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let owned_rich = sys::take_raw_fd(rich_fd);
    if out_bridge.is_null() {
        // SAFETY: Validated inside `write_err`.
        unsafe { write_err(err_buf, err_cap, "out_bridge is null") };
        return FfiStatus::InvalidArg;
    }
    // SAFETY: `out_bridge` is non-null.
    unsafe { *out_bridge = ptr::null_mut() };

    let owned_rich = match owned_rich {
        Ok(fd) => fd,
        Err(err) => {
            // SAFETY: Validated inside `write_err`.
            unsafe { write_err(err_buf, err_cap, &err.to_string()) };
            return err.status();
        }
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let stdout = if stdout_fd >= 0 {
        Some(stdout_fd)
    } else {
        None
    };

    match OxsshClientBridge::handshake(owned_rich, stdout, require_rich, &check) {
        Ok(bridge) => {
            // SAFETY: `out_bridge` is non-null.
            unsafe { *out_bridge = Box::into_raw(Box::new(bridge)) };
            FfiStatus::Ok
        }
        Err(err) => {
            // SAFETY: Validated inside `write_err`.
            unsafe { write_err(err_buf, err_cap, &err.to_string()) };
            err.status()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_pipe_write_fd(bridge: *const OxsshClientBridge) -> c_int {
    // SAFETY: Caller passes a valid `OxsshClientBridge` pointer or null.
    unsafe { bridge.as_ref().map_or(-1, OxsshClientBridge::pipe_write_fd) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_rich_fd(bridge: *const OxsshClientBridge) -> c_int {
    // SAFETY: Caller passes a valid `OxsshClientBridge` pointer or null.
    unsafe { bridge.as_ref().map_or(-1, OxsshClientBridge::rich_fd) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_is_healthy(bridge: *const OxsshClientBridge) -> bool {
    // SAFETY: Caller passes a valid `OxsshClientBridge` pointer or null.
    unsafe { bridge.as_ref().is_some_and(OxsshClientBridge::is_healthy) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_accept_info(
    bridge: *const OxsshClientBridge,
    out_info: *mut CAcceptInfo,
) {
    if out_info.is_null() {
        return;
    }
    // SAFETY: `out_info` is non-null and writable.
    unsafe { *out_info = CAcceptInfo::empty() };
    if bridge.is_null() {
        return;
    }
    // SAFETY: Both pointers are non-null and valid.
    unsafe {
        let info = (*bridge).accept_info();
        *out_info = CAcceptInfo {
            version: info.version,
            has_splice: info.has_feature("splice"),
            has_objects: info.has_feature("objects"),
            has_fdpass: info.has_feature("fdpass"),
            max_tx_ram: info.max_tx_ram,
            max_rx_ram: info.max_rx_ram,
            path_count: info.path_count,
            initial_credit: info.initial_credit,
        };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_next_object_id(bridge: *mut OxsshClientBridge) -> u64 {
    // SAFETY: Caller passes a valid `OxsshClientBridge` pointer or null.
    unsafe { bridge.as_ref().map_or(0, OxsshClientBridge::next_object_id) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_acquire(
    bridge: *mut OxsshClientBridge,
    out_channel: *mut *mut OxsshChannel,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    if !out_channel.is_null() {
        // SAFETY: `out_channel` is non-null.
        unsafe { *out_channel = ptr::null_mut() };
    }
    if bridge.is_null() || out_channel.is_null() {
        // SAFETY: Validated inside `write_err`.
        unsafe { write_err(err_buf, err_cap, "null argument to acquire") };
        return FfiStatus::InvalidArg;
    }
    // SAFETY: Caller owns mutable access to `bridge`.
    let res = unsafe { (*bridge).acquire() };
    match res {
        Ok(chan) => {
            // SAFETY: `out_channel` is non-null.
            unsafe { *out_channel = chan as *mut OxsshChannel };
            FfiStatus::Ok
        }
        Err(err) => {
            // SAFETY: Validated inside `write_err`.
            unsafe {
                *out_channel = ptr::null_mut();
                write_err(err_buf, err_cap, &err.to_string());
            }
            err.status()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_release(
    bridge: *mut OxsshClientBridge,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(b) = (unsafe { bridge.as_mut() }) else {
        // SAFETY: Validated inside `write_err`.
        unsafe { write_err(err_buf, err_cap, "bridge is null") };
        return FfiStatus::InvalidArg;
    };
    // SAFETY: Validated inside `map_result`.
    unsafe { map_result(b.release(), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_close_write(bridge: *mut OxsshClientBridge) {
    if let Some(b) = unsafe { bridge.as_mut() } {
        b.close_write();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_mark_bad(bridge: *mut OxsshClientBridge) {
    if let Some(b) = unsafe { bridge.as_mut() } {
        b.mark_bad();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_client_destroy(bridge: *mut OxsshClientBridge) {
    if !bridge.is_null() {
        // SAFETY: `bridge` was allocated via `Box::into_raw` in `oxssh_ffi_client_handshake`.
        unsafe { drop(Box::from_raw(bridge)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_daemon_attach(
    out_channel: *mut *mut OxsshChannel,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    if out_channel.is_null() {
        // SAFETY: Validated inside `write_err`.
        unsafe { write_err(err_buf, err_cap, "out_channel is null") };
        return FfiStatus::InvalidArg;
    }
    // SAFETY: `out_channel` is non-null.
    unsafe { *out_channel = ptr::null_mut() };
    match OxsshChannel::attach_daemon_from_env() {
        Ok(chan) => {
            // SAFETY: `out_channel` is non-null.
            unsafe { *out_channel = Box::into_raw(Box::new(chan)) };
            FfiStatus::Ok
        }
        Err(err) => {
            // SAFETY: Validated inside `write_err`.
            unsafe { write_err(err_buf, err_cap, &err.to_string()) };
            err.status()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_daemon_destroy(channel: *mut OxsshChannel) {
    if !channel.is_null() {
        // SAFETY: `channel` was allocated via `Box::into_raw` in `oxssh_ffi_daemon_attach`.
        unsafe { drop(Box::from_raw(channel)) };
    }
}

pub(crate) fn vec_into_raw(v: Vec<u8>) -> (*mut u8, usize) {
    if v.is_empty() {
        return (ptr::null_mut(), 0);
    }
    let boxed: Box<[u8]> = v.into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed).cast::<u8>();
    (ptr, len)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_event_free(event: *mut CEvent) {
    if event.is_null() {
        return;
    }
    // SAFETY: `data` was allocated via `Box<[u8]>` in `vec_into_raw` with exact length `len`.
    unsafe {
        let ptr = (*event).data;
        let len = (*event).data_len;
        if !ptr.is_null() && len > 0 {
            let slice = ptr::slice_from_raw_parts_mut(ptr, len);
            drop(Box::from_raw(slice));
        }
        (*event).data = ptr::null_mut();
        (*event).data_len = 0;
        (*event).kind = CEventKind::None;
    }
}

pub(crate) unsafe fn str_slice<'a>(ptr: *const c_char, len: usize) -> Result<&'a str> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(Error::InvalidArg(
            "null string pointer with non-zero len".into(),
        ));
    }
    // SAFETY: Caller guarantees `ptr` points to `len` readable bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|e| Error::InvalidArg(format!("invalid UTF-8: {e}")))
}
