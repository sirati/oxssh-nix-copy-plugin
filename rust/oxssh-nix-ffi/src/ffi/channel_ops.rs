//! Channel-level C ABI entrypoints shared by client bridge and remote helper.
#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, c_char, c_int, c_void};

use super::{
    CEvent, CEventKind, InterruptFn, PeerReadyFn, make_interrupt_check, map_result, str_slice,
    vec_into_raw, write_err,
};
use crate::channel::OxsshChannel;
use crate::error::{Error, FfiStatus};
use crate::protocol::{ObjectCodec, ObjectDeliveryMode, RichRecord};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_fd(channel: *const OxsshChannel) -> c_int {
    unsafe { channel.as_ref().map_or(-1, OxsshChannel::raw_fd) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_is_good(channel: *const OxsshChannel) -> bool {
    unsafe { channel.as_ref().is_some_and(OxsshChannel::is_good) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_mark_bad(channel: *mut OxsshChannel) {
    if let Some(c) = unsafe { channel.as_mut() } {
        c.mark_bad();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_tx_credit(channel: *const OxsshChannel) -> u64 {
    unsafe { channel.as_ref().map_or(0, OxsshChannel::tx_credit) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_consume_credit(channel: *mut OxsshChannel, bytes: u64) {
    if let Some(c) = unsafe { channel.as_mut() } {
        c.consume_credit(bytes);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_has_readable(channel: *const OxsshChannel) -> bool {
    unsafe { channel.as_ref().is_some_and(OxsshChannel::has_readable) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_stream_data(
    channel: *mut OxsshChannel,
    data: *const u8,
    len: usize,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let slice = if len == 0 {
        &[][..]
    } else if data.is_null() {
        unsafe { write_err(err_buf, err_cap, "data is null") };
        return FfiStatus::InvalidArg;
    } else {
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    unsafe { map_result(c.send_stream_data(slice, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_batch_hint(
    channel: *mut OxsshChannel,
    remaining_objects: u64,
    remaining_bytes: u64,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let rec = RichRecord::BatchHint {
        remaining_objects,
        remaining_bytes,
    };
    unsafe { map_result(c.send_record(&rec, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_obj_open(
    channel: *mut OxsshChannel,
    obj_id: u64,
    has_total_len: bool,
    total_len: u64,
    delivery_mode: u8,
    codec_kind: u8,
    zstd_frame_size: u32,
    prio: u32,
    deps: *const u64,
    deps_len: usize,
    regen: bool,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let mode = match ObjectDeliveryMode::from_tag(delivery_mode) {
        Ok(m) => m,
        Err(e) => {
            unsafe { write_err(err_buf, err_cap, &e.to_string()) };
            return e.status();
        }
    };
    let codec = match codec_kind {
        0 => ObjectCodec::Raw,
        1 => ObjectCodec::ZstdFrames {
            frame_size: zstd_frame_size,
        },
        2 => ObjectCodec::Precompressed,
        other => {
            unsafe { write_err(err_buf, err_cap, &format!("invalid codec kind {other}")) };
            return FfiStatus::InvalidArg;
        }
    };
    let deps_vec = if deps_len == 0 {
        Vec::new()
    } else if deps.is_null() {
        unsafe { write_err(err_buf, err_cap, "deps is null") };
        return FfiStatus::InvalidArg;
    } else {
        unsafe { std::slice::from_raw_parts(deps, deps_len) }.to_vec()
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let res = c.send_obj_open(
        obj_id,
        has_total_len.then_some(total_len),
        mode,
        codec,
        prio,
        deps_vec,
        regen,
        &check,
    );
    unsafe { map_result(res, err_buf, err_cap) }
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_obj_data(
    channel: *mut OxsshChannel,
    obj_id: u64,
    offset: u64,
    data: *const u8,
    len: usize,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let slice = if len == 0 {
        &[][..]
    } else if data.is_null() {
        unsafe { write_err(err_buf, err_cap, "data is null") };
        return FfiStatus::InvalidArg;
    } else {
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    unsafe {
        map_result(
            c.send_obj_data(obj_id, offset, slice, &check),
            err_buf,
            err_cap,
        )
    }
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_splice(
    channel: *mut OxsshChannel,
    obj_id: u64,
    offset: u64,
    len: u64,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let rec = RichRecord::Splice {
        obj_id,
        offset,
        len,
    };
    unsafe { map_result(c.send_record(&rec, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_obj_end(
    channel: *mut OxsshChannel,
    obj_id: u64,
    has_blake3: bool,
    blake3_32: *const u8,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let blake3 = if has_blake3 {
        if blake3_32.is_null() {
            unsafe { write_err(err_buf, err_cap, "blake3_32 is null") };
            return FfiStatus::InvalidArg;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(unsafe { std::slice::from_raw_parts(blake3_32, 32) });
        Some(h)
    } else {
        None
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let rec = RichRecord::ObjEnd { obj_id, blake3 };
    unsafe { map_result(c.send_record(&rec, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_obj_abort(
    channel: *mut OxsshChannel,
    obj_id: u64,
    reason: *const c_char,
    reason_len: usize,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let text = match unsafe { str_slice(reason, reason_len) } {
        Ok(s) => s.to_owned(),
        Err(e) => {
            unsafe { write_err(err_buf, err_cap, &e.to_string()) };
            return e.status();
        }
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let rec = RichRecord::ObjAbort {
        obj_id,
        reason: text,
    };
    unsafe { map_result(c.send_record(&rec, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_credit(
    channel: *mut OxsshChannel,
    add_bytes: u64,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let rec = RichRecord::Credit { add_bytes };
    unsafe { map_result(c.send_record(&rec, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn oxssh_ffi_chan_send_commit(
    channel: *mut OxsshChannel,
    obj_id: u64,
    ok: bool,
    msg: *const c_char,
    msg_len: usize,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let text = match unsafe { str_slice(msg, msg_len) } {
        Ok(s) => s.to_owned(),
        Err(e) => {
            unsafe { write_err(err_buf, err_cap, &e.to_string()) };
            return e.status();
        }
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let rec = RichRecord::Commit {
        obj_id,
        ok,
        message: text,
    };
    unsafe { map_result(c.send_record(&rec, &check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_drain_controls(
    channel: *mut OxsshChannel,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    unsafe { map_result(c.drain_controls(&check), err_buf, err_cap) }
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn oxssh_ffi_chan_wait_for_credit(
    channel: *mut OxsshChannel,
    needed_bytes: u64,
    peer_stdout_fd: c_int,
    peer_cb: PeerReadyFn,
    peer_ctx: *mut c_void,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    let Some(c) = (unsafe { channel.as_mut() }) else {
        unsafe { write_err(err_buf, err_cap, "channel is null") };
        return FfiStatus::InvalidArg;
    };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let peer = if peer_stdout_fd >= 0 {
        Some(peer_stdout_fd)
    } else {
        None
    };
    let res = c.wait_for_credit(
        needed_bytes,
        peer,
        || {
            if let Some(cb) = peer_cb {
                let mut cb_err = [0 as c_char; 512];
                let rc = unsafe { cb(peer_ctx, cb_err.as_mut_ptr(), cb_err.len()) };
                if rc != 0 {
                    if let Some(last) = cb_err.last_mut() {
                        *last = 0;
                    }
                    let msg = unsafe { CStr::from_ptr(cb_err.as_ptr()) }
                        .to_string_lossy()
                        .into_owned();
                    return Err(Error::Io(if msg.is_empty() {
                        "peer callback failed".into()
                    } else {
                        msg
                    }));
                }
            }
            Ok(())
        },
        &check,
    );
    unsafe { map_result(res, err_buf, err_cap) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxssh_ffi_chan_recv_event(
    channel: *mut OxsshChannel,
    block: bool,
    out_event: *mut CEvent,
    interrupt_fn: InterruptFn,
    interrupt_ctx: *mut c_void,
    err_buf: *mut c_char,
    err_cap: usize,
) -> FfiStatus {
    if !out_event.is_null() {
        // SAFETY: `out_event` is non-null and writable.
        unsafe { *out_event = CEvent::empty() };
    }
    if channel.is_null() || out_event.is_null() {
        unsafe { write_err(err_buf, err_cap, "null argument to recv_event") };
        return FfiStatus::InvalidArg;
    }
    let c = unsafe { &mut *channel };
    let check = make_interrupt_check(interrupt_fn, interrupt_ctx);
    let mut ev = CEvent::empty();

    match c.recv_event(block, &check) {
        Ok(None) => {
            unsafe { *out_event = ev };
            FfiStatus::WouldBlock
        }
        Ok(Some(rec)) => {
            match rec {
                RichRecord::ObjIncoming {
                    obj_id,
                    total_len,
                    mode,
                    prio,
                    ..
                } => {
                    ev.kind = CEventKind::ObjIncoming;
                    ev.obj_id = obj_id;
                    ev.has_total_len = total_len.is_some();
                    ev.total_len = total_len.unwrap_or(0);
                    ev.delivery_mode = mode as u8;
                    ev.prio = prio;
                }
                RichRecord::ObjData {
                    obj_id,
                    offset,
                    bytes,
                } => {
                    ev.kind = CEventKind::ObjData;
                    ev.obj_id = obj_id;
                    ev.offset = offset;
                    let (p, n) = vec_into_raw(bytes);
                    ev.data = p;
                    ev.data_len = n;
                }
                RichRecord::ObjComplete {
                    obj_id,
                    blake3,
                    total_len,
                } => {
                    ev.kind = CEventKind::ObjComplete;
                    ev.obj_id = obj_id;
                    ev.blake3 = blake3;
                    ev.total_len = total_len;
                    ev.has_total_len = true;
                }
                RichRecord::ObjAbort { obj_id, reason } => {
                    ev.kind = CEventKind::ObjAbort;
                    ev.obj_id = obj_id;
                    let (p, n) = vec_into_raw(reason.into_bytes());
                    ev.data = p;
                    ev.data_len = n;
                }
                RichRecord::ObjCommitted {
                    obj_id,
                    ok,
                    message,
                } => {
                    ev.kind = CEventKind::ObjCommitted;
                    ev.obj_id = obj_id;
                    ev.ok = ok;
                    let (p, n) = vec_into_raw(message.into_bytes());
                    ev.data = p;
                    ev.data_len = n;
                }
                RichRecord::Commit {
                    obj_id,
                    ok,
                    message,
                } => {
                    ev.kind = CEventKind::Commit;
                    ev.obj_id = obj_id;
                    ev.ok = ok;
                    let (p, n) = vec_into_raw(message.into_bytes());
                    ev.data = p;
                    ev.data_len = n;
                }
                RichRecord::Decline { reason } => {
                    ev.kind = CEventKind::Decline;
                    let (p, n) = vec_into_raw(reason.into_bytes());
                    ev.data = p;
                    ev.data_len = n;
                }
                other => {
                    unsafe {
                        *out_event = ev;
                        write_err(
                            err_buf,
                            err_cap,
                            &format!("unexpected OxAppTransport record: {other:?}"),
                        );
                    }
                    return FfiStatus::Protocol;
                }
            }
            unsafe { *out_event = ev };
            FfiStatus::Ok
        }
        Err(err) => {
            unsafe {
                *out_event = ev;
                write_err(err_buf, err_cap, &err.to_string());
            }
            err.status()
        }
    }
}
