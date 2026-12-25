#![forbid(unsafe_code)]

use super::*;
use crate::error::{Error, Result};

fn put_u8(dst: &mut Vec<u8>, v: u8) {
    dst.push(v);
}

fn put_u16(dst: &mut Vec<u8>, v: u16) {
    dst.extend_from_slice(&v.to_be_bytes());
}

fn put_u32(dst: &mut Vec<u8>, v: u32) {
    dst.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(dst: &mut Vec<u8>, v: u64) {
    dst.extend_from_slice(&v.to_be_bytes());
}

fn put_opt_u64(dst: &mut Vec<u8>, v: Option<u64>) {
    match v {
        None => put_u8(dst, 0),
        Some(n) => {
            put_u8(dst, 1);
            put_u64(dst, n);
        }
    }
}

fn put_bytes(dst: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| Error::Protocol("OxAppTransport bytes field exceeds u32".into()))?;
    put_u32(dst, len);
    dst.extend_from_slice(data);
    Ok(())
}

fn put_string(dst: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.len() > MAX_STRING_BYTES {
        return Err(Error::Protocol(format!(
            "string length {} exceeds maximum {MAX_STRING_BYTES}",
            s.len()
        )));
    }
    put_u32(dst, s.len() as u32);
    dst.extend_from_slice(s.as_bytes());
    Ok(())
}

fn record_tag(record: &RichRecord) -> u8 {
    match record {
        RichRecord::StreamData { .. } => TAG_STREAM_DATA,
        RichRecord::ObjOpen { .. } => TAG_OBJ_OPEN,
        RichRecord::ObjData { .. } => TAG_OBJ_DATA,
        RichRecord::Splice { .. } => TAG_SPLICE,
        RichRecord::BatchHint { .. } => TAG_BATCH_HINT,
        RichRecord::ObjEnd { .. } => TAG_OBJ_END,
        RichRecord::ObjAbort { .. } => TAG_OBJ_ABORT,
        RichRecord::Accept { .. } => TAG_ACCEPT,
        RichRecord::Decline { .. } => TAG_DECLINE,
        RichRecord::Credit { .. } => TAG_CREDIT,
        RichRecord::Refill { .. } => TAG_REFILL,
        RichRecord::ObjCommitted { .. } => TAG_OBJ_COMMITTED,
        RichRecord::Stats { .. } => TAG_STATS,
        RichRecord::ObjIncoming { .. } => TAG_OBJ_INCOMING,
        RichRecord::ObjComplete { .. } => TAG_OBJ_COMPLETE,
        RichRecord::Commit { .. } => TAG_COMMIT,
    }
}

pub fn encode_frame_into(
    seq: u64,
    flags: u16,
    record: &RichRecord,
    dst: &mut Vec<u8>,
) -> Result<()> {
    let start = dst.len();
    let res = encode_frame_inner(seq, flags, record, dst, start);
    if res.is_err() {
        dst.truncate(start);
    }
    res
}

fn encode_frame_inner(
    seq: u64,
    flags: u16,
    record: &RichRecord,
    dst: &mut Vec<u8>,
    start: usize,
) -> Result<()> {
    dst.extend_from_slice(&[0u8; RICH_FRAME_PREFIX_BYTES]);
    put_u8(dst, APP_TRANSPORT_VERSION);
    put_u8(dst, record_tag(record));
    put_u16(dst, flags);
    put_u64(dst, seq);

    match record {
        RichRecord::StreamData { bytes } => put_bytes(dst, bytes)?,
        RichRecord::ObjOpen {
            obj_id,
            total_len,
            mode,
            codec,
            prio,
            deps,
            regen,
        } => {
            validate_deps(*obj_id, deps)?;
            put_u64(dst, *obj_id);
            put_opt_u64(dst, *total_len);
            put_u8(dst, *mode as u8);
            match *codec {
                ObjectCodec::Raw => put_u8(dst, 0),
                ObjectCodec::ZstdFrames { frame_size } => {
                    if frame_size == 0 || frame_size > MAX_ZSTD_FRAME_SIZE {
                        return Err(Error::Protocol(format!(
                            "ZstdFrames frame_size {frame_size} out of range"
                        )));
                    }
                    put_u8(dst, 1);
                    put_u32(dst, frame_size);
                }
                ObjectCodec::Precompressed => put_u8(dst, 2),
            }
            put_u32(dst, *prio);
            put_u32(dst, deps.len() as u32);
            for &dep in deps {
                put_u64(dst, dep);
            }
            put_u8(dst, u8::from(*regen));
        }
        RichRecord::ObjData {
            obj_id,
            offset,
            bytes,
        } => {
            if offset.checked_add(bytes.len() as u64).is_none() {
                return Err(Error::Protocol("ObjData offset + len overflows u64".into()));
            }
            put_u64(dst, *obj_id);
            put_u64(dst, *offset);
            put_bytes(dst, bytes)?;
        }
        RichRecord::Splice {
            obj_id,
            offset,
            len,
        }
        | RichRecord::Refill {
            obj_id,
            offset,
            len,
        } => {
            if offset.checked_add(*len).is_none() {
                return Err(Error::Protocol("offset + len overflows u64".into()));
            }
            put_u64(dst, *obj_id);
            put_u64(dst, *offset);
            put_u64(dst, *len);
        }
        RichRecord::BatchHint {
            remaining_objects,
            remaining_bytes,
        } => {
            put_u64(dst, *remaining_objects);
            put_u64(dst, *remaining_bytes);
        }
        RichRecord::ObjEnd { obj_id, blake3 } => {
            put_u64(dst, *obj_id);
            match blake3 {
                None => put_u8(dst, 0),
                Some(digest) => {
                    put_u8(dst, 1);
                    dst.extend_from_slice(digest);
                }
            }
        }
        RichRecord::ObjAbort { obj_id, reason } => {
            put_u64(dst, *obj_id);
            put_string(dst, reason)?;
        }
        RichRecord::Accept {
            version,
            features,
            max_tx_ram,
            max_rx_ram,
            path_count,
        } => {
            if features.len() > MAX_ACCEPT_FEATURES {
                return Err(Error::Protocol("too many ACCEPT features".into()));
            }
            put_u8(dst, *version);
            put_u32(dst, features.len() as u32);
            for f in features {
                put_string(dst, f)?;
            }
            put_u64(dst, *max_tx_ram);
            put_u64(dst, *max_rx_ram);
            put_u16(dst, *path_count);
        }
        RichRecord::Decline { reason } => put_string(dst, reason)?,
        RichRecord::Credit { add_bytes } => put_u64(dst, *add_bytes),
        RichRecord::ObjCommitted {
            obj_id,
            ok,
            message,
        }
        | RichRecord::Commit {
            obj_id,
            ok,
            message,
        } => {
            put_u64(dst, *obj_id);
            put_u8(dst, u8::from(*ok));
            put_string(dst, message)?;
        }
        RichRecord::Stats {
            tx_bytes,
            rx_bytes,
            srtt_ms,
            loss_ppm,
            inflight_bytes,
        } => {
            put_u64(dst, *tx_bytes);
            put_u64(dst, *rx_bytes);
            put_u32(dst, *srtt_ms);
            put_u32(dst, *loss_ppm);
            put_u64(dst, *inflight_bytes);
        }
        RichRecord::ObjIncoming {
            obj_id,
            total_len,
            mode,
            prio,
            deps,
        } => {
            validate_deps(*obj_id, deps)?;
            put_u64(dst, *obj_id);
            put_opt_u64(dst, *total_len);
            put_u8(dst, *mode as u8);
            put_u32(dst, *prio);
            put_u32(dst, deps.len() as u32);
            for &dep in deps {
                put_u64(dst, dep);
            }
        }
        RichRecord::ObjComplete {
            obj_id,
            blake3,
            total_len,
        } => {
            put_u64(dst, *obj_id);
            dst.extend_from_slice(blake3);
            put_u64(dst, *total_len);
        }
    }

    let body_len = dst.len() - start - RICH_FRAME_PREFIX_BYTES;
    if body_len > MAX_RICH_RECORD_BYTES {
        dst.truncate(start);
        return Err(Error::Protocol(format!(
            "record body length {body_len} exceeds maximum {MAX_RICH_RECORD_BYTES}"
        )));
    }
    dst[start..start + 4].copy_from_slice(&(body_len as u32).to_be_bytes());
    Ok(())
}

pub fn encode_frame(seq: u64, flags: u16, record: &RichRecord) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    encode_frame_into(seq, flags, record, &mut out)?;
    Ok(out)
}
