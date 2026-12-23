#![forbid(unsafe_code)]

use super::*;
use crate::error::{Error, Result};

struct Cursor<'a> {
    src: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.src.len() < n {
            return Err(Error::Protocol(format!(
                "truncated OxAppTransport frame: need {n} bytes, have {}",
                self.src.len()
            )));
        }
        let (head, tail) = self.src.split_at(n);
        self.src = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn boolean(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(Error::Protocol(format!("invalid bool tag {tag}"))),
        }
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn opt_u64(&mut self) -> Result<Option<u64>> {
        if self.boolean()? {
            Ok(Some(self.u64()?))
        } else {
            Ok(None)
        }
    }

    fn hash32(&mut self) -> Result<[u8; 32]> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        if len > MAX_STRING_BYTES {
            return Err(Error::Protocol(format!(
                "string length {len} exceeds maximum {MAX_STRING_BYTES}"
            )));
        }
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|e| Error::Protocol(format!("invalid UTF-8: {e}")))
    }

    fn deps(&mut self, obj_id: u64) -> Result<Vec<u64>> {
        let count = self.u32()? as usize;
        if count > MAX_OBJECT_DEPS {
            return Err(Error::Protocol(format!(
                "dependency count {count} exceeds maximum {MAX_OBJECT_DEPS}"
            )));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let dep = self.u64()?;
            if dep >= obj_id {
                return Err(Error::Protocol(format!(
                    "DAG cycle: dep {dep} >= obj_id {obj_id}"
                )));
            }
            out.push(dep);
        }
        Ok(out)
    }
}

pub fn decode_frame_body(body: &[u8]) -> Result<RichFrame> {
    if body.len() > MAX_RICH_RECORD_BYTES {
        return Err(Error::Protocol(format!(
            "record body {} exceeds maximum {MAX_RICH_RECORD_BYTES}",
            body.len()
        )));
    }
    if body.len() < RICH_FRAME_HEADER_BYTES {
        return Err(Error::Protocol(format!(
            "record body too short ({} bytes)",
            body.len()
        )));
    }

    let mut cur = Cursor::new(body);
    let version = cur.u8()?;
    if version != APP_TRANSPORT_VERSION {
        return Err(Error::Protocol(format!(
            "unsupported OxAppTransport version {version}"
        )));
    }
    let tag = cur.u8()?;
    let flags = cur.u16()?;
    let seq = cur.u64()?;

    let record = match tag {
        TAG_STREAM_DATA => RichRecord::StreamData {
            bytes: cur.bytes()?,
        },
        TAG_OBJ_OPEN => {
            let obj_id = cur.u64()?;
            let total_len = cur.opt_u64()?;
            let mode = ObjectDeliveryMode::from_tag(cur.u8()?)?;
            let codec = match cur.u8()? {
                0 => ObjectCodec::Raw,
                1 => {
                    let frame_size = cur.u32()?;
                    if frame_size == 0 || frame_size > MAX_ZSTD_FRAME_SIZE {
                        return Err(Error::Protocol(format!(
                            "invalid ZstdFrames frame_size {frame_size}"
                        )));
                    }
                    ObjectCodec::ZstdFrames { frame_size }
                }
                2 => ObjectCodec::Precompressed,
                other => {
                    return Err(Error::Protocol(format!("invalid ObjectCodec tag {other}")));
                }
            };
            let prio = cur.u32()?;
            let deps = cur.deps(obj_id)?;
            let regen = cur.boolean()?;
            RichRecord::ObjOpen {
                obj_id,
                total_len,
                mode,
                codec,
                prio,
                deps,
                regen,
            }
        }
        TAG_OBJ_DATA => {
            let obj_id = cur.u64()?;
            let offset = cur.u64()?;
            let bytes = cur.bytes()?;
            if offset.checked_add(bytes.len() as u64).is_none() {
                return Err(Error::Protocol("ObjData offset + len overflows u64".into()));
            }
            RichRecord::ObjData {
                obj_id,
                offset,
                bytes,
            }
        }
        TAG_SPLICE => {
            let obj_id = cur.u64()?;
            let offset = cur.u64()?;
            let len = cur.u64()?;
            if offset.checked_add(len).is_none() {
                return Err(Error::Protocol("Splice offset + len overflows u64".into()));
            }
            RichRecord::Splice {
                obj_id,
                offset,
                len,
            }
        }
        TAG_BATCH_HINT => RichRecord::BatchHint {
            remaining_objects: cur.u64()?,
            remaining_bytes: cur.u64()?,
        },
        TAG_OBJ_END => {
            let obj_id = cur.u64()?;
            let blake3 = if cur.boolean()? {
                Some(cur.hash32()?)
            } else {
                None
            };
            RichRecord::ObjEnd { obj_id, blake3 }
        }
        TAG_OBJ_ABORT => RichRecord::ObjAbort {
            obj_id: cur.u64()?,
            reason: cur.string()?,
        },
        TAG_ACCEPT => {
            let acc_ver = cur.u8()?;
            if acc_ver != APP_TRANSPORT_VERSION {
                return Err(Error::Protocol(format!(
                    "unsupported ACCEPT version {acc_ver}"
                )));
            }
            let count = cur.u32()? as usize;
            if count > MAX_ACCEPT_FEATURES {
                return Err(Error::Protocol(format!(
                    "ACCEPT feature count {count} exceeds maximum {MAX_ACCEPT_FEATURES}"
                )));
            }
            let mut features = Vec::with_capacity(count);
            for _ in 0..count {
                features.push(cur.string()?);
            }
            RichRecord::Accept {
                version: acc_ver,
                features,
                max_tx_ram: cur.u64()?,
                max_rx_ram: cur.u64()?,
                path_count: cur.u16()?,
            }
        }
        TAG_DECLINE => RichRecord::Decline {
            reason: cur.string()?,
        },
        TAG_CREDIT => RichRecord::Credit {
            add_bytes: cur.u64()?,
        },
        TAG_REFILL => {
            let obj_id = cur.u64()?;
            let offset = cur.u64()?;
            let len = cur.u64()?;
            if offset.checked_add(len).is_none() {
                return Err(Error::Protocol("Refill offset + len overflows u64".into()));
            }
            RichRecord::Refill {
                obj_id,
                offset,
                len,
            }
        }
        TAG_OBJ_COMMITTED => RichRecord::ObjCommitted {
            obj_id: cur.u64()?,
            ok: cur.boolean()?,
            message: cur.string()?,
        },
        TAG_STATS => RichRecord::Stats {
            tx_bytes: cur.u64()?,
            rx_bytes: cur.u64()?,
            srtt_ms: cur.u32()?,
            loss_ppm: cur.u32()?,
            inflight_bytes: cur.u64()?,
        },
        TAG_OBJ_INCOMING => {
            let obj_id = cur.u64()?;
            let total_len = cur.opt_u64()?;
            let mode = ObjectDeliveryMode::from_tag(cur.u8()?)?;
            let prio = cur.u32()?;
            let deps = cur.deps(obj_id)?;
            RichRecord::ObjIncoming {
                obj_id,
                total_len,
                mode,
                prio,
                deps,
            }
        }
        TAG_OBJ_COMPLETE => RichRecord::ObjComplete {
            obj_id: cur.u64()?,
            blake3: cur.hash32()?,
            total_len: cur.u64()?,
        },
        TAG_COMMIT => RichRecord::Commit {
            obj_id: cur.u64()?,
            ok: cur.boolean()?,
            message: cur.string()?,
        },
        other => {
            return Err(Error::Protocol(format!(
                "unknown OxAppTransport record type 0x{other:02x}"
            )));
        }
    };

    if !cur.src.is_empty() {
        return Err(Error::Protocol(format!(
            "unexpected {} trailing bytes in OxAppTransport frame",
            cur.src.len()
        )));
    }

    Ok(RichFrame {
        version,
        flags,
        seq,
        record,
    })
}
