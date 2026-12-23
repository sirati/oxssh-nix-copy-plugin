#![forbid(unsafe_code)]

//! Binary wire framing and records for `OxAppTransport v1`, byte-for-byte
//! compatible with `oxssh-rich/src/protocol.rs`.

use crate::error::{Error, Result};

pub const APP_TRANSPORT_VERSION: u8 = 1;
pub const MAX_RICH_RECORD_BYTES: usize = 256 * 1024;
pub const RICH_FRAME_PREFIX_BYTES: usize = 4;
pub const RICH_FRAME_HEADER_BYTES: usize = 12;
pub const MAX_RICH_PAYLOAD_BYTES: usize = MAX_RICH_RECORD_BYTES - RICH_FRAME_HEADER_BYTES;
pub const MAX_STREAM_DATA_BYTES: usize = MAX_RICH_PAYLOAD_BYTES - 4;
pub const MAX_OBJ_DATA_BYTES: usize = MAX_RICH_PAYLOAD_BYTES - 20;
pub const MAX_OBJECT_DEPS: usize = 1024;
pub const MAX_ACCEPT_FEATURES: usize = 64;
pub const MAX_STRING_BYTES: usize = 4096;
pub const MAX_ZSTD_FRAME_SIZE: u32 = 16 * 1024 * 1024;

pub const RICH_ENV_SOCK: &str = "OXSSH_APP_TRANSPORT_SOCK";
pub const RICH_ENV_FD: &str = "OXSSH_RICH_FD";
pub const RICH_ENV_DISABLE: &str = "OXSSH_RICH";

pub(crate) const TAG_STREAM_DATA: u8 = 0x01;
pub(crate) const TAG_OBJ_OPEN: u8 = 0x02;
pub(crate) const TAG_OBJ_DATA: u8 = 0x03;
pub(crate) const TAG_SPLICE: u8 = 0x04;
pub(crate) const TAG_BATCH_HINT: u8 = 0x05;
pub(crate) const TAG_OBJ_END: u8 = 0x06;
pub(crate) const TAG_OBJ_ABORT: u8 = 0x07;

pub(crate) const TAG_ACCEPT: u8 = 0x10;
pub(crate) const TAG_DECLINE: u8 = 0x11;
pub(crate) const TAG_CREDIT: u8 = 0x12;
pub(crate) const TAG_REFILL: u8 = 0x13;
pub(crate) const TAG_OBJ_COMMITTED: u8 = 0x14;
pub(crate) const TAG_STATS: u8 = 0x15;

pub(crate) const TAG_OBJ_INCOMING: u8 = 0x20;
pub(crate) const TAG_OBJ_COMPLETE: u8 = 0x21;
pub(crate) const TAG_COMMIT: u8 = 0x22;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectDeliveryMode {
    Splice = 0,
    DeliverSeq = 1,
    DeliverAny = 2,
    DeliverSeekable = 3,
}

impl ObjectDeliveryMode {
    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Splice),
            1 => Ok(Self::DeliverSeq),
            2 => Ok(Self::DeliverAny),
            3 => Ok(Self::DeliverSeekable),
            _ => Err(Error::Protocol(format!(
                "invalid ObjectDeliveryMode tag {tag}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectCodec {
    Raw,
    ZstdFrames { frame_size: u32 },
    Precompressed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichFrame {
    pub version: u8,
    pub flags: u16,
    pub seq: u64,
    pub record: RichRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RichRecord {
    StreamData {
        bytes: Vec<u8>,
    },
    ObjOpen {
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        codec: ObjectCodec,
        prio: u32,
        deps: Vec<u64>,
        regen: bool,
    },
    ObjData {
        obj_id: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    Splice {
        obj_id: u64,
        offset: u64,
        len: u64,
    },
    BatchHint {
        remaining_objects: u64,
        remaining_bytes: u64,
    },
    ObjEnd {
        obj_id: u64,
        blake3: Option<[u8; 32]>,
    },
    ObjAbort {
        obj_id: u64,
        reason: String,
    },
    Accept {
        version: u8,
        features: Vec<String>,
        max_tx_ram: u64,
        max_rx_ram: u64,
        path_count: u16,
    },
    Decline {
        reason: String,
    },
    Credit {
        add_bytes: u64,
    },
    Refill {
        obj_id: u64,
        offset: u64,
        len: u64,
    },
    ObjCommitted {
        obj_id: u64,
        ok: bool,
        message: String,
    },
    Stats {
        tx_bytes: u64,
        rx_bytes: u64,
        srtt_ms: u32,
        loss_ppm: u32,
        inflight_bytes: u64,
    },
    ObjIncoming {
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        prio: u32,
        deps: Vec<u64>,
    },
    ObjComplete {
        obj_id: u64,
        blake3: [u8; 32],
        total_len: u64,
    },
    Commit {
        obj_id: u64,
        ok: bool,
        message: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedCapability {
    pub supported: bool,
    pub version: u8,
    pub features: Vec<String>,
}

impl ParsedCapability {
    pub fn has_feature(&self, name: &str) -> bool {
        self.features.iter().any(|f| f == name)
    }
}

pub fn parse_capability_line(line: &str) -> ParsedCapability {
    let first = line.trim().lines().next().unwrap_or("").trim();
    if first.is_empty() {
        return ParsedCapability::default();
    }
    let mut parts = first.split_whitespace();
    let Some(prefix) = parts.next() else {
        return ParsedCapability::default();
    };
    let Some(ver) = parts.next() else {
        return ParsedCapability::default();
    };
    if prefix != "oxssh-rich" || ver != "1" {
        return ParsedCapability::default();
    }
    let mut features = Vec::new();
    if let Some(csv) = parts.next() {
        if parts.next().is_some() {
            return ParsedCapability::default();
        }
        for tok in csv.split(',').filter(|t| !t.is_empty()) {
            if features.len() >= MAX_ACCEPT_FEATURES {
                return ParsedCapability::default();
            }
            features.push(tok.to_owned());
        }
    }
    ParsedCapability {
        supported: true,
        version: APP_TRANSPORT_VERSION,
        features,
    }
}

pub fn validate_deps(obj_id: u64, deps: &[u64]) -> Result<()> {
    if deps.len() > MAX_OBJECT_DEPS {
        return Err(Error::Protocol(format!(
            "dependency count {} exceeds maximum {MAX_OBJECT_DEPS}",
            deps.len()
        )));
    }
    for &dep in deps {
        if dep >= obj_id {
            return Err(Error::Protocol(format!(
                "DAG cycle: dep {dep} >= obj_id {obj_id}"
            )));
        }
    }
    Ok(())
}

mod decode;
mod encode;

pub use decode::decode_frame_body;
pub use encode::{encode_frame, encode_frame_into};
