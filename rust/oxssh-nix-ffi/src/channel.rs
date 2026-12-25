#![forbid(unsafe_code)]

//! Stateful synchronous `OxAppTransport v1` channel over a Unix `SOCK_STREAM` fd.

use std::collections::VecDeque;
use std::env;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::error::{Error, Result};
use crate::probe::is_env_disabled;
use crate::protocol::{
    MAX_OBJ_DATA_BYTES, MAX_RICH_RECORD_BYTES, MAX_STREAM_DATA_BYTES, ObjectCodec,
    ObjectDeliveryMode, RICH_ENV_FD, RICH_ENV_SOCK, RICH_FRAME_HEADER_BYTES,
    RICH_FRAME_PREFIX_BYTES, RichFrame, RichRecord, decode_frame_body, encode_frame_into,
};
use crate::sys::{self, InterruptCheck};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcceptInfo {
    pub version: u8,
    pub features: Vec<String>,
    pub max_tx_ram: u64,
    pub max_rx_ram: u64,
    pub path_count: u16,
    pub initial_credit: u64,
}

impl AcceptInfo {
    pub fn has_feature(&self, name: &str) -> bool {
        self.features.iter().any(|f| f == name)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub srtt_ms: u32,
    pub loss_ppm: u32,
    pub inflight_bytes: u64,
}

pub struct OxsshChannel {
    fd: Option<OwnedFd>,
    good: bool,
    tx_seq: u64,
    tx_credit: u64,
    last_stats: Stats,
    pending_events: VecDeque<RichRecord>,
    encode_buf: Vec<u8>,
}

impl OxsshChannel {
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        sys::set_nosigpipe(fd.as_raw_fd());
        Self {
            fd: Some(fd),
            good: true,
            tx_seq: 0,
            tx_credit: 0,
            last_stats: Stats::default(),
            pending_events: VecDeque::new(),
            encode_buf: Vec::with_capacity(64 * 1024),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    pub fn is_good(&self) -> bool {
        self.good && self.fd.is_some()
    }

    pub fn tx_credit(&self) -> u64 {
        self.tx_credit
    }

    pub fn last_stats(&self) -> Stats {
        self.last_stats
    }

    pub fn consume_credit(&mut self, bytes: u64) {
        self.tx_credit = self.tx_credit.saturating_sub(bytes);
    }

    pub fn mark_bad(&mut self) {
        self.good = false;
        if let Some(fd) = self.fd.take() {
            sys::shutdown_fd(fd.as_raw_fd(), libc::SHUT_RDWR);
            drop(fd);
        }
    }

    pub fn shutdown_write(&self) {
        if let Some(ref fd) = self.fd {
            sys::shutdown_fd(fd.as_raw_fd(), libc::SHUT_WR);
        }
    }

    pub fn has_readable(&self) -> bool {
        if !self.pending_events.is_empty() {
            return true;
        }
        self.good && sys::has_readable(self.raw_fd())
    }

    pub fn send_record(
        &mut self,
        record: &RichRecord,
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<()> {
        if !self.is_good() {
            return Err(Error::Io("OxSSH rich transport socket is closed".into()));
        }
        self.encode_buf.clear();
        encode_frame_into(self.tx_seq, 0, record, &mut self.encode_buf)?;
        let fd = self.raw_fd();
        match sys::send_all_socket_tracked(fd, &self.encode_buf, is_interrupted) {
            Ok(()) => {
                self.tx_seq = self.tx_seq.wrapping_add(1);
                Ok(())
            }
            Err(err) => {
                if err.partial || !matches!(err.error, Error::Interrupted) {
                    self.mark_bad();
                }
                Err(err.error)
            }
        }
    }

    pub fn send_stream_data(
        &mut self,
        mut data: &[u8],
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<()> {
        while !data.is_empty() {
            let take = data.len().min(MAX_STREAM_DATA_BYTES);
            let record = RichRecord::StreamData {
                bytes: data[..take].to_vec(),
            };
            self.send_record(&record, is_interrupted)?;
            data = &data[take..];
        }
        Ok(())
    }

    pub fn send_obj_data(
        &mut self,
        obj_id: u64,
        mut offset: u64,
        mut data: &[u8],
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<()> {
        while !data.is_empty() {
            let take = data.len().min(MAX_OBJ_DATA_BYTES);
            let record = RichRecord::ObjData {
                obj_id,
                offset,
                bytes: data[..take].to_vec(),
            };
            self.send_record(&record, is_interrupted)?;
            offset = offset
                .checked_add(take as u64)
                .ok_or_else(|| Error::Protocol("ObjData offset overflow".into()))?;
            data = &data[take..];
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_obj_open(
        &mut self,
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        codec: ObjectCodec,
        prio: u32,
        deps: Vec<u64>,
        regen: bool,
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<()> {
        let record = RichRecord::ObjOpen {
            obj_id,
            total_len,
            mode,
            codec,
            prio,
            deps,
            regen,
        };
        self.send_record(&record, is_interrupted)
    }

    pub fn read_frame_blocking(&mut self, is_interrupted: InterruptCheck<'_>) -> Result<RichFrame> {
        let fd = self.raw_fd();
        let mut len_buf = [0u8; RICH_FRAME_PREFIX_BYTES];
        if let Err(err) = sys::recv_exact_tracked(fd, &mut len_buf, is_interrupted) {
            if err.partial || !matches!(err.error, Error::Interrupted) {
                self.mark_bad();
            }
            return Err(err.error);
        }
        let body_len = u32::from_be_bytes(len_buf) as usize;
        if !(RICH_FRAME_HEADER_BYTES..=MAX_RICH_RECORD_BYTES).contains(&body_len) {
            self.mark_bad();
            return Err(Error::Protocol(format!(
                "invalid OxAppTransport frame body length {body_len}"
            )));
        }
        #[cfg(test)]
        test_hooks::notify_frame_prefix_read(fd);
        let mut body = vec![0u8; body_len];
        if let Err(err) = sys::recv_exact(fd, &mut body, is_interrupted) {
            // The 4-byte length prefix was already consumed, so any failure desyncs framing.
            self.mark_bad();
            return Err(err);
        }
        match decode_frame_body(&body) {
            Ok(frame) => Ok(frame),
            Err(err) => {
                self.mark_bad();
                Err(err)
            }
        }
    }

    fn apply_control_or_queue(&mut self, record: RichRecord) -> Result<()> {
        match record {
            RichRecord::Credit { add_bytes } => {
                self.tx_credit = self.tx_credit.saturating_add(add_bytes);
                Ok(())
            }
            RichRecord::Stats {
                tx_bytes,
                rx_bytes,
                srtt_ms,
                loss_ppm,
                inflight_bytes,
            } => {
                self.last_stats = Stats {
                    tx_bytes,
                    rx_bytes,
                    srtt_ms,
                    loss_ppm,
                    inflight_bytes,
                };
                Ok(())
            }
            RichRecord::ObjCommitted {
                obj_id,
                ok: false,
                message,
            } => {
                self.mark_bad();
                Err(Error::Protocol(format!(
                    "OxSSH bulk object {obj_id} failed: {message}"
                )))
            }
            RichRecord::ObjCommitted { ok: true, .. } => Ok(()),
            RichRecord::Decline { reason } => {
                self.mark_bad();
                Err(Error::Declined(format!(
                    "OxSSH rich transport terminated with DECLINE: {reason}"
                )))
            }
            RichRecord::Refill {
                obj_id,
                offset,
                len,
            } => {
                self.mark_bad();
                Err(Error::Protocol(format!(
                    "unexpected OxSSH REFILL for object {obj_id} [{offset}..+{len}]"
                )))
            }
            other => {
                self.pending_events.push_back(other);
                Ok(())
            }
        }
    }

    pub fn drain_controls(&mut self, is_interrupted: InterruptCheck<'_>) -> Result<()> {
        while self.good && sys::has_readable(self.raw_fd()) {
            let frame = self.read_frame_blocking(is_interrupted)?;
            self.apply_control_or_queue(frame.record)?;
        }
        Ok(())
    }

    /// Drain readable control frames, stopping cleanly between frames once
    /// `should_stop()` becomes true while bounding any in-progress frame read
    /// with `is_interrupted`.
    pub(crate) fn drain_controls_until(
        &mut self,
        should_stop: InterruptCheck<'_>,
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<()> {
        while self.good && !should_stop() && sys::has_readable(self.raw_fd()) {
            let frame = self.read_frame_blocking(is_interrupted)?;
            self.apply_control_or_queue(frame.record)?;
        }
        Ok(())
    }

    pub fn wait_for_credit<F>(
        &mut self,
        needed_bytes: u64,
        peer_stdout_fd: Option<RawFd>,
        mut on_peer_ready: F,
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<()>
    where
        F: FnMut() -> Result<()>,
    {
        while self.tx_credit < needed_bytes {
            if is_interrupted() {
                return Err(Error::Interrupted);
            }
            self.drain_controls(is_interrupted)?;
            if self.tx_credit >= needed_bytes {
                break;
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(Error::Eof(
                    "OxSSH rich transport closed while waiting for credit".into(),
                ));
            }
            let peer = peer_stdout_fd
                .filter(|&p| p >= 0)
                .map(|p| (p, libc::POLLIN));
            let (rev0, rev1) = sys::poll_two(fd, libc::POLLIN, peer, 50)?;
            let ready_mask = libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
            if peer.is_some() && (rev1 & ready_mask) != 0 {
                on_peer_ready()?;
            }
            if (rev0 & ready_mask) != 0 {
                self.drain_controls(is_interrupted)?;
            }
        }
        Ok(())
    }

    /// Receive the next non-control record (`ObjIncoming`, `ObjData`, `ObjComplete`,
    /// `ObjAbort`, `Decline`, `Commit`). Transparently updates `Credit` and `Stats`.
    pub fn recv_event(
        &mut self,
        block: bool,
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<Option<RichRecord>> {
        loop {
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(Some(ev));
            }
            if !self.is_good() {
                return Err(Error::Eof("OxSSH rich transport closed".into()));
            }
            if !block && !sys::has_readable(self.raw_fd()) {
                return Ok(None);
            }
            let frame = self.read_frame_blocking(is_interrupted)?;
            match frame.record {
                RichRecord::Credit { add_bytes } => {
                    self.tx_credit = self.tx_credit.saturating_add(add_bytes);
                }
                RichRecord::Stats {
                    tx_bytes,
                    rx_bytes,
                    srtt_ms,
                    loss_ppm,
                    inflight_bytes,
                } => {
                    self.last_stats = Stats {
                        tx_bytes,
                        rx_bytes,
                        srtt_ms,
                        loss_ppm,
                        inflight_bytes,
                    };
                }
                other => return Ok(Some(other)),
            }
        }
    }

    /// Remote helper attachment via `OXSSH_RICH_FD` or `OXSSH_APP_TRANSPORT_SOCK`.
    pub fn attach_daemon_from_env() -> Result<Self> {
        if is_env_disabled() {
            if let Some(fd) = take_inherited_rich_fd() {
                drop(fd);
            }
            return Err(Error::Declined("OXSSH_RICH disabled by environment".into()));
        }
        if let Some(fd) = take_inherited_rich_fd() {
            return Ok(Self::from_owned_fd(fd));
        }
        if let Ok(sock_path) = env::var(RICH_ENV_SOCK)
            && sock_path.starts_with('/')
        {
            let fd = sys::connect_unix_socket(&sock_path)?;
            return Ok(Self::from_owned_fd(fd));
        }
        Err(Error::Declined(
            "no OXSSH_RICH_FD or OXSSH_APP_TRANSPORT_SOCK present".into(),
        ))
    }
}

fn take_inherited_rich_fd() -> Option<OwnedFd> {
    let raw_str = env::var(RICH_ENV_FD).ok()?;
    let fd: RawFd = raw_str.trim().parse().ok()?;
    if !sys::validate_unix_stream_fd(fd) {
        return None;
    }
    let owned = sys::take_raw_fd(fd).ok()?;
    let _ = sys::set_cloexec(owned.as_raw_fd());
    Some(owned)
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::collections::HashMap;
    use std::os::fd::RawFd;
    use std::sync::{Mutex, OnceLock, mpsc};

    fn prefix_hooks() -> &'static Mutex<HashMap<RawFd, mpsc::Sender<()>>> {
        static HOOKS: OnceLock<Mutex<HashMap<RawFd, mpsc::Sender<()>>>> = OnceLock::new();
        HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) struct FramePrefixHookGuard {
        fd: RawFd,
    }

    impl Drop for FramePrefixHookGuard {
        fn drop(&mut self) {
            if let Ok(mut map) = prefix_hooks().lock() {
                map.remove(&self.fd);
            }
        }
    }

    pub(crate) fn install_frame_prefix_hook(
        fd: RawFd,
    ) -> (FramePrefixHookGuard, mpsc::Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        let prev = prefix_hooks()
            .lock()
            .expect("prefix_hooks lock poisoned")
            .insert(fd, tx);
        assert!(prev.is_none(), "duplicate frame prefix hook for fd {fd}");
        (FramePrefixHookGuard { fd }, rx)
    }

    pub(super) fn notify_frame_prefix_read(fd: RawFd) {
        if let Ok(map) = prefix_hooks().lock()
            && let Some(tx) = map.get(&fd)
        {
            let _ = tx.send(());
        }
    }
}
