#![forbid(unsafe_code)]

//! Per-connection lock-free `StreamData` pipe bridge for `OxSSHStore`.
//!
//! Stock `libnixstore` writes WorkerProto RPCs to `RemoteStore::Connection::to`,
//! which is a concrete `FdSink`. When `oxssh` accepts `-oRichTransportFd=3`, this
//! bridge exposes a local pipe write fd for `FdSink`, wraps all written bytes into
//! `OxAppTransport v1` `StreamData` frames on `rich_fd`, and supports a zero-lock
//! `acquire()` / `release()` ownership handover so bulk operations (`addToStore`,
//! `addMultipleToStore`, `narFromPath`) can send `ObjOpen`/`Splice`/`ObjData`
//! directly on `rich_fd` in strict order with prior `StreamData` bytes.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::channel::{AcceptInfo, OxsshChannel};
use crate::error::{Error, Result};
use crate::protocol::RichRecord;
use crate::sys::{self, InterruptCheck};

enum BridgeCmd {
    PauseAndDrain,
    Resume(Box<OxsshChannel>),
    Shutdown,
}

enum BridgeReply {
    Paused(Result<Box<OxsshChannel>>),
    Resumed,
}

pub struct OxsshClientBridge {
    pipe_write: Option<OwnedFd>,
    rich_fd_raw: RawFd,
    wake_write: OwnedFd,
    cmd_tx: SyncSender<BridgeCmd>,
    reply_rx: Receiver<BridgeReply>,
    healthy: Arc<AtomicBool>,
    accept_info: AcceptInfo,
    next_obj_id: AtomicU64,
    acquired: Option<Box<OxsshChannel>>,
    thread: Option<JoinHandle<()>>,
}

impl OxsshClientBridge {
    /// Complete the client `ACCEPT`/`DECLINE` handshake on `rich_fd`, taking ownership of it.
    pub fn handshake(
        rich_fd: OwnedFd,
        stdout_fd: Option<RawFd>,
        require_rich: bool,
        is_interrupted: InterruptCheck<'_>,
    ) -> Result<Self> {
        let mut chan = OxsshChannel::from_owned_fd(rich_fd);
        let rich_raw = chan.raw_fd();
        let peer = stdout_fd.filter(|&p| p >= 0).map(|p| (p, libc::POLLIN));

        let poll_ready = |timeout_ms: i32| -> Result<(bool, bool)> {
            let (rev0, rev1) = sys::poll_two(rich_raw, libc::POLLIN, peer, timeout_ms)?;
            let rich_ready = (rev0 & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0;
            let stdout_ready =
                peer.is_some() && (rev1 & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0;
            Ok((rich_ready, stdout_ready))
        };

        let (mut rich_ready, mut stdout_ready) = poll_ready(0)?;
        if !rich_ready && !stdout_ready {
            let timeout = Duration::from_secs(if require_rich { 120 } else { 60 });
            let deadline = Instant::now() + timeout;
            while !rich_ready && !stdout_ready {
                if is_interrupted() {
                    return Err(Error::Interrupted);
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let rem_ms = deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .clamp(1, 50) as i32;
                let (r, s) = poll_ready(rem_ms)?;
                rich_ready = r;
                stdout_ready = s;
            }
            if !rich_ready && stdout_ready {
                rich_ready = poll_ready(0)?.0;
            }
        }

        if !rich_ready {
            chan.mark_bad();
            return Err(Error::Timeout(
                "timed out waiting for OxSSH rich transport ACCEPT handshake".into(),
            ));
        }

        let frame = chan.read_frame_blocking(is_interrupted)?;
        let mut accept_info = match frame.record {
            RichRecord::Accept {
                version,
                features,
                max_tx_ram,
                max_rx_ram,
                path_count,
            } => AcceptInfo {
                version,
                features,
                max_tx_ram,
                max_rx_ram,
                path_count,
                initial_credit: 0,
            },
            RichRecord::Decline { reason } => {
                chan.mark_bad();
                return Err(Error::Declined(reason));
            }
            other => {
                chan.mark_bad();
                return Err(Error::Protocol(format!(
                    "unexpected first OxAppTransport record: {other:?}"
                )));
            }
        };

        chan.drain_controls(is_interrupted)?;
        accept_info.initial_credit = chan.tx_credit();

        let (pipe_read, pipe_write) = sys::pipe_cloexec()?;
        sys::set_nonblocking(pipe_read.as_raw_fd(), true)?;

        let (wake_read, wake_write) = sys::pipe_cloexec()?;
        sys::set_nonblocking(wake_read.as_raw_fd(), true)?;
        sys::set_nonblocking(wake_write.as_raw_fd(), true)?;

        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<BridgeCmd>(4);
        let (reply_tx, reply_rx) = mpsc::sync_channel::<BridgeReply>(2);
        let healthy = Arc::new(AtomicBool::new(true));
        let healthy_bg = Arc::clone(&healthy);

        let handle = thread::Builder::new()
            .name("oxssh-nix-bridge".into())
            .spawn(move || {
                bridge_thread_main(chan, pipe_read, wake_read, cmd_rx, reply_tx, healthy_bg);
            })
            .map_err(|e| Error::Io(format!("spawning OxSSH stream bridge thread: {e}")))?;

        Ok(Self {
            pipe_write: Some(pipe_write),
            rich_fd_raw: rich_raw,
            wake_write,
            cmd_tx,
            reply_rx,
            healthy,
            accept_info,
            next_obj_id: AtomicU64::new(1),
            acquired: None,
            thread: Some(handle),
        })
    }

    pub fn pipe_write_fd(&self) -> RawFd {
        self.pipe_write.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    pub fn rich_fd(&self) -> RawFd {
        self.rich_fd_raw
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire) && self.acquired.as_ref().is_none_or(|c| c.is_good())
    }

    pub fn accept_info(&self) -> &AcceptInfo {
        &self.accept_info
    }

    pub fn next_object_id(&self) -> u64 {
        self.next_obj_id.fetch_add(1, Ordering::Relaxed)
    }

    fn wake_bridge(&self) {
        sys::write_byte_nonblocking(self.wake_write.as_raw_fd(), 1u8);
    }

    /// Pause the stream bridge, flush every byte already written to `pipe_write_fd`,
    /// and hand exclusive `&mut OxsshChannel` ownership to the caller.
    pub fn acquire(&mut self) -> Result<&mut OxsshChannel> {
        if self.acquired.is_some() {
            return Err(Error::InvalidArg(
                "OxSSH stream bridge already acquired".into(),
            ));
        }
        self.cmd_tx
            .send(BridgeCmd::PauseAndDrain)
            .map_err(|_| Error::Io("OxSSH stream bridge thread exited".into()))?;
        self.wake_bridge();

        match self.reply_rx.recv() {
            Ok(BridgeReply::Paused(Ok(chan))) => {
                self.acquired = Some(chan);
                Ok(self.acquired.as_deref_mut().expect("just inserted"))
            }
            Ok(BridgeReply::Paused(Err(err))) => {
                self.healthy.store(false, Ordering::Release);
                Err(err)
            }
            _ => {
                self.healthy.store(false, Ordering::Release);
                Err(Error::Io(
                    "OxSSH stream bridge terminated unexpectedly".into(),
                ))
            }
        }
    }

    /// Return `&mut OxsshChannel` back to the bridge thread and resume `pipe_read -> StreamData`.
    pub fn release(&mut self) -> Result<()> {
        let Some(chan) = self.acquired.take() else {
            return Err(Error::InvalidArg(
                "OxSSH stream bridge is not acquired".into(),
            ));
        };
        if !chan.is_good() {
            self.healthy.store(false, Ordering::Release);
        }
        self.cmd_tx
            .send(BridgeCmd::Resume(chan))
            .map_err(|_| Error::Io("OxSSH stream bridge thread exited".into()))?;
        match self.reply_rx.recv() {
            Ok(BridgeReply::Resumed) => Ok(()),
            _ => {
                self.healthy.store(false, Ordering::Release);
                Err(Error::Io("OxSSH stream bridge failed to resume".into()))
            }
        }
    }

    pub fn close_write(&mut self) {
        self.pipe_write.take();
        if let Some(ref chan) = self.acquired {
            chan.shutdown_write();
        } else {
            self.wake_bridge();
        }
    }

    pub fn mark_bad(&mut self) {
        self.healthy.store(false, Ordering::Release);
        if let Some(ref mut chan) = self.acquired {
            chan.mark_bad();
        } else {
            sys::shutdown_fd(self.rich_fd_raw, libc::SHUT_RDWR);
        }
        self.pipe_write.take();
        self.wake_bridge();
    }
}

impl Drop for OxsshClientBridge {
    fn drop(&mut self) {
        self.pipe_write.take();
        if let Some(chan) = self.acquired.take() {
            chan.shutdown_write();
            drop(chan);
        }
        let _ = self.cmd_tx.send(BridgeCmd::Shutdown);
        self.wake_bridge();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn drain_pipe_into_stream(
    pipe_read: &mut Option<OwnedFd>,
    chan: &mut OxsshChannel,
    buf: &mut [u8],
) -> Result<()> {
    let Some(fd) = pipe_read.as_ref().map(AsRawFd::as_raw_fd) else {
        return Ok(());
    };
    loop {
        match sys::read_nonblocking(fd, buf)? {
            None => return Ok(()),
            Some(0) => {
                pipe_read.take();
                chan.shutdown_write();
                return Ok(());
            }
            Some(n) => {
                chan.send_stream_data(&buf[..n], &sys::no_interrupt)?;
            }
        }
    }
}

fn drain_wake(wake_read: &OwnedFd) {
    let mut discard = [0u8; 64];
    while let Ok(Some(n)) = sys::read_nonblocking(wake_read.as_raw_fd(), &mut discard) {
        if n == 0 {
            break;
        }
    }
}

fn bridge_thread_main(
    chan: OxsshChannel,
    pipe_read_fd: OwnedFd,
    wake_read: OwnedFd,
    cmd_rx: Receiver<BridgeCmd>,
    reply_tx: SyncSender<BridgeReply>,
    healthy: Arc<AtomicBool>,
) {
    let mut chan = Some(Box::new(chan));
    let mut pipe_read = Some(pipe_read_fd);
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_err: Option<Error> = None;

    loop {
        if let Some(ref mut c) = chan {
            let rich_fd = c.raw_fd();
            let p_fd = pipe_read.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            let w_fd = wake_read.as_raw_fd();

            // Poll up to 3 fds: wake_read, pipe_read (if open), rich_fd (if open).
            let mut pfds = [
                libc::pollfd {
                    fd: w_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: p_fd,
                    events: if p_fd >= 0 { libc::POLLIN } else { 0 },
                    revents: 0,
                },
                libc::pollfd {
                    fd: rich_fd,
                    events: if rich_fd >= 0 { libc::POLLIN } else { 0 },
                    revents: 0,
                },
            ];
            let _ = poll_three(&mut pfds, 50);

            if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                && let Err(err) = drain_pipe_into_stream(&mut pipe_read, c, &mut buf)
            {
                healthy.store(false, Ordering::Release);
                pipe_read.take();
                c.mark_bad();
                last_err = Some(err);
                chan = None;
            }
            if let Some(ref mut c2) = chan
                && (pfds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                && let Err(err) = c2.drain_controls(&sys::no_interrupt)
            {
                healthy.store(false, Ordering::Release);
                pipe_read.take();
                c2.mark_bad();
                last_err = Some(err);
                chan = None;
            }
            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                drain_wake(&wake_read);
            }
        } else {
            // Unhealthy: wait for PauseAndDrain (return error) or Shutdown.
            match cmd_rx.recv() {
                Ok(BridgeCmd::PauseAndDrain) => {
                    let err = last_err
                        .clone()
                        .unwrap_or_else(|| Error::Io("OxSSH rich channel failed".into()));
                    let _ = reply_tx.send(BridgeReply::Paused(Err(err)));
                }
                Ok(BridgeCmd::Resume(returned)) => {
                    drop(returned);
                    let _ = reply_tx.send(BridgeReply::Resumed);
                }
                Ok(BridgeCmd::Shutdown) | Err(_) => return,
            }
            continue;
        }

        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                BridgeCmd::PauseAndDrain => {
                    let Some(mut owned) = chan.take() else {
                        let err = last_err
                            .clone()
                            .unwrap_or_else(|| Error::Io("OxSSH rich channel failed".into()));
                        let _ = reply_tx.send(BridgeReply::Paused(Err(err)));
                        break;
                    };
                    let drain_res = drain_pipe_into_stream(&mut pipe_read, &mut owned, &mut buf)
                        .and_then(|()| owned.drain_controls(&sys::no_interrupt));
                    match drain_res {
                        Ok(()) => {
                            if reply_tx.send(BridgeReply::Paused(Ok(owned))).is_err() {
                                return;
                            }
                            match cmd_rx.recv() {
                                Ok(BridgeCmd::Resume(returned)) => {
                                    let ok = returned.is_good();
                                    if ok {
                                        chan = Some(returned);
                                    } else {
                                        healthy.store(false, Ordering::Release);
                                        pipe_read.take();
                                        last_err =
                                            Some(Error::Io("OxSSH rich channel marked bad".into()));
                                    }
                                    let _ = reply_tx.send(BridgeReply::Resumed);
                                }
                                Ok(BridgeCmd::Shutdown) | Err(_) => return,
                                Ok(BridgeCmd::PauseAndDrain) => {
                                    let _ = reply_tx.send(BridgeReply::Paused(Err(
                                        Error::InvalidArg("double pause".into()),
                                    )));
                                }
                            }
                        }
                        Err(err) => {
                            healthy.store(false, Ordering::Release);
                            pipe_read.take();
                            owned.mark_bad();
                            last_err = Some(err.clone());
                            let _ = reply_tx.send(BridgeReply::Paused(Err(err)));
                        }
                    }
                }
                BridgeCmd::Resume(returned) => {
                    chan = Some(returned);
                    let _ = reply_tx.send(BridgeReply::Resumed);
                }
                BridgeCmd::Shutdown => return,
            }
        }
    }
}

fn poll_three(pfds: &mut [libc::pollfd; 3], timeout_ms: i32) -> Result<()> {
    sys::poll_slice(pfds, timeout_ms).map(|_| ())
}
