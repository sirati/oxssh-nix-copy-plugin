use std::cell::Cell;
use std::ffi::{CStr, c_char};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::bridge::OxsshClientBridge;
use crate::channel::OxsshChannel;
use crate::error::{Error, FfiStatus};
use crate::ffi::{
    CAcceptInfo, CEvent, CEventKind, CProbeResult, oxssh_ffi_chan_recv_event,
    oxssh_ffi_client_accept_info, oxssh_ffi_client_handshake, oxssh_ffi_client_rich_fd,
    oxssh_ffi_event_free, oxssh_ffi_resolve_ssh_program, vec_into_raw, write_err,
};
use crate::protocol::{
    APP_TRANSPORT_VERSION, MAX_RICH_RECORD_BYTES, MAX_STREAM_DATA_BYTES, ObjectCodec,
    ObjectDeliveryMode, RichRecord, decode_frame_body, encode_frame, encode_frame_into,
    parse_capability_line,
};
use crate::sys;

#[test]
fn roundtrip_all_rich_records() {
    let records = vec![
        RichRecord::StreamData {
            bytes: b"hello worker".to_vec(),
        },
        RichRecord::ObjOpen {
            obj_id: 7,
            total_len: Some(4096),
            mode: ObjectDeliveryMode::Splice,
            codec: ObjectCodec::ZstdFrames {
                frame_size: 1024 * 1024,
            },
            prio: 3,
            deps: vec![1, 2, 5],
            regen: false,
        },
        RichRecord::ObjData {
            obj_id: 7,
            offset: 128,
            bytes: vec![0xab; 256],
        },
        RichRecord::Splice {
            obj_id: 7,
            offset: 0,
            len: 4096,
        },
        RichRecord::BatchHint {
            remaining_objects: 12,
            remaining_bytes: 99_999,
        },
        RichRecord::ObjEnd {
            obj_id: 7,
            blake3: Some([0x5a; 32]),
        },
        RichRecord::ObjAbort {
            obj_id: 7,
            reason: "cancelled".into(),
        },
        RichRecord::Accept {
            version: APP_TRANSPORT_VERSION,
            features: vec!["splice".into(), "objects".into(), "fdpass".into()],
            max_tx_ram: 8 * 1024 * 1024,
            max_rx_ram: 8 * 1024 * 1024,
            path_count: 2,
        },
        RichRecord::Decline {
            reason: "disabled".into(),
        },
        RichRecord::Credit {
            add_bytes: 4 * 1024 * 1024,
        },
        RichRecord::Refill {
            obj_id: 7,
            offset: 64,
            len: 64,
        },
        RichRecord::ObjCommitted {
            obj_id: 7,
            ok: true,
            message: String::new(),
        },
        RichRecord::Stats {
            tx_bytes: 10,
            rx_bytes: 20,
            srtt_ms: 42,
            loss_ppm: 500,
            inflight_bytes: 1024,
        },
        RichRecord::ObjIncoming {
            obj_id: 9,
            total_len: Some(1234),
            mode: ObjectDeliveryMode::DeliverSeq,
            prio: 1,
            deps: vec![2],
        },
        RichRecord::ObjComplete {
            obj_id: 9,
            blake3: [0x11; 32],
            total_len: 1234,
        },
        RichRecord::Commit {
            obj_id: 9,
            ok: true,
            message: "ok".into(),
        },
    ];

    for (seq, rec) in records.into_iter().enumerate() {
        let wire = encode_frame(seq as u64, 0, &rec).expect("encode");
        let len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        assert_eq!(len + 4, wire.len());
        let decoded = decode_frame_body(&wire[4..]).expect("decode");
        assert_eq!(decoded.version, APP_TRANSPORT_VERSION);
        assert_eq!(decoded.seq, seq as u64);
        assert_eq!(decoded.record, rec);
    }
}

#[test]
fn rejects_dag_cycle_and_bad_capability_lines() {
    let bad = RichRecord::ObjOpen {
        obj_id: 3,
        total_len: Some(10),
        mode: ObjectDeliveryMode::Splice,
        codec: ObjectCodec::Raw,
        prio: 0,
        deps: vec![3],
        regen: false,
    };
    assert!(matches!(encode_frame(0, 0, &bad), Err(Error::Protocol(_))));

    let ok = parse_capability_line("oxssh-rich 1 splice,objects,fdpass\n");
    assert!(ok.supported);
    assert!(ok.has_feature("splice"));
    assert!(ok.has_feature("objects"));
    assert!(ok.has_feature("fdpass"));

    assert!(!parse_capability_line("oxssh-rich 2 splice").supported);
    assert!(!parse_capability_line("unknown option").supported);
}

#[test]
fn stream_bridge_preserves_order_across_acquire_release() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let mut srv = OxsshChannel::from_owned_fd(server_fd);
    send_test_accept_and_credit(&mut srv);

    let server_thread = thread::spawn(move || {
        let mut received_stream = Vec::new();
        let mut saw_splice = false;
        let mut after_splice = Vec::new();
        loop {
            match srv.read_frame_blocking(&sys::no_interrupt) {
                Ok(frame) => match frame.record {
                    RichRecord::StreamData { bytes } => {
                        if saw_splice {
                            after_splice.extend_from_slice(&bytes);
                        } else {
                            received_stream.extend_from_slice(&bytes);
                        }
                    }
                    RichRecord::Splice {
                        obj_id,
                        offset,
                        len,
                    } => {
                        assert_eq!((obj_id, offset, len), (1, 0, 512));
                        saw_splice = true;
                    }
                    _ => {}
                },
                Err(Error::Eof(_)) => break,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        (received_stream, saw_splice, after_splice)
    });

    let mut bridge =
        OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).expect("handshake");
    assert_eq!(bridge.accept_info().initial_credit, 1024 * 1024);
    assert!(bridge.is_healthy());

    // Write raw bytes to the pipe write fd (as Nix's FdSink would).
    let pipe_fd = bridge.pipe_write_fd();
    let prefix = b"BEFORE-ACQUIRE-";
    let written = unsafe { libc::write(pipe_fd, prefix.as_ptr().cast(), prefix.len()) };
    assert_eq!(written as usize, prefix.len());

    // Acquire must drain all pipe bytes BEFORE emitting Splice.
    {
        let chan = bridge.acquire().expect("acquire");
        assert_eq!(chan.tx_credit(), 1024 * 1024);
        chan.send_record(
            &RichRecord::Splice {
                obj_id: 1,
                offset: 0,
                len: 512,
            },
            &sys::no_interrupt,
        )
        .unwrap();
    }
    bridge.release().expect("release");

    // Write more raw bytes after release, then close_write.
    let suffix = b"AFTER-RELEASE";
    let written2 = unsafe { libc::write(pipe_fd, suffix.as_ptr().cast(), suffix.len()) };
    assert_eq!(written2 as usize, suffix.len());
    bridge.close_write();
    drop(bridge);

    let (before, saw_splice, after) = server_thread.join().unwrap();
    assert_eq!(before, b"BEFORE-ACQUIRE-");
    assert!(saw_splice);
    assert_eq!(after, b"AFTER-RELEASE");
}

#[test]
fn client_handshake_reports_decline_cleanly() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let srv_thread = thread::spawn(move || {
        let mut srv = OxsshChannel::from_owned_fd(server_fd);
        srv.send_record(
            &RichRecord::Decline {
                reason: "PermitRichTransport no".into(),
            },
            &sys::no_interrupt,
        )
        .unwrap();
        let _ = srv.raw_fd();
    });

    let res = OxsshClientBridge::handshake(client_fd, None, false, &sys::no_interrupt);
    assert!(matches!(res, Err(Error::Declined(ref msg)) if msg.contains("PermitRichTransport")));
    srv_thread.join().unwrap();
}

fn write_all_raw(fd: i32, mut data: &[u8]) {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            panic!("write to fd {fd} failed: {err}");
        }
        assert!(n > 0, "unexpected zero-byte write");
        data = &data[n as usize..];
    }
}

fn send_test_accept_and_credit(srv: &mut OxsshChannel) {
    srv.send_record(
        &RichRecord::Accept {
            version: APP_TRANSPORT_VERSION,
            features: vec!["splice".into(), "objects".into()],
            max_tx_ram: 4 * 1024 * 1024,
            max_rx_ram: 4 * 1024 * 1024,
            path_count: 1,
        },
        &sys::no_interrupt,
    )
    .unwrap();
    srv.send_record(
        &RichRecord::Credit {
            add_bytes: 1024 * 1024,
        },
        &sys::no_interrupt,
    )
    .unwrap();
}

#[test]
fn stream_bridge_shutdown_drains_after_release_stress() {
    for iter in 0..64usize {
        let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
        let mut srv = OxsshChannel::from_owned_fd(server_fd);
        send_test_accept_and_credit(&mut srv);

        let server_thread = thread::spawn(move || {
            let mut saw_splice = false;
            let mut after_splice = Vec::new();
            loop {
                match srv.read_frame_blocking(&sys::no_interrupt) {
                    Ok(frame) => match frame.record {
                        RichRecord::StreamData { bytes } => {
                            assert!(
                                saw_splice,
                                "iter {iter}: unexpected StreamData before Splice"
                            );
                            after_splice.extend_from_slice(&bytes);
                        }
                        RichRecord::Splice {
                            obj_id,
                            offset,
                            len,
                        } => {
                            assert_eq!((obj_id, offset, len), (1, 0, 128));
                            saw_splice = true;
                        }
                        _ => {}
                    },
                    Err(Error::Eof(_)) => break,
                    Err(e) => panic!("iter {iter}: unexpected server read error: {e}"),
                }
            }
            (saw_splice, after_splice)
        });

        let mut bridge =
            OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
        let pipe_fd = bridge.pipe_write_fd();

        {
            let chan = bridge.acquire().unwrap();
            chan.send_record(
                &RichRecord::Splice {
                    obj_id: 1,
                    offset: 0,
                    len: 128,
                },
                &sys::no_interrupt,
            )
            .unwrap();
        }
        bridge.release().unwrap();

        let mut expected = format!("AFTER-RELEASE-{iter:03}:").into_bytes();
        expected.extend(std::iter::repeat_n((iter & 0xff) as u8, (iter % 17) * 256));
        write_all_raw(pipe_fd, &expected);
        if iter % 2 == 0 {
            bridge.close_write();
        }
        drop(bridge);

        let (saw_splice, after) = server_thread.join().unwrap();
        assert!(saw_splice, "iter {iter}: missing Splice");
        assert_eq!(after, expected, "iter {iter}: truncated post-release drain");
    }
}

#[test]
fn stream_bridge_shutdown_returns_promptly_when_peer_idle_and_pipe_open() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let mut srv = OxsshChannel::from_owned_fd(server_fd);
    send_test_accept_and_credit(&mut srv);

    let server_thread = thread::spawn(move || {
        let mut received = Vec::new();
        loop {
            match srv.read_frame_blocking(&sys::no_interrupt) {
                Ok(frame) => {
                    if let RichRecord::StreamData { bytes } = frame.record {
                        received.extend_from_slice(&bytes);
                    }
                }
                Err(Error::Eof(_)) => break,
                Err(e) => panic!("unexpected server error: {e}"),
            }
        }
        received
    });

    let bridge = OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    let pipe_fd = bridge.pipe_write_fd();

    // Hold a duplicate of the pipe write end open so pipe_read never observes EOF during shutdown.
    let dup_raw = unsafe { libc::dup(pipe_fd) };
    assert!(dup_raw >= 0, "dup(pipe_write_fd) failed");
    let _held_pipe_write = sys::take_raw_fd(dup_raw).unwrap();

    write_all_raw(pipe_fd, b"FLUSH-BEFORE-DROP");

    let start = Instant::now();
    drop(bridge);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(250),
        "shutdown with idle peer and open dup'd pipe took too long: {elapsed:?}"
    );

    let received = server_thread.join().unwrap();
    assert_eq!(received, b"FLUSH-BEFORE-DROP");
}

fn fill_pipe_until_stalled(pipe_fd: i32, byte: u8) -> usize {
    sys::set_nonblocking(pipe_fd, true).unwrap();
    let chunk = [byte; 4096];
    let mut total = 0usize;
    let mut saw_sustained_eagain = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while total < 2 * 1024 * 1024 && Instant::now() < deadline {
        let n = unsafe { libc::write(pipe_fd, chunk.as_ptr().cast(), chunk.len()) };
        if n > 0 {
            total += n as usize;
            continue;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EINTR {
            continue;
        }
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
            // Confirm the bridge thread is blocked inside send() rather than still draining.
            let (rev, _) = sys::poll_two(pipe_fd, libc::POLLOUT, None, 30).unwrap();
            if rev == 0 {
                saw_sustained_eagain = true;
                break;
            }
            continue;
        }
        panic!("unexpected write error filling stalled pipe: errno={err}");
    }
    assert!(
        saw_sustained_eagain,
        "pipe never reached sustained EAGAIN (wrote {total} bytes); bridge may not be stalled in send()"
    );
    assert!(
        total >= 4096,
        "expected at least one chunk before stalling, wrote {total} bytes"
    );
    total
}

#[test]
fn stream_bridge_shutdown_is_bounded_when_peer_stalled() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();

    // Shrink socket buffers so a modest pipe write fills the kernel buffer when the peer stalls.
    let small_buf: libc::c_int = 4096;
    unsafe {
        let _ = libc::setsockopt(
            client_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&small_buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            server_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&small_buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let mut srv = OxsshChannel::from_owned_fd(server_fd);
        send_test_accept_and_credit(&mut srv);
        // Deliberately stop reading from server_fd until the client finishes dropping.
        let _ = done_rx.recv();
        drop(srv);
    });

    let mut bridge =
        OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    let pipe_fd = bridge.pipe_write_fd();

    // Fill the small socket buffer and leave unread bytes queued in the pipe without blocking the test thread.
    fill_pipe_until_stalled(pipe_fd, 0x55);
    bridge.close_write();

    let start = Instant::now();
    drop(bridge);
    let elapsed = start.elapsed();

    let _ = done_tx.send(());
    server_thread.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(3),
        "shutdown with stalled peer hung too long: {elapsed:?}"
    );
}

#[test]
fn stream_bridge_mark_bad_unblocks_stalled_send_and_clears_fd() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();

    let small_buf: libc::c_int = 4096;
    unsafe {
        let _ = libc::setsockopt(
            client_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&small_buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            server_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&small_buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let mut srv = OxsshChannel::from_owned_fd(server_fd);
        send_test_accept_and_credit(&mut srv);
        let _ = done_rx.recv();
        drop(srv);
    });

    let mut bridge =
        OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    assert_eq!(bridge.rich_fd(), -1);
    let chan_fd = bridge.acquire().unwrap().raw_fd();
    assert_eq!(bridge.rich_fd(), chan_fd);
    assert!(bridge.rich_fd() >= 0);
    bridge.release().unwrap();
    assert_eq!(bridge.rich_fd(), -1);

    fill_pipe_until_stalled(bridge.pipe_write_fd(), 0x77);

    let start = Instant::now();
    bridge.mark_bad();
    assert!(!bridge.is_healthy());
    assert_eq!(bridge.rich_fd(), -1);
    assert!(bridge.acquire().is_err());
    drop(bridge);
    let elapsed = start.elapsed();

    let _ = done_tx.send(());
    server_thread.join().unwrap();

    assert!(
        elapsed < Duration::from_millis(450),
        "mark_bad + drop on stalled peer took too long: {elapsed:?}"
    );
}

#[test]
fn stream_bridge_shutdown_completes_in_progress_control_frame_and_drains_pipe() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let client_raw = client_fd.as_raw_fd();
    let mut srv = OxsshChannel::from_owned_fd(server_fd);
    send_test_accept_and_credit(&mut srv);
    let (partial_sent_tx, partial_sent_rx) = mpsc::channel::<()>();
    let (dropping_tx, dropping_rx) = mpsc::channel::<()>();

    let server_thread = thread::spawn(move || {
        // Wait until the bridge thread is running and has forwarded our probe bytes.
        let mut probe_seen = Vec::new();
        while probe_seen.len() < 5 {
            let frame = srv.read_frame_blocking(&sys::no_interrupt).unwrap();
            if let RichRecord::StreamData { bytes } = frame.record {
                probe_seen.extend_from_slice(&bytes);
            }
        }
        assert_eq!(probe_seen, b"PROBE");

        // Send only the 4-byte length prefix + 2 body bytes of a Credit frame so the
        // bridge thread starts read_frame_blocking and blocks mid-frame.
        let credit_wire = encode_frame(10, 0, &RichRecord::Credit { add_bytes: 65_536 }).unwrap();
        assert!(credit_wire.len() > 6);
        write_all_raw(srv.raw_fd(), &credit_wire[..6]);
        let _ = partial_sent_tx.send(());

        // Wait until Drop::drop has marked shutting_down and queued Shutdown before
        // completing the Credit body.
        if dropping_rx.recv().is_err() {
            return Vec::new();
        }
        write_all_raw(srv.raw_fd(), &credit_wire[6..]);

        let mut received = Vec::new();
        loop {
            match srv.read_frame_blocking(&sys::no_interrupt) {
                Ok(frame) => {
                    if let RichRecord::StreamData { bytes } = frame.record {
                        received.extend_from_slice(&bytes);
                    }
                }
                Err(Error::Eof(_)) => break,
                Err(e) => panic!("unexpected server read error: {e}"),
            }
        }
        received
    });

    let mut bridge =
        OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    assert_eq!(bridge.accept_info().initial_credit, 1024 * 1024);
    bridge.set_on_shutdown(dropping_tx);
    let (prefix_guard, prefix_read_rx) =
        crate::channel::test_hooks::install_frame_prefix_hook(client_raw);

    let pipe_fd = bridge.pipe_write_fd();
    write_all_raw(pipe_fd, b"PROBE");
    partial_sent_rx.recv().unwrap();
    prefix_read_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("bridge thread did not consume control frame prefix");
    drop(prefix_guard);

    let trailing = b"TRAILING-PIPE-BYTES-AFTER-MID-FRAME-SHUTDOWN";
    write_all_raw(pipe_fd, trailing);
    drop(bridge);

    let received = server_thread.join().unwrap();
    assert_eq!(received, trailing);
}

#[test]
fn stream_bridge_shutdown_stops_between_control_frames_and_drains_pipe() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let client_raw = client_fd.as_raw_fd();
    let mut srv = OxsshChannel::from_owned_fd(server_fd);
    send_test_accept_and_credit(&mut srv);
    let (partial_sent_tx, partial_sent_rx) = mpsc::channel::<()>();
    let (dropping_tx, dropping_rx) = mpsc::channel::<()>();

    let server_thread = thread::spawn(move || {
        let mut probe_seen = Vec::new();
        while probe_seen.len() < 5 {
            let frame = srv.read_frame_blocking(&sys::no_interrupt).unwrap();
            if let RichRecord::StreamData { bytes } = frame.record {
                probe_seen.extend_from_slice(&bytes);
            }
        }
        assert_eq!(probe_seen, b"PROBE");

        let credit_wire = encode_frame(10, 0, &RichRecord::Credit { add_bytes: 65_536 }).unwrap();
        let stats_wire = encode_frame(
            11,
            0,
            &RichRecord::Stats {
                tx_bytes: 100,
                rx_bytes: 200,
                srtt_ms: 10,
                loss_ppm: 0,
                inflight_bytes: 0,
            },
        )
        .unwrap();
        write_all_raw(srv.raw_fd(), &credit_wire[..6]);
        let _ = partial_sent_tx.send(());

        if dropping_rx.recv().is_err() {
            return Vec::new();
        }
        // Complete the in-progress Credit frame and atomically queue Stats behind it in
        // a single write so the bridge cannot close the socket between the two frames;
        // drain_controls_until must finish Credit, stop before Stats, and drain the pipe.
        let mut combined = Vec::with_capacity((credit_wire.len() - 6) + stats_wire.len());
        combined.extend_from_slice(&credit_wire[6..]);
        combined.extend_from_slice(&stats_wire);
        write_all_raw(srv.raw_fd(), &combined);

        let mut received = Vec::new();
        loop {
            match srv.read_frame_blocking(&sys::no_interrupt) {
                Ok(frame) => {
                    if let RichRecord::StreamData { bytes } = frame.record {
                        received.extend_from_slice(&bytes);
                    }
                }
                // Closing a Unix stream socket with unread Stats bytes can surface as Eof or ECONNRESET.
                Err(Error::Eof(_) | Error::Io(_)) => break,
                Err(e) => panic!("unexpected server read error: {e}"),
            }
        }
        received
    });

    let mut bridge =
        OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    assert_eq!(bridge.accept_info().initial_credit, 1024 * 1024);
    bridge.set_on_shutdown(dropping_tx);
    let (prefix_guard, prefix_read_rx) =
        crate::channel::test_hooks::install_frame_prefix_hook(client_raw);

    let pipe_fd = bridge.pipe_write_fd();
    write_all_raw(pipe_fd, b"PROBE");
    partial_sent_rx.recv().unwrap();
    prefix_read_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("bridge thread did not consume control frame prefix");
    drop(prefix_guard);

    let trailing = b"TRAILING-PIPE-BYTES-WITH-EXTRA-STATS";
    write_all_raw(pipe_fd, trailing);
    let start = Instant::now();
    drop(bridge);
    let elapsed = start.elapsed();

    let received = server_thread.join().unwrap();
    assert_eq!(received, trailing);
    assert!(
        elapsed < Duration::from_millis(450),
        "shutdown with trailing Stats frame took too long: {elapsed:?}"
    );
}

#[test]
fn stream_bridge_shutdown_bounds_stalled_partial_control_frame() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let client_raw = client_fd.as_raw_fd();
    let mut srv = OxsshChannel::from_owned_fd(server_fd);
    send_test_accept_and_credit(&mut srv);
    let (partial_sent_tx, partial_sent_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let server_thread = thread::spawn(move || {
        let mut probe_seen = Vec::new();
        while probe_seen.len() < 5 {
            let frame = srv.read_frame_blocking(&sys::no_interrupt).unwrap();
            if let RichRecord::StreamData { bytes } = frame.record {
                probe_seen.extend_from_slice(&bytes);
            }
        }
        assert_eq!(probe_seen, b"PROBE");

        // Write a partial Credit frame and never finish it.
        let credit_wire = encode_frame(10, 0, &RichRecord::Credit { add_bytes: 1024 }).unwrap();
        write_all_raw(srv.raw_fd(), &credit_wire[..6]);
        let _ = partial_sent_tx.send(());

        let _ = done_rx.recv();
        drop(srv);
    });

    let bridge = OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    assert_eq!(bridge.accept_info().initial_credit, 1024 * 1024);
    let (prefix_guard, prefix_read_rx) =
        crate::channel::test_hooks::install_frame_prefix_hook(client_raw);
    write_all_raw(bridge.pipe_write_fd(), b"PROBE");
    partial_sent_rx.recv().unwrap();
    prefix_read_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("bridge thread did not consume control frame prefix");
    drop(prefix_guard);

    let start = Instant::now();
    drop(bridge);
    let elapsed = start.elapsed();

    let _ = done_tx.send(());
    server_thread.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(2),
        "shutdown on stalled partial control frame hung too long: {elapsed:?}"
    );
}

#[test]
fn stream_bridge_rich_fd_only_exposed_while_acquired_and_healthy() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let mut srv = OxsshChannel::from_owned_fd(server_fd);
        send_test_accept_and_credit(&mut srv);
        let _ = done_rx.recv();
        drop(srv);
    });

    assert_eq!(unsafe { oxssh_ffi_client_rich_fd(ptr::null()) }, -1);

    let mut bridge =
        OxsshClientBridge::handshake(client_fd, None, true, &sys::no_interrupt).unwrap();
    assert!(bridge.is_healthy());
    assert_eq!(bridge.rich_fd(), -1);
    assert_eq!(unsafe { oxssh_ffi_client_rich_fd(&bridge) }, -1);

    let chan_fd = {
        let chan = bridge.acquire().unwrap();
        let fd = chan.raw_fd();
        assert!(fd >= 0);
        fd
    };
    assert_eq!(bridge.rich_fd(), chan_fd);
    assert_eq!(unsafe { oxssh_ffi_client_rich_fd(&bridge) }, chan_fd);

    bridge.release().unwrap();
    assert_eq!(bridge.rich_fd(), -1);
    assert_eq!(unsafe { oxssh_ffi_client_rich_fd(&bridge) }, -1);

    // If the acquired channel is marked bad, rich_fd() immediately returns -1.
    {
        let chan = bridge.acquire().unwrap();
        assert_eq!(chan.raw_fd(), chan_fd);
        chan.mark_bad();
    }
    assert!(!bridge.is_healthy());
    assert_eq!(bridge.rich_fd(), -1);
    assert_eq!(unsafe { oxssh_ffi_client_rich_fd(&bridge) }, -1);

    drop(bridge);
    let _ = done_tx.send(());
    server_thread.join().unwrap();
}

#[test]
fn channel_interrupt_preserves_health_before_bytes_and_marks_bad_mid_frame() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let mut client = OxsshChannel::from_owned_fd(client_fd);
    let mut server = OxsshChannel::from_owned_fd(server_fd);

    // Interrupting before any frame bytes arrive must keep the channel healthy.
    let err = client.read_frame_blocking(&|| true).unwrap_err();
    assert_eq!(err, Error::Interrupted);
    assert!(client.is_good());

    // Subsequent complete frame still decodes cleanly.
    server
        .send_record(&RichRecord::Credit { add_bytes: 4096 }, &sys::no_interrupt)
        .unwrap();
    let frame = client.read_frame_blocking(&sys::no_interrupt).unwrap();
    assert_eq!(frame.record, RichRecord::Credit { add_bytes: 4096 });
    assert!(client.is_good());

    // Write a 4-byte length prefix (20 bytes) + only 2 body bytes, then interrupt mid-frame.
    let mut partial = Vec::new();
    partial.extend_from_slice(&20u32.to_be_bytes());
    partial.extend_from_slice(&[1u8, 2u8]);
    write_all_raw(server.raw_fd(), &partial);

    let deadline = Instant::now() + Duration::from_millis(30);
    let mid_err = client
        .read_frame_blocking(&|| Instant::now() >= deadline)
        .unwrap_err();
    assert_eq!(mid_err, Error::Interrupted);
    assert!(
        !client.is_good(),
        "mid-frame interrupt must mark channel bad to prevent framing desync"
    );
}

#[test]
fn ffi_event_data_alloc_and_free_handles_spare_capacity() {
    let mut v = Vec::with_capacity(4096);
    v.extend_from_slice(b"hello-ffi-buf");
    assert!(v.capacity() > v.len());

    let (data, data_len) = vec_into_raw(v);
    assert!(!data.is_null());
    assert_eq!(data_len, 13);

    let mut ev = CEvent {
        kind: CEventKind::ObjData,
        obj_id: 1,
        offset: 0,
        has_total_len: false,
        total_len: 0,
        delivery_mode: 0,
        prio: 0,
        ok: true,
        blake3: [0u8; 32],
        data,
        data_len,
    };

    // SAFETY: `ev.data` was allocated by `vec_into_raw`.
    unsafe { oxssh_ffi_event_free(&mut ev) };
    assert!(ev.data.is_null());
    assert_eq!(ev.data_len, 0);
    assert_eq!(ev.kind, CEventKind::None);

    // Repeated (double-free) and null/empty calls must be safe no-ops.
    unsafe {
        oxssh_ffi_event_free(&mut ev);
        oxssh_ffi_event_free(ptr::null_mut());
    }
    assert!(ev.data.is_null());
    assert_eq!(ev.data_len, 0);
    assert_eq!(ev.kind, CEventKind::None);
}

#[test]
fn channel_read_frame_interrupt_mid_header_marks_bad() {
    for prefix_len in 1..=3usize {
        let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
        let mut client = OxsshChannel::from_owned_fd(client_fd);
        let server = OxsshChannel::from_owned_fd(server_fd);

        let prefix = [0u8, 0u8, 0u8];
        write_all_raw(server.raw_fd(), &prefix[..prefix_len]);

        // Allow the first recv iteration to consume the partial header, then interrupt.
        let checks = Cell::new(0usize);
        let err = client
            .read_frame_blocking(&|| {
                let n = checks.get();
                checks.set(n + 1);
                n >= 1
            })
            .unwrap_err();
        assert_eq!(err, Error::Interrupted, "prefix_len={prefix_len}");
        assert!(
            !client.is_good(),
            "mid-header ({prefix_len}-byte) interrupt must mark channel bad"
        );
    }
}

#[test]
fn channel_send_record_interrupt_at_zero_preserves_seq_and_mid_frame_marks_bad() {
    // Part 1: interrupt at 0 bytes preserves tx_seq and keeps channel healthy.
    {
        let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
        let mut client = OxsshChannel::from_owned_fd(client_fd);
        let mut server = OxsshChannel::from_owned_fd(server_fd);

        client
            .send_record(&RichRecord::Credit { add_bytes: 1 }, &sys::no_interrupt)
            .unwrap();
        let f0 = server.read_frame_blocking(&sys::no_interrupt).unwrap();
        assert_eq!(f0.seq, 0);
        assert_eq!(f0.record, RichRecord::Credit { add_bytes: 1 });

        let err = client
            .send_record(&RichRecord::Credit { add_bytes: 2 }, &|| true)
            .unwrap_err();
        assert_eq!(err, Error::Interrupted);
        assert!(client.is_good());

        client
            .send_record(&RichRecord::Credit { add_bytes: 3 }, &sys::no_interrupt)
            .unwrap();
        let f1 = server.read_frame_blocking(&sys::no_interrupt).unwrap();
        assert_eq!(f1.seq, 1, "interrupted 0-byte send must not advance tx_seq");
        assert_eq!(f1.record, RichRecord::Credit { add_bytes: 3 });
    }

    // Part 2: interrupt mid-frame (partial == true) marks channel bad.
    {
        let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
        let small_buf: libc::c_int = 4096;
        unsafe {
            let _ = libc::setsockopt(
                client_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small_buf as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                server_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&small_buf as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let mut client = OxsshChannel::from_owned_fd(client_fd);
        let _server = OxsshChannel::from_owned_fd(server_fd);

        // A full MAX_STREAM_DATA_BYTES (~256 KiB) record always sends partially into a
        // 4 KiB socket buffer, so interrupting on the second loop iteration sees partial == true.
        let big = RichRecord::StreamData {
            bytes: vec![0x42; MAX_STREAM_DATA_BYTES],
        };
        let checks = Cell::new(0usize);
        let err = client
            .send_record(&big, &|| {
                let n = checks.get();
                checks.set(n + 1);
                n >= 1
            })
            .unwrap_err();
        assert_eq!(err, Error::Interrupted);
        assert!(
            !client.is_good(),
            "mid-frame send interrupt must mark channel bad"
        );
    }
}

#[test]
fn ffi_write_err_truncates_on_utf8_char_boundary() {
    // Null buffer and zero capacity must be no-ops.
    unsafe {
        write_err(ptr::null_mut(), 16, "ignored");
        let mut byte = [0x7fi8 as c_char; 1];
        write_err(byte.as_mut_ptr(), 0, "ignored");
        assert_eq!(byte[0], 0x7fi8 as c_char);
    }

    // "a🦀b": 'a' (1 byte), '🦀' (4 bytes), 'b' (1 byte).
    let cases: &[(&str, usize, &str)] = &[
        ("a🦀b", 1, ""),
        ("a🦀b", 2, "a"),
        ("a🦀b", 3, "a"),
        ("a🦀b", 4, "a"),
        ("a🦀b", 5, "a"),
        ("a🦀b", 6, "a🦀"),
        ("a🦀b", 7, "a🦀b"),
        ("🦀x", 2, ""),
        ("🦀x", 4, ""),
        ("🦀x", 5, "🦀"),
        ("é€🦀", 2, ""),
        ("é€🦀", 3, "é"),
        ("é€🦀", 5, "é"),
        ("é€🦀", 6, "é€"),
        ("é€🦀", 9, "é€"),
        ("é€🦀", 10, "é€🦀"),
    ];

    for &(msg, cap, expected) in cases {
        let mut buf = vec![0x55i8 as c_char; cap];
        unsafe { write_err(buf.as_mut_ptr(), buf.len(), msg) };
        let got = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .expect("write_err must produce valid UTF-8");
        assert_eq!(got, expected, "msg={msg:?} cap={cap}");
    }
}

#[test]
fn ffi_client_handshake_closes_rich_fd_when_out_bridge_is_null() {
    let (client_fd, server_fd) = sys::unix_socketpair_cloexec().unwrap();
    let raw_client = client_fd.into_raw_fd();
    let mut err = [0 as c_char; 128];

    let st = unsafe {
        oxssh_ffi_client_handshake(
            raw_client,
            -1,
            true,
            None,
            ptr::null_mut(),
            ptr::null_mut(),
            err.as_mut_ptr(),
            err.len(),
        )
    };
    assert_eq!(st, FfiStatus::InvalidArg);

    // Peer must immediately observe EOF because raw_client was closed.
    let mut byte = [0u8; 1];
    let n = unsafe {
        libc::recv(
            server_fd.as_raw_fd(),
            byte.as_mut_ptr().cast(),
            byte.len(),
            0,
        )
    };
    assert_eq!(n, 0, "expected EOF on peer after null out_bridge handshake");
}

#[test]
fn encode_frame_into_truncates_dst_to_start_on_error() {
    let prefix = b"existing-prefix";

    let bad_records = [
        RichRecord::ObjOpen {
            obj_id: 5,
            total_len: Some(16),
            mode: ObjectDeliveryMode::Splice,
            codec: ObjectCodec::Raw,
            prio: 0,
            deps: vec![5],
            regen: false,
        },
        RichRecord::ObjOpen {
            obj_id: 6,
            total_len: Some(16),
            mode: ObjectDeliveryMode::Splice,
            codec: ObjectCodec::ZstdFrames { frame_size: 0 },
            prio: 0,
            deps: Vec::new(),
            regen: false,
        },
        RichRecord::StreamData {
            bytes: vec![0xaa; MAX_RICH_RECORD_BYTES],
        },
    ];

    for rec in &bad_records {
        let mut dst = prefix.to_vec();
        let err = encode_frame_into(1, 0, rec, &mut dst).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        assert_eq!(dst, prefix);
    }
}

#[test]
fn ffi_null_and_invalid_arg_paths_zero_out_pointers() {
    // 1. oxssh_ffi_chan_recv_event(NULL, ..., &ev, ...) zeroes *out_event.
    let mut ev = CEvent {
        kind: CEventKind::ObjData,
        obj_id: 99,
        offset: 123,
        has_total_len: true,
        total_len: 456,
        delivery_mode: 2,
        prio: 7,
        ok: true,
        blake3: [0xee; 32],
        data: std::ptr::dangling_mut::<u8>(),
        data_len: 42,
    };
    let mut err = [0 as c_char; 128];
    let st = unsafe {
        oxssh_ffi_chan_recv_event(
            ptr::null_mut(),
            false,
            &mut ev,
            None,
            ptr::null_mut(),
            err.as_mut_ptr(),
            err.len(),
        )
    };
    assert_eq!(st, FfiStatus::InvalidArg);
    assert_eq!(ev.kind, CEventKind::None);
    assert_eq!(ev.obj_id, 0);
    assert_eq!(ev.offset, 0);
    assert!(!ev.has_total_len);
    assert_eq!(ev.total_len, 0);
    assert_eq!(ev.delivery_mode, 0);
    assert_eq!(ev.prio, 0);
    assert!(!ev.ok);
    assert_eq!(ev.blake3, [0u8; 32]);
    assert!(ev.data.is_null());
    assert_eq!(ev.data_len, 0);
    unsafe { oxssh_ffi_event_free(&mut ev) };

    // 2. oxssh_ffi_resolve_ssh_program invalid UTF-8 zeroes *out_result.
    let mut probe = CProbeResult {
        supported: true,
        version: 9,
        has_splice: true,
        has_objects: true,
        has_fdpass: true,
        program_path: std::ptr::dangling_mut::<c_char>(),
    };
    let invalid_utf8: [c_char; 2] = [0xffu8 as c_char, 0];
    let st_probe = unsafe {
        oxssh_ffi_resolve_ssh_program(
            invalid_utf8.as_ptr(),
            &mut probe,
            err.as_mut_ptr(),
            err.len(),
        )
    };
    assert_eq!(st_probe, FfiStatus::InvalidArg);
    assert!(!probe.supported);
    assert_eq!(probe.version, 0);
    assert!(!probe.has_splice);
    assert!(!probe.has_objects);
    assert!(!probe.has_fdpass);
    assert!(probe.program_path.is_null());

    // 3. oxssh_ffi_client_accept_info(NULL, &info) zeroes *out_info.
    let mut info = CAcceptInfo {
        version: 9,
        has_splice: true,
        has_objects: true,
        has_fdpass: true,
        max_tx_ram: 1,
        max_rx_ram: 2,
        path_count: 3,
        initial_credit: 4,
    };
    unsafe { oxssh_ffi_client_accept_info(ptr::null(), &mut info) };
    assert_eq!(info.version, 0);
    assert!(!info.has_splice);
    assert!(!info.has_objects);
    assert!(!info.has_fdpass);
    assert_eq!(info.max_tx_ram, 0);
    assert_eq!(info.max_rx_ram, 0);
    assert_eq!(info.path_count, 0);
    assert_eq!(info.initial_credit, 0);
}
