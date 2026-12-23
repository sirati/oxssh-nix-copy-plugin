use std::thread;

use crate::bridge::OxsshClientBridge;
use crate::channel::OxsshChannel;
use crate::error::Error;
use crate::protocol::{
    APP_TRANSPORT_VERSION, ObjectCodec, ObjectDeliveryMode, RichRecord, decode_frame_body,
    encode_frame, parse_capability_line,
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

    let server_thread = thread::spawn(move || {
        let mut srv = OxsshChannel::from_owned_fd(server_fd);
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
