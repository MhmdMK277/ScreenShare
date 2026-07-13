//! End-to-end packetize → reassemble roundtrips through the public API.

use rand::seq::SliceRandom;
use screenshare_core::codec::{CodecKind, EncodedFrame};
use screenshare_core::crypto::{Keypair, SessionKeys};
use screenshare_core::wire::HEADER_LEN;
use screenshare_network::{packetize, Reassembler, ReassemblyEvent};

/// Derive a matching (client, host) pair of session keys, the same way the
/// real handshake does.
fn key_pair() -> (SessionKeys, SessionKeys) {
    let client = Keypair::generate();
    let host = Keypair::generate();
    let client_pub = client.public;
    let host_pub = host.public;
    (
        client.into_session(&host_pub, true),
        host.into_session(&client_pub, false),
    )
}

fn frame(data_len: usize, keyframe: bool, sequence: u32) -> EncodedFrame {
    EncodedFrame {
        codec: CodecKind::Lz4Delta,
        sequence,
        keyframe,
        width: 2560,
        height: 1440,
        data: (0..data_len).map(|i| (i * 31) as u8).collect(),
    }
}

fn assert_same(a: &EncodedFrame, b: &EncodedFrame) {
    assert_eq!(a.codec, b.codec);
    assert_eq!(a.sequence, b.sequence);
    assert_eq!(a.keyframe, b.keyframe);
    assert_eq!(a.width, b.width);
    assert_eq!(a.height, b.height);
    assert_eq!(a.data, b.data);
}

#[test]
fn multi_chunk_roundtrip_shuffled() {
    let (client, host) = key_pair();
    let mut reassembler = Reassembler::new(client);
    let original = frame(100 * 1024, true, 5);
    let mut packets = packetize(&original, &host);
    assert!(packets.len() > 10);
    packets.shuffle(&mut rand::thread_rng());

    let mut delivered = None;
    for packet in &packets {
        if let Some(event) = reassembler.push(packet).unwrap() {
            match event {
                ReassemblyEvent::Frame(f) => {
                    assert!(delivered.is_none(), "frame delivered twice");
                    delivered = Some(f);
                }
                ReassemblyEvent::NeedKeyframe => panic!("unexpected NeedKeyframe"),
            }
        }
    }
    assert_same(&delivered.expect("frame delivered"), &original);
    assert_eq!(reassembler.in_flight(), 0);
}

#[test]
fn single_chunk_roundtrip() {
    let (client, host) = key_pair();
    let mut reassembler = Reassembler::new(client);
    let original = frame(100, true, 0);
    let packets = packetize(&original, &host);
    assert_eq!(packets.len(), 1);
    match reassembler.push(&packets[0]).unwrap() {
        Some(ReassemblyEvent::Frame(f)) => assert_same(&f, &original),
        other => panic!("expected frame, got {other:?}"),
    }
}

#[test]
fn tampered_datagram_dropped_without_breaking_stream() {
    let (client, host) = key_pair();
    let mut reassembler = Reassembler::new(client);

    let mut packets = packetize(&frame(100, true, 0), &host);
    packets[0][HEADER_LEN] ^= 0xFF; // flip a ciphertext byte
    assert!(reassembler.push(&packets[0]).unwrap().is_none());
    assert_eq!(reassembler.auth_failures(), 1);
    assert_eq!(reassembler.in_flight(), 0, "forged packet must not buffer");

    // The next (intact) frame still comes through.
    let next = frame(5000, true, 1);
    let mut delivered = None;
    for packet in packetize(&next, &host) {
        if let Some(ReassemblyEvent::Frame(f)) = reassembler.push(&packet).unwrap() {
            delivered = Some(f);
        }
    }
    assert_same(&delivered.expect("frame delivered"), &next);
}

#[test]
fn interleaved_frames_reassemble_out_of_order() {
    let (client, host) = key_pair();
    let mut reassembler = Reassembler::new(client);

    // Interleave the datagrams of two multi-chunk delta frames, oldest
    // chunk last. (Deltas: discarding a partial keyframe would rightly
    // withhold the completed frame and request a fresh keyframe instead.)
    let first = frame(4000, false, 1);
    let second = frame(4000, false, 2);
    let first_packets = packetize(&first, &host);
    let second_packets = packetize(&second, &host);

    let mut delivered = Vec::new();
    // All of frame 1 except its first chunk, then all of frame 2, then the
    // straggler — frame 2 completing discards the still-partial frame 1.
    for packet in first_packets[1..]
        .iter()
        .chain(&second_packets)
        .chain(std::iter::once(&first_packets[0]))
    {
        if let Some(ReassemblyEvent::Frame(f)) = reassembler.push(packet).unwrap() {
            delivered.push(f);
        }
    }
    assert_eq!(delivered.len(), 1, "superseded frame must not be delivered");
    assert_same(&delivered[0], &second);
}
