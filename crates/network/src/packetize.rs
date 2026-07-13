//! Splitting encoded frames into encrypted UDP datagrams.

use screenshare_core::codec::EncodedFrame;
use screenshare_core::crypto::{stream_nonce, SessionKeys};
use screenshare_core::wire::{
    FrameHeader, PacketHeader, CHANNEL_VIDEO, FLAG_KEYFRAME, FRAME_HEADER_LEN, HEADER_LEN,
};
use screenshare_core::{MAX_CHUNK_PAYLOAD, PROTOCOL_VERSION};

/// Split an [`EncodedFrame`] into ready-to-send UDP datagrams.
///
/// Layout per packet: 16-byte cleartext [`PacketHeader`] followed by the
/// AEAD-sealed chunk payload. Chunk 0's plaintext begins with the 8-byte
/// [`FrameHeader`] (width/height) so resolution changes travel in-band.
///
/// Each chunk is sealed with `keys.seal(stream_nonce(channel, frame_seq,
/// chunk_index), chunk, aad = the 16 header bytes)`, binding the ciphertext
/// to its exact position in the stream: a datagram whose header was altered
/// in flight fails authentication on the receiver.
///
/// # Panics
///
/// Panics if the frame would need more than `u16::MAX` chunks (~78 MiB); the
/// encoder never produces frames anywhere near that size.
pub fn packetize(frame: &EncodedFrame, keys: &SessionKeys) -> Vec<Vec<u8>> {
    // Full plaintext: frame header, then the encoded bytes. Chunking this
    // buffer guarantees chunk 0 starts with the frame header and every
    // chunk's plaintext stays within MAX_CHUNK_PAYLOAD.
    let mut plaintext = Vec::with_capacity(FRAME_HEADER_LEN + frame.data.len());
    let mut frame_header = [0u8; FRAME_HEADER_LEN];
    FrameHeader {
        width: frame.width,
        height: frame.height,
    }
    .write_to(&mut frame_header);
    plaintext.extend_from_slice(&frame_header);
    plaintext.extend_from_slice(&frame.data);

    let chunk_count = plaintext.len().div_ceil(MAX_CHUNK_PAYLOAD);
    assert!(
        chunk_count <= u16::MAX as usize,
        "frame too large to packetize: {chunk_count} chunks"
    );
    let chunk_count = chunk_count as u16;
    let flags = if frame.keyframe { FLAG_KEYFRAME } else { 0 };

    let mut packets = Vec::with_capacity(chunk_count as usize);
    for (index, chunk) in plaintext.chunks(MAX_CHUNK_PAYLOAD).enumerate() {
        let chunk_index = index as u16;
        let header = PacketHeader {
            version: PROTOCOL_VERSION as u8,
            flags,
            codec: frame.codec as u8,
            channel: CHANNEL_VIDEO,
            frame_seq: frame.sequence,
            chunk_index,
            chunk_count,
        };
        let mut packet = vec![0u8; HEADER_LEN];
        header.write_to(&mut packet);
        let nonce = stream_nonce(CHANNEL_VIDEO, frame.sequence, chunk_index);
        let sealed = keys.seal(&nonce, chunk, &packet[..HEADER_LEN]);
        packet.extend_from_slice(&sealed);
        packets.push(packet);
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::key_pair;
    use screenshare_core::codec::CodecKind;

    fn frame(data_len: usize, keyframe: bool, sequence: u32) -> EncodedFrame {
        EncodedFrame {
            codec: CodecKind::Lz4Delta,
            sequence,
            keyframe,
            width: 1920,
            height: 1080,
            data: (0..data_len).map(|i| i as u8).collect(),
        }
    }

    #[test]
    fn multi_chunk_headers_and_sizes() {
        let (_client, host) = key_pair();
        let f = frame(100_000, true, 7);
        let packets = packetize(&f, &host);

        let expected = (100_000 + FRAME_HEADER_LEN).div_ceil(MAX_CHUNK_PAYLOAD);
        assert_eq!(packets.len(), expected);
        for (i, packet) in packets.iter().enumerate() {
            let header = PacketHeader::parse(packet).unwrap();
            assert_eq!(header.version, PROTOCOL_VERSION as u8);
            assert_eq!(header.channel, CHANNEL_VIDEO);
            assert_eq!(header.frame_seq, 7);
            assert_eq!(header.chunk_index as usize, i);
            assert_eq!(header.chunk_count as usize, expected);
            assert!(header.keyframe());
            // Header + chunk plaintext + 16-byte AEAD tag.
            assert!(packet.len() <= HEADER_LEN + MAX_CHUNK_PAYLOAD + 16);
            assert!(packet.len() > HEADER_LEN + 16);
        }
    }

    #[test]
    fn tiny_frame_is_single_chunk() {
        let (_client, host) = key_pair();
        let packets = packetize(&frame(10, false, 0), &host);
        assert_eq!(packets.len(), 1);
        let header = PacketHeader::parse(&packets[0]).unwrap();
        assert_eq!(header.chunk_count, 1);
        assert!(!header.keyframe());
    }

    #[test]
    fn empty_frame_still_carries_frame_header() {
        let (_client, host) = key_pair();
        let packets = packetize(&frame(0, true, 1), &host);
        assert_eq!(packets.len(), 1);
        // 16-byte header + sealed(8-byte frame header) + 16-byte tag.
        assert_eq!(packets[0].len(), HEADER_LEN + FRAME_HEADER_LEN + 16);
    }
}
