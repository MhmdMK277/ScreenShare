//! Reassembling encrypted UDP datagrams into complete frames.

use std::sync::Arc;

use screenshare_core::codec::{CodecKind, EncodedFrame};
use screenshare_core::crypto::{stream_nonce, SessionKeys};
use screenshare_core::wire::{
    FrameHeader, PacketHeader, CHANNEL_VIDEO, FLAG_KEYFRAME, FRAME_HEADER_LEN, HEADER_LEN,
};
use screenshare_core::{CoreError, PROTOCOL_VERSION};

use crate::NetworkError;

/// Maximum number of partially received frames kept in flight.
pub const MAX_IN_FLIGHT_FRAMES: usize = 8;

/// Upper bound on chunks per frame. Bounds buffering even if an
/// authenticated peer misbehaves (4096 * 1200 B ≈ 4.7 MiB per frame).
pub const MAX_CHUNKS_PER_FRAME: u16 = 4096;

/// After this many consecutively dropped frames the decoder's reference
/// state is presumed unrecoverable and a keyframe is requested.
pub const NEED_KEYFRAME_DROP_THRESHOLD: u32 = 30;

#[derive(Debug)]
pub enum ReassemblyEvent {
    /// A frame was fully received and authenticated.
    Frame(EncodedFrame),
    /// Loss broke the decode chain; the caller should send
    /// `ControlMessage::RequestKeyframe`.
    NeedKeyframe,
}

#[derive(Debug)]
struct PartialFrame {
    seq: u32,
    codec: u8,
    flags: u8,
    chunk_count: u16,
    received: u16,
    chunks: Vec<Option<Vec<u8>>>,
}

impl PartialFrame {
    fn keyframe(&self) -> bool {
        self.flags & FLAG_KEYFRAME != 0
    }
}

/// Rebuilds [`EncodedFrame`]s from datagrams produced by
/// [`crate::packetize`], tolerating loss, reordering, and forgery.
///
/// Unauthenticated datagrams are counted and dropped without allocating any
/// per-frame state, so off-path garbage cannot exhaust memory.
pub struct Reassembler {
    keys: Arc<SessionKeys>,
    /// Unordered; at most [`MAX_IN_FLIGHT_FRAMES`] entries.
    partials: Vec<PartialFrame>,
    last_delivered: Option<u32>,
    /// A keyframe was discarded (or too many consecutive drops occurred), so
    /// delta frames cannot decode until a fresh keyframe is delivered.
    keyframe_lost: bool,
    /// `NeedKeyframe` already emitted for the current loss episode.
    need_keyframe_emitted: bool,
    consecutive_drops: u32,
    auth_failures: u64,
}

impl Reassembler {
    pub fn new(keys: impl Into<Arc<SessionKeys>>) -> Self {
        Reassembler {
            keys: keys.into(),
            partials: Vec::new(),
            last_delivered: None,
            keyframe_lost: false,
            need_keyframe_emitted: false,
            consecutive_drops: 0,
            auth_failures: 0,
        }
    }

    /// Datagrams dropped because AEAD authentication failed.
    pub fn auth_failures(&self) -> u64 {
        self.auth_failures
    }

    /// Number of partially received frames currently buffered.
    pub fn in_flight(&self) -> usize {
        self.partials.len()
    }

    /// Feed one received datagram; may complete a frame.
    ///
    /// Malformed, stale, or forged datagrams are dropped (`Ok(None)`) — only
    /// authenticated-but-nonsensical frame contents are an error.
    pub fn push(&mut self, datagram: &[u8]) -> Result<Option<ReassemblyEvent>, NetworkError> {
        let header = match PacketHeader::parse(datagram) {
            Ok(header) => header,
            Err(err) => {
                tracing::warn!(%err, "dropping malformed datagram");
                return Ok(None);
            }
        };
        if header.version != PROTOCOL_VERSION as u8 {
            tracing::warn!(
                version = header.version,
                "dropping datagram: wrong protocol version"
            );
            return Ok(None);
        }
        if header.channel != CHANNEL_VIDEO {
            tracing::warn!(
                channel = header.channel,
                "dropping datagram: unexpected channel"
            );
            return Ok(None);
        }

        // Authenticate before buffering anything: the header is the AAD, so
        // a forged or tampered packet cannot create reassembly state.
        let (aad, ciphertext) = datagram.split_at(HEADER_LEN);
        let nonce = stream_nonce(header.channel, header.frame_seq, header.chunk_index);
        let chunk = match self.keys.open(&nonce, ciphertext, aad) {
            Ok(plaintext) => plaintext,
            Err(_) => {
                self.auth_failures += 1;
                tracing::warn!(
                    frame_seq = header.frame_seq,
                    chunk_index = header.chunk_index,
                    total = self.auth_failures,
                    "dropping datagram: authentication failed"
                );
                return Ok(None);
            }
        };

        if header.chunk_count == 0
            || header.chunk_count > MAX_CHUNKS_PER_FRAME
            || header.chunk_index >= header.chunk_count
        {
            tracing::warn!(
                chunk_index = header.chunk_index,
                chunk_count = header.chunk_count,
                "dropping datagram: implausible chunk coordinates"
            );
            return Ok(None);
        }
        if let Some(delivered) = self.last_delivered {
            if !seq_newer(header.frame_seq, delivered) {
                // Duplicate or superseded frame; already handled.
                return Ok(None);
            }
        }

        let slot = match self.partials.iter().position(|p| p.seq == header.frame_seq) {
            Some(i) => {
                let existing = &self.partials[i];
                if existing.chunk_count != header.chunk_count
                    || existing.codec != header.codec
                    || existing.flags != header.flags
                {
                    tracing::warn!(
                        frame_seq = header.frame_seq,
                        "dropping datagram: inconsistent with buffered frame"
                    );
                    return Ok(None);
                }
                i
            }
            None => {
                if self.partials.len() >= MAX_IN_FLIGHT_FRAMES {
                    self.evict_oldest();
                }
                self.partials.push(PartialFrame {
                    seq: header.frame_seq,
                    codec: header.codec,
                    flags: header.flags,
                    chunk_count: header.chunk_count,
                    received: 0,
                    chunks: vec![None; header.chunk_count as usize],
                });
                self.partials.len() - 1
            }
        };

        let partial = &mut self.partials[slot];
        let index = header.chunk_index as usize;
        if partial.chunks[index].is_none() {
            partial.chunks[index] = Some(chunk);
            partial.received += 1;
        }
        if partial.received < partial.chunk_count {
            return Ok(self.maybe_emit_need_keyframe());
        }

        // Frame complete: discard anything older, then decide what to emit.
        let done = self.partials.swap_remove(slot);
        self.discard_older_than(done.seq);
        let frame = assemble(done)?;
        self.last_delivered = Some(frame.sequence);

        if frame.keyframe {
            self.keyframe_lost = false;
            self.need_keyframe_emitted = false;
            self.consecutive_drops = 0;
            return Ok(Some(ReassemblyEvent::Frame(frame)));
        }
        if self.keyframe_lost {
            // Delta frame with a broken reference chain: undecodable.
            tracing::debug!(seq = frame.sequence, "discarding undecodable delta frame");
            return Ok(self.maybe_emit_need_keyframe());
        }
        self.consecutive_drops = 0;
        Ok(Some(ReassemblyEvent::Frame(frame)))
    }

    /// Drop the oldest partial to stay within [`MAX_IN_FLIGHT_FRAMES`].
    fn evict_oldest(&mut self) {
        let mut oldest = 0;
        for i in 1..self.partials.len() {
            if seq_newer(self.partials[oldest].seq, self.partials[i].seq) {
                oldest = i;
            }
        }
        let evicted = self.partials.swap_remove(oldest);
        tracing::debug!(
            seq = evicted.seq,
            "evicting oldest partial frame (in-flight cap)"
        );
        self.note_drops(1, evicted.keyframe());
    }

    /// Discard incomplete frames older than `seq` (a newer frame completed).
    fn discard_older_than(&mut self, seq: u32) {
        let mut dropped = 0u32;
        let mut dropped_keyframe = false;
        self.partials.retain(|p| {
            if seq_newer(seq, p.seq) {
                dropped += 1;
                dropped_keyframe |= p.keyframe();
                false
            } else {
                true
            }
        });
        if dropped > 0 {
            tracing::debug!(dropped, newest = seq, "discarded superseded partial frames");
            self.note_drops(dropped, dropped_keyframe);
        }
    }

    fn note_drops(&mut self, count: u32, includes_keyframe: bool) {
        self.consecutive_drops += count;
        if includes_keyframe || self.consecutive_drops >= NEED_KEYFRAME_DROP_THRESHOLD {
            self.keyframe_lost = true;
        }
    }

    /// Emit `NeedKeyframe` at most once per loss episode.
    fn maybe_emit_need_keyframe(&mut self) -> Option<ReassemblyEvent> {
        if self.keyframe_lost && !self.need_keyframe_emitted {
            self.need_keyframe_emitted = true;
            Some(ReassemblyEvent::NeedKeyframe)
        } else {
            None
        }
    }
}

/// Concatenate a complete frame's chunks, strip the leading frame header.
fn assemble(partial: PartialFrame) -> Result<EncodedFrame, NetworkError> {
    let keyframe = partial.keyframe();
    let total: usize = partial
        .chunks
        .iter()
        .map(|c| c.as_ref().map_or(0, Vec::len))
        .sum();
    let mut data = Vec::with_capacity(total);
    for chunk in partial.chunks {
        data.extend_from_slice(&chunk.expect("complete frame has all chunks"));
    }
    if data.len() < FRAME_HEADER_LEN {
        return Err(NetworkError::Core(CoreError::MalformedPacket(
            "frame shorter than its frame header",
        )));
    }
    let frame_header = FrameHeader::parse(&data)?;
    data.drain(..FRAME_HEADER_LEN);
    Ok(EncodedFrame {
        codec: CodecKind::from_u8(partial.codec)?,
        sequence: partial.seq,
        keyframe,
        width: frame_header.width,
        height: frame_header.height,
        data,
    })
}

/// RFC 1982-style serial comparison: is `a` newer than `b` modulo 2^32?
fn seq_newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

// Shuffled/tampered roundtrip coverage lives in `tests/roundtrip.rs`; the
// tests here exercise the loss/skew policy.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::packetize::packetize;
    use crate::testutil::key_pair;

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
    fn newer_completion_discards_older_partial() {
        let (client, host) = key_pair();
        let mut reassembler = Reassembler::new(client);

        // Frame 10 (delta, 2 chunks): feed only chunk 0.
        let partial_packets = packetize(&frame(2000, false, 10), &host);
        assert_eq!(partial_packets.len(), 2);
        assert!(reassembler.push(&partial_packets[0]).unwrap().is_none());
        assert_eq!(reassembler.in_flight(), 1);

        // Frame 11 (delta, single chunk) completes: 10 is discarded.
        let newer = frame(100, false, 11);
        match reassembler.push(&packetize(&newer, &host)[0]).unwrap() {
            Some(ReassemblyEvent::Frame(f)) => assert_same(&f, &newer),
            other => panic!("expected frame, got {other:?}"),
        }
        assert_eq!(reassembler.in_flight(), 0);

        // Frame 10's late chunk is now stale and ignored.
        assert!(reassembler.push(&partial_packets[1]).unwrap().is_none());
        assert_eq!(reassembler.in_flight(), 0);
    }

    #[test]
    fn discarded_keyframe_signals_need_keyframe() {
        let (client, host) = key_pair();
        let mut reassembler = Reassembler::new(client);

        // Keyframe 10 (2 chunks): only chunk 0 arrives.
        let keyframe_packets = packetize(&frame(2000, true, 10), &host);
        assert!(reassembler.push(&keyframe_packets[0]).unwrap().is_none());

        // Delta 11 completes → keyframe 10 discarded → NeedKeyframe (the
        // delta is undecodable and withheld).
        match reassembler
            .push(&packetize(&frame(100, false, 11), &host)[0])
            .unwrap()
        {
            Some(ReassemblyEvent::NeedKeyframe) => {}
            other => panic!("expected NeedKeyframe, got {other:?}"),
        }

        // Further undecodable deltas stay silent (no request spam).
        assert!(reassembler
            .push(&packetize(&frame(100, false, 12), &host)[0])
            .unwrap()
            .is_none());

        // A fresh keyframe recovers the stream.
        let recovery = frame(100, true, 13);
        match reassembler.push(&packetize(&recovery, &host)[0]).unwrap() {
            Some(ReassemblyEvent::Frame(f)) => assert_same(&f, &recovery),
            other => panic!("expected frame, got {other:?}"),
        }

        // And deltas after it flow normally again.
        let after = frame(100, false, 14);
        match reassembler.push(&packetize(&after, &host)[0]).unwrap() {
            Some(ReassemblyEvent::Frame(f)) => assert_same(&f, &after),
            other => panic!("expected frame, got {other:?}"),
        }
    }

    #[test]
    fn sustained_eviction_triggers_need_keyframe() {
        let (client, host) = key_pair();
        let mut reassembler = Reassembler::new(client);

        // Feed only chunk 0 of 2-chunk delta frames. Once the in-flight cap
        // is hit, each new frame evicts the oldest; the 30th consecutive
        // drop crosses the threshold.
        let mut need_keyframe_at = None;
        for seq in 0..40u32 {
            let packets = packetize(&frame(2000, false, seq), &host);
            if let Some(event) = reassembler.push(&packets[0]).unwrap() {
                match event {
                    ReassemblyEvent::NeedKeyframe => {
                        assert!(need_keyframe_at.is_none(), "emitted more than once");
                        need_keyframe_at = Some(seq);
                    }
                    ReassemblyEvent::Frame(_) => panic!("no frame should complete"),
                }
            }
        }
        // Frames 0..8 fill the window; frame 8+k evicts frame k. Drop #30
        // happens when frame 37 evicts frame 29.
        assert_eq!(need_keyframe_at, Some(37));
        assert!(reassembler.in_flight() <= MAX_IN_FLIGHT_FRAMES);
    }

    #[test]
    fn oversized_chunk_count_rejected() {
        let (client, host) = key_pair();
        let mut reassembler = Reassembler::new(client);

        // Hand-craft an authenticated packet claiming 5000 chunks.
        let header = PacketHeader {
            version: PROTOCOL_VERSION as u8,
            flags: 0,
            codec: 0,
            channel: CHANNEL_VIDEO,
            frame_seq: 1,
            chunk_index: 0,
            chunk_count: MAX_CHUNKS_PER_FRAME + 904,
        };
        let mut packet = vec![0u8; HEADER_LEN];
        header.write_to(&mut packet);
        let nonce = stream_nonce(CHANNEL_VIDEO, 1, 0);
        let sealed = host.seal(&nonce, &[0u8; 64], &packet[..HEADER_LEN]);
        packet.extend_from_slice(&sealed);

        assert!(reassembler.push(&packet).unwrap().is_none());
        assert_eq!(reassembler.in_flight(), 0);
    }

    #[test]
    fn seq_newer_wraps() {
        assert!(seq_newer(1, 0));
        assert!(!seq_newer(0, 1));
        assert!(!seq_newer(5, 5));
        assert!(seq_newer(0, u32::MAX)); // wrap-around
        assert!(!seq_newer(u32::MAX, 0));
    }
}
