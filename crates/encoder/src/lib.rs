//! Video encoders. Phase 1: LZ4 delta codec.
//!
//! [`Lz4DeltaEncoder`] is the pure-Rust Phase-1 codec: each frame is packed
//! to tight BGRA, XORed byte-wise against the previous packed frame, and the
//! XOR residue is LZ4-compressed. On mostly-static desktop content the
//! residue is overwhelmingly zeros, which LZ4 collapses to almost nothing.
//! Keyframes (LZ4 of the full packed frame) are emitted on stream start, on
//! request, on dimension changes, and periodically as a loss-recovery
//! backstop.

use lz4_flex::compress_prepend_size;
use screenshare_core::codec::{CodecKind, EncodedFrame, VideoEncoder};
use screenshare_core::frame::RawFrame;
use screenshare_core::CoreError;

/// A keyframe is emitted automatically once every this many frames, even if
/// none was requested. This bounds how long a receiver that lost packets can
/// be stuck without a decodable reference (at 30 fps: at most ~10 s).
pub const KEYFRAME_INTERVAL: u32 = 300;

/// LZ4 delta encoder. One instance per stream; owns its reference state.
///
/// Streaming path: the packed-frame and XOR scratch buffers are reused
/// across calls, so steady-state encoding performs no per-frame heap
/// allocations beyond the compressed output `Vec` handed to the caller.
pub struct Lz4DeltaEncoder {
    /// Previous frame, packed BGRA (stride == width * 4). Valid only when
    /// `have_reference` is true.
    prev: Vec<u8>,
    /// Scratch: current frame packed BGRA. Swapped into `prev` after encode.
    cur: Vec<u8>,
    /// Scratch: byte-wise XOR of `cur` against `prev`.
    xor: Vec<u8>,
    /// Dimensions of `prev`.
    width: u32,
    height: u32,
    /// True once at least one frame has been encoded.
    have_reference: bool,
    /// Monotonic frame counter, assigned to each `EncodedFrame`.
    sequence: u32,
    /// Frames encoded since the last keyframe (the keyframe itself counts
    /// as one), driving the periodic-keyframe backstop.
    frames_since_keyframe: u32,
}

impl Lz4DeltaEncoder {
    pub fn new() -> Self {
        Self {
            prev: Vec::new(),
            cur: Vec::new(),
            xor: Vec::new(),
            width: 0,
            height: 0,
            have_reference: false,
            sequence: 0,
            frames_since_keyframe: 0,
        }
    }
}

impl Default for Lz4DeltaEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoEncoder for Lz4DeltaEncoder {
    fn codec(&self) -> CodecKind {
        CodecKind::Lz4Delta
    }

    fn encode(
        &mut self,
        frame: &RawFrame,
        force_keyframe: bool,
    ) -> Result<EncodedFrame, CoreError> {
        let row_bytes = frame.width as usize * frame.format.bytes_per_pixel();
        if frame.stride < row_bytes {
            return Err(CoreError::MalformedPacket("frame stride smaller than row"));
        }
        if frame.data.len() < frame.stride * frame.height as usize {
            return Err(CoreError::MalformedPacket(
                "frame data shorter than stride * height",
            ));
        }

        // Pack the frame (strip row padding) into the reused scratch buffer.
        self.cur.clear();
        self.cur.reserve(row_bytes * frame.height as usize);
        for row in frame.rows() {
            self.cur.extend_from_slice(row);
        }

        let dims_changed = frame.width != self.width || frame.height != self.height;
        let keyframe = force_keyframe
            || !self.have_reference
            || dims_changed
            || self.frames_since_keyframe >= KEYFRAME_INTERVAL;

        let data = if keyframe {
            compress_prepend_size(&self.cur)
        } else {
            // Byte-wise XOR against the previous packed frame. Unchanged
            // regions become zero runs, which LZ4 compresses extremely well.
            self.xor.clear();
            self.xor
                .extend(self.cur.iter().zip(&self.prev).map(|(c, p)| c ^ p));
            compress_prepend_size(&self.xor)
        };

        // Update reference state: current becomes previous (buffer swap, no
        // allocation).
        std::mem::swap(&mut self.prev, &mut self.cur);
        self.width = frame.width;
        self.height = frame.height;
        self.have_reference = true;

        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        self.frames_since_keyframe = if keyframe {
            1
        } else {
            self.frames_since_keyframe + 1
        };

        Ok(EncodedFrame {
            codec: CodecKind::Lz4Delta,
            sequence,
            keyframe,
            width: frame.width,
            height: frame.height,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use screenshare_core::frame::PixelFormat;

    fn frame(width: u32, height: u32, seed: u8) -> RawFrame {
        let stride = width as usize * 4;
        let mut data = vec![0u8; stride * height as usize];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
        }
        RawFrame {
            width,
            height,
            format: PixelFormat::Bgra8,
            stride,
            data,
            timestamp_us: 0,
        }
    }

    #[test]
    fn first_frame_is_keyframe_and_sequence_increments() {
        let mut enc = Lz4DeltaEncoder::new();
        let f = frame(16, 8, 1);
        let a = enc.encode(&f, false).unwrap();
        let b = enc.encode(&f, false).unwrap();
        assert!(a.keyframe);
        assert!(!b.keyframe);
        assert_eq!(a.sequence, 0);
        assert_eq!(b.sequence, 1);
        assert_eq!(a.codec, CodecKind::Lz4Delta);
    }

    #[test]
    fn force_keyframe_is_honored() {
        let mut enc = Lz4DeltaEncoder::new();
        let f = frame(16, 8, 1);
        enc.encode(&f, false).unwrap();
        let forced = enc.encode(&f, true).unwrap();
        assert!(forced.keyframe);
    }

    #[test]
    fn dimension_change_forces_keyframe() {
        let mut enc = Lz4DeltaEncoder::new();
        enc.encode(&frame(16, 8, 1), false).unwrap();
        let changed = enc.encode(&frame(8, 8, 1), false).unwrap();
        assert!(changed.keyframe);
        assert_eq!(changed.width, 8);
    }

    #[test]
    fn periodic_keyframe_every_interval() {
        let mut enc = Lz4DeltaEncoder::new();
        let f = frame(8, 8, 3);
        for i in 0..(KEYFRAME_INTERVAL * 2 + 1) {
            let out = enc.encode(&f, false).unwrap();
            let expect_key = i % KEYFRAME_INTERVAL == 0;
            assert_eq!(out.keyframe, expect_key, "frame {i}");
        }
    }

    #[test]
    fn short_buffer_is_rejected() {
        let mut enc = Lz4DeltaEncoder::new();
        let mut f = frame(16, 8, 1);
        f.data.truncate(f.data.len() - 1);
        assert!(enc.encode(&f, false).is_err());
    }
}
