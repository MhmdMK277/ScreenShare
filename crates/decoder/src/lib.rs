//! Video decoders. Phase 1: LZ4 delta codec.
//!
//! [`Lz4DeltaDecoder`] mirrors the encoder in `screenshare-encoder`:
//! keyframes are LZ4-compressed packed BGRA and decode standalone; delta
//! frames are the LZ4-compressed byte-wise XOR against the previous frame
//! and are applied to the retained reference in place.
//!
//! All input is treated as untrusted network data: malformed or oversized
//! payloads yield [`CoreError::MalformedPacket`], never a panic, and the
//! declared decompressed size is checked against a hard cap before any
//! allocation happens.

use screenshare_core::codec::{CodecKind, EncodedFrame, VideoDecoder};
use screenshare_core::frame::{PixelFormat, RawFrame};
use screenshare_core::CoreError;

/// Hard upper bound on the decompressed size of a single frame. Anything
/// larger is rejected before allocation. 512 MB comfortably exceeds any
/// realistic desktop frame (an 8K BGRA frame is ~132 MB) while bounding the
/// damage a hostile size prefix can do.
const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Decompress a `compress_prepend_size` payload into `out`, validating the
/// declared size against [`MAX_DECOMPRESSED_BYTES`] before allocating.
fn decompress_capped(payload: &[u8], out: &mut Vec<u8>) -> Result<(), CoreError> {
    let prefix: [u8; 4] =
        payload
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(CoreError::MalformedPacket(
                "payload shorter than size prefix",
            ))?;
    let size = u32::from_le_bytes(prefix) as usize;
    if size > MAX_DECOMPRESSED_BYTES {
        return Err(CoreError::MalformedPacket(
            "declared decompressed size exceeds cap",
        ));
    }
    out.resize(size, 0);
    let written = lz4_flex::decompress_into(&payload[4..], out)
        .map_err(|_| CoreError::MalformedPacket("lz4 decompression failed"))?;
    if written != size {
        return Err(CoreError::MalformedPacket(
            "decompressed size does not match prefix",
        ));
    }
    Ok(())
}

/// LZ4 delta decoder. One instance per stream; owns its reference state.
///
/// Returns `Ok(None)` for delta frames that arrive without a usable
/// reference (nothing decoded yet, or the stream dimensions changed); the
/// caller should request a keyframe. The decompression scratch buffer is
/// reused across calls.
pub struct Lz4DeltaDecoder {
    /// Last decoded frame, packed BGRA (stride == width * 4). Valid only
    /// when `have_reference` is true.
    reference: Vec<u8>,
    /// Dimensions of `reference`.
    width: u32,
    height: u32,
    have_reference: bool,
    /// Scratch buffer for decompressed payloads, reused across calls.
    scratch: Vec<u8>,
}

impl Lz4DeltaDecoder {
    pub fn new() -> Self {
        Self {
            reference: Vec::new(),
            width: 0,
            height: 0,
            have_reference: false,
            scratch: Vec::new(),
        }
    }

    fn output_frame(&self) -> RawFrame {
        RawFrame {
            width: self.width,
            height: self.height,
            format: PixelFormat::Bgra8,
            stride: self.width as usize * 4,
            data: self.reference.clone(),
            timestamp_us: 0,
        }
    }
}

impl Default for Lz4DeltaDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoDecoder for Lz4DeltaDecoder {
    fn codec(&self) -> CodecKind {
        CodecKind::Lz4Delta
    }

    fn decode(&mut self, frame: &EncodedFrame) -> Result<Option<RawFrame>, CoreError> {
        if frame.codec != CodecKind::Lz4Delta {
            return Err(CoreError::MalformedPacket("frame is not Lz4Delta"));
        }

        // Expected packed size for the advertised dimensions, computed with
        // checked math so hostile dimensions cannot overflow.
        let expected = (frame.width as u64)
            .checked_mul(frame.height as u64)
            .and_then(|px| px.checked_mul(4))
            .filter(|&bytes| bytes <= MAX_DECOMPRESSED_BYTES as u64)
            .ok_or(CoreError::MalformedPacket(
                "frame dimensions exceed size cap",
            ))?;

        if frame.keyframe {
            decompress_capped(&frame.data, &mut self.scratch)?;
            if self.scratch.len() as u64 != expected {
                return Err(CoreError::MalformedPacket(
                    "keyframe size does not match dimensions",
                ));
            }
            self.reference.clear();
            self.reference.extend_from_slice(&self.scratch);
            self.width = frame.width;
            self.height = frame.height;
            self.have_reference = true;
            return Ok(Some(self.output_frame()));
        }

        // Delta frame: without a matching reference we cannot decode it;
        // signal the caller to request a keyframe.
        if !self.have_reference || frame.width != self.width || frame.height != self.height {
            return Ok(None);
        }

        decompress_capped(&frame.data, &mut self.scratch)?;
        if self.scratch.len() != self.reference.len() {
            return Err(CoreError::MalformedPacket(
                "delta size does not match reference",
            ));
        }
        for (r, d) in self.reference.iter_mut().zip(&self.scratch) {
            *r ^= d;
        }
        Ok(Some(self.output_frame()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_shorter_than_prefix_is_rejected() {
        let mut dec = Lz4DeltaDecoder::new();
        let frame = EncodedFrame {
            codec: CodecKind::Lz4Delta,
            sequence: 0,
            keyframe: true,
            width: 4,
            height: 4,
            data: vec![1, 2],
        };
        assert!(dec.decode(&frame).is_err());
    }

    #[test]
    fn oversized_declared_size_is_rejected_before_allocation() {
        let mut dec = Lz4DeltaDecoder::new();
        let mut data = u32::MAX.to_le_bytes().to_vec();
        data.extend_from_slice(&[0u8; 16]);
        let frame = EncodedFrame {
            codec: CodecKind::Lz4Delta,
            sequence: 0,
            keyframe: true,
            width: 4,
            height: 4,
            data,
        };
        assert!(dec.decode(&frame).is_err());
    }

    #[test]
    fn hostile_dimensions_do_not_overflow() {
        let mut dec = Lz4DeltaDecoder::new();
        let frame = EncodedFrame {
            codec: CodecKind::Lz4Delta,
            sequence: 0,
            keyframe: true,
            width: u32::MAX,
            height: u32::MAX,
            data: lz4_flex::compress_prepend_size(&[0u8; 4]),
        };
        assert!(dec.decode(&frame).is_err());
    }
}
