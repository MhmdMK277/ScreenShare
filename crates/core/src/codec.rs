use crate::error::CoreError;
use crate::frame::RawFrame;

/// Identifies the compression scheme of an [`EncodedFrame`].
///
/// `Lz4Delta` is the Phase-1 pure-Rust codec: per-frame delta against the
/// previous frame, LZ4-compressed. Hardware H.264/HEVC arrive in later
/// phases; the wire format already carries the codec id so they slot in
/// without protocol changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CodecKind {
    Lz4Delta = 0,
    H264 = 1,
    Hevc = 2,
}

impl CodecKind {
    pub fn from_u8(v: u8) -> Result<Self, CoreError> {
        match v {
            0 => Ok(CodecKind::Lz4Delta),
            1 => Ok(CodecKind::H264),
            2 => Ok(CodecKind::Hevc),
            other => Err(CoreError::UnknownCodec(other)),
        }
    }
}

/// One compressed video frame, ready for packetization.
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub codec: CodecKind,
    /// Monotonic frame counter, assigned by the encoder.
    pub sequence: u32,
    /// True if this frame decodes standalone (no reference to prior frames).
    pub keyframe: bool,
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// A video encoder. One instance per stream; owns its reference state.
///
/// Contract: after `encode` returns a keyframe, the decoder must be able to
/// reconstruct that frame with no prior state. Encoders must emit a keyframe
/// when `force_keyframe` is set (used for stream start and loss recovery).
pub trait VideoEncoder: Send {
    fn codec(&self) -> CodecKind;
    fn encode(&mut self, frame: &RawFrame, force_keyframe: bool) -> Result<EncodedFrame, CoreError>;
}

/// A video decoder. One instance per stream; owns its reference state.
///
/// Returns `Ok(None)` when a delta frame arrives but the decoder has no
/// reference state yet (caller should request a keyframe).
pub trait VideoDecoder: Send {
    fn codec(&self) -> CodecKind;
    fn decode(&mut self, frame: &EncodedFrame) -> Result<Option<RawFrame>, CoreError>;
}
