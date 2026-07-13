//! UDP wire format for the media stream.
//!
//! Each encoded frame is split into chunks of at most
//! [`crate::MAX_CHUNK_PAYLOAD`] bytes. Every packet carries a fixed 16-byte
//! header followed by the (encrypted) chunk payload:
//!
//! ```text
//! offset  size  field
//! 0       2     magic 0x5353 ("SS", little endian)
//! 2       1     version
//! 3       1     flags        (bit 0: keyframe)
//! 4       1     codec        (CodecKind as u8)
//! 5       1     channel      (0 = video, 1 = audio)
//! 6       2     reserved     (zero; width/height travel in the frame header
//!                             chunk, see below)
//! 8       4     frame_seq    (u32 LE, wraps)
//! 12      2     chunk_index  (u16 LE)
//! 14      2     chunk_count  (u16 LE)
//! ```
//!
//! Chunk 0 of every frame begins with an 8-byte frame header inside the
//! payload: width (u32 LE) and height (u32 LE). Keeping dimensions in-band
//! lets resolution changes (monitor switch, rotation) happen mid-stream.
//!
//! The header doubles as the AEAD nonce material: see
//! [`crate::crypto::stream_nonce`].

use crate::error::CoreError;

pub const WIRE_MAGIC: u16 = 0x5353;
pub const HEADER_LEN: usize = 16;
pub const FLAG_KEYFRAME: u8 = 0b0000_0001;

pub const CHANNEL_VIDEO: u8 = 0;
pub const CHANNEL_AUDIO: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u8,
    pub flags: u8,
    pub codec: u8,
    pub channel: u8,
    pub frame_seq: u32,
    pub chunk_index: u16,
    pub chunk_count: u16,
}

impl PacketHeader {
    pub fn keyframe(&self) -> bool {
        self.flags & FLAG_KEYFRAME != 0
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        assert!(buf.len() >= HEADER_LEN);
        buf[0..2].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
        buf[2] = self.version;
        buf[3] = self.flags;
        buf[4] = self.codec;
        buf[5] = self.channel;
        buf[6..8].copy_from_slice(&[0, 0]);
        buf[8..12].copy_from_slice(&self.frame_seq.to_le_bytes());
        buf[12..14].copy_from_slice(&self.chunk_index.to_le_bytes());
        buf[14..16].copy_from_slice(&self.chunk_count.to_le_bytes());
    }

    pub fn parse(buf: &[u8]) -> Result<Self, CoreError> {
        if buf.len() < HEADER_LEN {
            return Err(CoreError::MalformedPacket("short header"));
        }
        if u16::from_le_bytes([buf[0], buf[1]]) != WIRE_MAGIC {
            return Err(CoreError::MalformedPacket("bad magic"));
        }
        Ok(PacketHeader {
            version: buf[2],
            flags: buf[3],
            codec: buf[4],
            channel: buf[5],
            frame_seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            chunk_index: u16::from_le_bytes([buf[12], buf[13]]),
            chunk_count: u16::from_le_bytes([buf[14], buf[15]]),
        })
    }
}

/// Frame header carried at the start of chunk 0's payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub width: u32,
    pub height: u32,
}

pub const FRAME_HEADER_LEN: usize = 8;

impl FrameHeader {
    pub fn write_to(&self, buf: &mut [u8]) {
        assert!(buf.len() >= FRAME_HEADER_LEN);
        buf[0..4].copy_from_slice(&self.width.to_le_bytes());
        buf[4..8].copy_from_slice(&self.height.to_le_bytes());
    }

    pub fn parse(buf: &[u8]) -> Result<Self, CoreError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Err(CoreError::MalformedPacket("short frame header"));
        }
        Ok(FrameHeader {
            width: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            height: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = PacketHeader {
            version: 1,
            flags: FLAG_KEYFRAME,
            codec: 0,
            channel: CHANNEL_VIDEO,
            frame_seq: 0xDEAD_BEEF,
            chunk_index: 7,
            chunk_count: 42,
        };
        let mut buf = [0u8; HEADER_LEN];
        h.write_to(&mut buf);
        let parsed = PacketHeader::parse(&buf).unwrap();
        assert_eq!(h, parsed);
        assert!(parsed.keyframe());
    }

    #[test]
    fn rejects_bad_magic() {
        let buf = [0u8; HEADER_LEN];
        assert!(PacketHeader::parse(&buf).is_err());
    }

    #[test]
    fn rejects_short_buffer() {
        let buf = [0u8; 4];
        assert!(PacketHeader::parse(&buf).is_err());
    }
}
