use serde::{Deserialize, Serialize};

/// Pixel format of a raw (uncompressed) frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    /// 8 bits per channel, memory order B, G, R, A. What DXGI desktop
    /// duplication produces (DXGI_FORMAT_B8G8R8A8_UNORM).
    Bgra8,
}

impl PixelFormat {
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            PixelFormat::Bgra8 => 4,
        }
    }
}

/// An uncompressed frame as produced by a capture backend and consumed by
/// encoders, or produced by decoders and consumed by the presenter.
#[derive(Debug, Clone)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    /// Bytes per row. May exceed `width * bytes_per_pixel` (row padding).
    pub stride: usize,
    /// Pixel data, `stride * height` bytes.
    pub data: Vec<u8>,
    /// Capture timestamp, microseconds since an arbitrary per-process epoch.
    /// Used for latency accounting, not for cross-machine synchronization.
    pub timestamp_us: u64,
}

impl RawFrame {
    /// Iterate over rows, trimmed to the visible width (padding stripped).
    pub fn rows(&self) -> impl Iterator<Item = &[u8]> {
        let row_bytes = self.width as usize * self.format.bytes_per_pixel();
        self.data
            .chunks_exact(self.stride.max(row_bytes))
            .take(self.height as usize)
            .map(move |row| &row[..row_bytes])
    }

    /// Copy into a tightly packed buffer (stride == width * bpp).
    pub fn to_packed(&self) -> Vec<u8> {
        let row_bytes = self.width as usize * self.format.bytes_per_pixel();
        if self.stride == row_bytes {
            return self.data.clone();
        }
        let mut out = Vec::with_capacity(row_bytes * self.height as usize);
        for row in self.rows() {
            out.extend_from_slice(row);
        }
        out
    }
}

/// A display attached to the host, offered to clients for streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInfo {
    /// Stable identifier the client passes back in `StartStream`.
    pub id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}
