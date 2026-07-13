//! Screen capture backends.
//!
//! Windows: DXGI Desktop Duplication (see [`dxgi`]). Other platforms are not
//! supported yet; [`create_backend`] returns [`CaptureError::Unsupported`].

use std::sync::OnceLock;
use std::time::Instant;

use screenshare_core::frame::{MonitorInfo, RawFrame};
use thiserror::Error;

#[cfg(windows)]
mod dxgi;

/// Errors produced by capture backends.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// No capture backend exists for this platform.
    #[error("screen capture is not supported on this platform")]
    Unsupported,
    /// Access to the desktop was lost and could not be re-established
    /// (session disconnect, secure desktop, driver reset).
    #[error("desktop capture access lost")]
    AccessLost,
    /// The requested monitor id does not exist (never present or unplugged).
    #[error("monitor {0} not found")]
    MonitorNotFound(u32),
    /// Underlying OS error.
    #[cfg(windows)]
    #[error("windows error: {0}")]
    Windows(#[from] windows::core::Error),
}

/// A monitor plus its position on the virtual desktop (needed by the host
/// to map normalized input coordinates back to screen coordinates).
#[derive(Debug, Clone)]
pub struct MonitorDesc {
    pub info: MonitorInfo,
    pub left: i32,
    pub top: i32,
}

/// Enumerates monitors and opens per-monitor capture streams.
pub trait CaptureBackend: Send {
    fn monitors(&mut self) -> Result<Vec<MonitorDesc>, CaptureError>;
    fn open(&mut self, monitor_id: u32) -> Result<Box<dyn MonitorCapture>, CaptureError>;
}

/// An open capture stream for a single monitor.
pub trait MonitorCapture: Send {
    /// Block up to `timeout_ms` for the next frame. `Ok(None)` = no new frame
    /// (timeout or unchanged screen).
    fn next_frame(&mut self, timeout_ms: u32) -> Result<Option<RawFrame>, CaptureError>;
    fn desc(&self) -> &MonitorDesc;
}

/// Platform factory. `cfg(windows)` → DXGI backend; other platforms →
/// `Err(Unsupported)`.
pub fn create_backend() -> Result<Box<dyn CaptureBackend>, CaptureError> {
    #[cfg(windows)]
    {
        Ok(Box::new(dxgi::DxgiBackend::new()?))
    }
    #[cfg(not(windows))]
    {
        Err(CaptureError::Unsupported)
    }
}

/// Microseconds since a process-wide epoch (initialized on first use).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn timestamp_us() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// Build a [`MonitorDesc`] from a monitor's bounding rectangle on the virtual
/// desktop. The primary monitor is, by Windows convention, the one whose
/// top-left corner sits at the virtual-desktop origin (0, 0).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn monitor_desc_from_bounds(
    id: u32,
    name: String,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> MonitorDesc {
    MonitorDesc {
        info: MonitorInfo {
            id,
            name,
            width: (right - left).max(0) as u32,
            height: (bottom - top).max(0) as u32,
            primary: left == 0 && top == 0,
        },
        left,
        top,
    }
}

/// Convert a NUL-terminated UTF-16 buffer (e.g. `DXGI_OUTPUT_DESC.DeviceName`)
/// to a `String`, stopping at the first NUL.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn utf16_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_stops_at_nul() {
        // "\\.\DISPLAY1" followed by NUL padding, as DXGI produces.
        let mut buf = [0u16; 32];
        for (i, c) in r"\\.\DISPLAY1".encode_utf16().enumerate() {
            buf[i] = c;
        }
        assert_eq!(utf16_to_string(&buf), r"\\.\DISPLAY1");
    }

    #[test]
    fn utf16_without_nul_uses_full_buffer() {
        let buf: Vec<u16> = "abc".encode_utf16().collect();
        assert_eq!(utf16_to_string(&buf), "abc");
    }

    #[test]
    fn primary_monitor_sits_at_origin() {
        let d = monitor_desc_from_bounds(0, "a".into(), 0, 0, 2560, 1440);
        assert!(d.info.primary);
        assert_eq!(d.info.width, 2560);
        assert_eq!(d.info.height, 1440);
        assert_eq!((d.left, d.top), (0, 0));
    }

    #[test]
    fn secondary_monitor_left_of_primary() {
        // A 1080p monitor positioned to the left of the primary.
        let d = monitor_desc_from_bounds(1, "b".into(), -1920, 0, 0, 1080);
        assert!(!d.info.primary);
        assert_eq!(d.info.width, 1920);
        assert_eq!(d.info.height, 1080);
        assert_eq!((d.left, d.top), (-1920, 0));
    }

    #[test]
    fn degenerate_bounds_clamp_to_zero() {
        let d = monitor_desc_from_bounds(2, "c".into(), 100, 100, 50, 50);
        assert_eq!(d.info.width, 0);
        assert_eq!(d.info.height, 0);
    }

    #[test]
    fn timestamps_are_monotonic() {
        let a = timestamp_us();
        let b = timestamp_us();
        assert!(b >= a);
    }
}
