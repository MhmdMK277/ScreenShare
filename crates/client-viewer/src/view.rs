//! Presentation: aspect-preserving nearest-neighbor blit of a BGRA frame
//! into a softbuffer u32 (0RGB) buffer, plus cursor coordinate mapping.

use screenshare_core::frame::RawFrame;

/// Where the remote image lands inside the window: letterboxed fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FitRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// Largest rect with `src`'s aspect ratio centered inside `dst_w × dst_h`.
pub fn fit_rect(src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> FitRect {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return FitRect { x: 0, y: 0, w: 0, h: 0 };
    }
    // Compare aspect ratios with cross-multiplication (no floats, no zero div).
    let (w, h) = if (src_w as u64) * (dst_h as u64) >= (src_h as u64) * (dst_w as u64) {
        // Source is wider: pin width, letterbox top/bottom.
        let h = ((dst_w as u64 * src_h as u64) / src_w as u64).max(1) as u32;
        (dst_w, h.min(dst_h))
    } else {
        // Source is taller: pin height, pillarbox left/right.
        let w = ((dst_h as u64 * src_w as u64) / src_h as u64).max(1) as u32;
        (w.min(dst_w), dst_h)
    };
    FitRect {
        x: (dst_w - w) / 2,
        y: (dst_h - h) / 2,
        w,
        h,
    }
}

/// Nearest-neighbor blit of `frame` into `buffer` (row-major `dst_w × dst_h`
/// u32 pixels, 0RGB), letterboxed with black.
pub fn blit(frame: &RawFrame, buffer: &mut [u32], dst_w: u32, dst_h: u32) {
    let rect = fit_rect(frame.width, frame.height, dst_w, dst_h);
    if rect.w == 0 || rect.h == 0 {
        buffer.fill(0);
        return;
    }
    buffer.fill(0);
    let bpp = frame.format.bytes_per_pixel();
    for dy in 0..rect.h {
        let src_y = (dy as u64 * frame.height as u64 / rect.h as u64) as usize;
        let src_row = &frame.data[src_y * frame.stride..];
        let dst_row_start = ((rect.y + dy) as usize) * dst_w as usize + rect.x as usize;
        let dst_row = &mut buffer[dst_row_start..dst_row_start + rect.w as usize];
        for (dx, out) in dst_row.iter_mut().enumerate() {
            let src_x = (dx as u64 * frame.width as u64 / rect.w as u64) as usize;
            let p = &src_row[src_x * bpp..src_x * bpp + 4];
            // BGRA bytes → 0x00RRGGBB.
            *out = u32::from_le_bytes([p[0], p[1], p[2], 0]);
        }
    }
}

/// Map a window-space cursor position to normalized remote coordinates.
/// Returns `None` when the cursor is outside the letterboxed image.
pub fn map_cursor(
    pos: (f64, f64),
    window: (u32, u32),
    frame: (u32, u32),
) -> Option<(f64, f64)> {
    let rect = fit_rect(frame.0, frame.1, window.0, window.1);
    if rect.w == 0 || rect.h == 0 {
        return None;
    }
    let x = (pos.0 - rect.x as f64) / rect.w as f64;
    let y = (pos.1 - rect.y as f64) / rect.h as f64;
    if (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y) {
        Some((x, y))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use screenshare_core::frame::PixelFormat;

    #[test]
    fn fit_wider_source_letterboxes_vertically() {
        // 2:1 source into a square window → full width, half height, centered.
        let r = fit_rect(200, 100, 400, 400);
        assert_eq!(r, FitRect { x: 0, y: 100, w: 400, h: 200 });
    }

    #[test]
    fn fit_taller_source_pillarboxes_horizontally() {
        let r = fit_rect(100, 200, 400, 400);
        assert_eq!(r, FitRect { x: 100, y: 0, w: 200, h: 400 });
    }

    #[test]
    fn fit_exact_match_fills() {
        let r = fit_rect(1920, 1080, 1920, 1080);
        assert_eq!(r, FitRect { x: 0, y: 0, w: 1920, h: 1080 });
    }

    #[test]
    fn fit_degenerate_is_empty() {
        assert_eq!(fit_rect(0, 0, 100, 100).w, 0);
        assert_eq!(fit_rect(100, 100, 0, 0).w, 0);
    }

    #[test]
    fn cursor_center_maps_to_half() {
        // Image fills the window exactly.
        let (x, y) = map_cursor((200.0, 100.0), (400, 200), (400, 200)).unwrap();
        assert!((x - 0.5).abs() < 1e-9);
        assert!((y - 0.5).abs() < 1e-9);
    }

    #[test]
    fn cursor_in_letterbox_is_none() {
        // 2:1 source in a square window: top 100px rows are letterbox.
        assert!(map_cursor((200.0, 50.0), (400, 400), (200, 100)).is_none());
        assert!(map_cursor((200.0, 200.0), (400, 400), (200, 100)).is_some());
    }

    #[test]
    fn blit_maps_bgra_to_0rgb() {
        let frame = RawFrame {
            width: 1,
            height: 1,
            format: PixelFormat::Bgra8,
            stride: 4,
            data: vec![0x11, 0x22, 0x33, 0xFF], // B=11 G=22 R=33
            timestamp_us: 0,
        };
        let mut buf = vec![0u32; 1];
        blit(&frame, &mut buf, 1, 1);
        assert_eq!(buf[0], 0x0033_2211);
    }

    #[test]
    fn blit_respects_padded_stride() {
        // 2×1 frame with 4 bytes of row padding.
        let frame = RawFrame {
            width: 2,
            height: 1,
            format: PixelFormat::Bgra8,
            stride: 12,
            data: vec![
                0x01, 0x02, 0x03, 0xFF, // pixel 0
                0x0A, 0x0B, 0x0C, 0xFF, // pixel 1
                0xEE, 0xEE, 0xEE, 0xEE, // padding
            ],
            timestamp_us: 0,
        };
        let mut buf = vec![0u32; 2];
        blit(&frame, &mut buf, 2, 1);
        assert_eq!(buf[0], 0x0003_0201);
        assert_eq!(buf[1], 0x000C_0B0A);
    }
}
