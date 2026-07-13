//! Pure coordinate and wheel math, separated from the OS backend so it can be
//! unit-tested without injecting real input.

use crate::TargetBounds;

/// The absolute-coordinate space `SendInput` expects with
/// `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`: 0..=65535 across the
/// virtual desktop on each axis.
const ABSOLUTE_MAX: f64 = 65535.0;

/// One notch of a physical mouse wheel (`WHEEL_DELTA`).
pub(crate) const WHEEL_DELTA: f32 = 120.0;

/// Pixel rectangle of the virtual desktop. `left`/`top` are negative when a
/// monitor sits left of / above the primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VirtualScreen {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

impl VirtualScreen {
    /// True when the pixel coordinate lies inside this rectangle. Used to
    /// detect stale cached metrics after a monitor-layout change.
    pub(crate) fn contains(&self, px: f64, py: f64) -> bool {
        px >= f64::from(self.left)
            && py >= f64::from(self.top)
            && px <= f64::from(self.left + self.width.max(1) - 1)
            && py <= f64::from(self.top + self.height.max(1) - 1)
    }
}

/// Maps normalized 0..1 coordinates onto pixel coordinates within the target
/// bounds. Out-of-range and non-finite inputs are clamped into the bounds.
pub(crate) fn normalized_to_pixel(nx: f64, ny: f64, bounds: &TargetBounds) -> (f64, f64) {
    let px = f64::from(bounds.left) + sanitize(nx) * f64::from(bounds.width.max(1) - 1);
    let py = f64::from(bounds.top) + sanitize(ny) * f64::from(bounds.height.max(1) - 1);
    (px, py)
}

/// Maps virtual-desktop pixel coordinates to the 0..=65535 absolute space,
/// rounding to nearest and clamping to the valid range.
pub(crate) fn pixel_to_absolute(px: f64, py: f64, vs: &VirtualScreen) -> (i32, i32) {
    let ax = (px - f64::from(vs.left)) / f64::from(vs.width.max(2) - 1) * ABSOLUTE_MAX;
    let ay = (py - f64::from(vs.top)) / f64::from(vs.height.max(2) - 1) * ABSOLUTE_MAX;
    (
        ax.round().clamp(0.0, ABSOLUTE_MAX) as i32,
        ay.round().clamp(0.0, ABSOLUTE_MAX) as i32,
    )
}

/// Full normalized → absolute pipeline (convenience for tests).
#[cfg(test)]
fn normalized_to_absolute(
    nx: f64,
    ny: f64,
    bounds: &TargetBounds,
    vs: &VirtualScreen,
) -> (i32, i32) {
    let (px, py) = normalized_to_pixel(nx, ny, bounds);
    pixel_to_absolute(px, py, vs)
}

fn sanitize(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Accumulates fractional scroll lines so smooth-scroll trackpads that emit
/// sub-line deltas do not lose motion; whole lines are emitted as multiples
/// of [`WHEEL_DELTA`] and the fractional remainder carries over.
#[derive(Debug, Default)]
pub(crate) struct WheelAccumulator {
    remainder: f32,
}

impl WheelAccumulator {
    /// Feeds a scroll delta in lines and returns the amount to emit now, in
    /// `mouseData` units (a signed multiple of 120; 0 when nothing whole has
    /// accumulated yet).
    pub(crate) fn accumulate(&mut self, delta_lines: f32) -> i32 {
        if !delta_lines.is_finite() {
            return 0;
        }
        let total = self.remainder + delta_lines;
        let whole = total.trunc();
        self.remainder = total - whole;
        (whole * WHEEL_DELTA) as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_screen() -> (TargetBounds, VirtualScreen) {
        (
            TargetBounds {
                left: 0,
                top: 0,
                width: 100,
                height: 100,
            },
            VirtualScreen {
                left: 0,
                top: 0,
                width: 100,
                height: 100,
            },
        )
    }

    #[test]
    fn corners_map_to_absolute_extremes() {
        let (bounds, vs) = full_screen();
        assert_eq!(normalized_to_absolute(0.0, 0.0, &bounds, &vs), (0, 0));
        assert_eq!(
            normalized_to_absolute(1.0, 1.0, &bounds, &vs),
            (65535, 65535)
        );
    }

    #[test]
    fn center_maps_to_midpoint() {
        let (bounds, vs) = full_screen();
        // pixel 49.5 of 0..=99 → exactly half of the absolute range, rounded up.
        assert_eq!(
            normalized_to_absolute(0.5, 0.5, &bounds, &vs),
            (32768, 32768)
        );
    }

    #[test]
    fn out_of_range_input_is_clamped() {
        let (bounds, vs) = full_screen();
        assert_eq!(normalized_to_absolute(-0.5, -3.0, &bounds, &vs), (0, 0));
        assert_eq!(
            normalized_to_absolute(2.0, 1.5, &bounds, &vs),
            (65535, 65535)
        );
        assert_eq!(
            normalized_to_absolute(f64::NAN, f64::INFINITY, &bounds, &vs),
            (0, 0)
        );
    }

    #[test]
    fn negative_virtual_origin_monitor_left_of_primary() {
        // Two 1920x1080 monitors, streamed monitor left of the primary.
        let bounds = TargetBounds {
            left: -1920,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let vs = VirtualScreen {
            left: -1920,
            top: 0,
            width: 3840,
            height: 1080,
        };
        // Left edge of the left monitor is the virtual-desktop origin.
        assert_eq!(normalized_to_absolute(0.0, 0.0, &bounds, &vs), (0, 0));
        // Right edge of the left monitor: pixel -1 → 1919/3839 of the range.
        let (ax, ay) = normalized_to_absolute(1.0, 1.0, &bounds, &vs);
        assert_eq!((ax, ay), (32759, 65535));
    }

    #[test]
    fn secondary_monitor_right_of_primary() {
        let bounds = TargetBounds {
            left: 1920,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let vs = VirtualScreen {
            left: 0,
            top: 0,
            width: 3840,
            height: 1080,
        };
        // Left edge of the right monitor: pixel 1920 → 1920/3839 of the range.
        assert_eq!(normalized_to_absolute(0.0, 0.0, &bounds, &vs), (32776, 0));
        assert_eq!(
            normalized_to_absolute(1.0, 1.0, &bounds, &vs),
            (65535, 65535)
        );
    }

    #[test]
    fn wheel_accumulates_fractional_lines() {
        let mut acc = WheelAccumulator::default();
        assert_eq!(acc.accumulate(0.4), 0);
        assert_eq!(acc.accumulate(0.4), 0);
        // 0.4 + 0.4 + 0.4 = 1.2 lines → one 120 tick, ~0.2 carried over.
        assert_eq!(acc.accumulate(0.4), 120);
        assert!(
            (acc.remainder - 0.2).abs() < 1e-3,
            "remainder = {}",
            acc.remainder
        );
    }

    #[test]
    fn wheel_accumulates_negative_deltas() {
        let mut acc = WheelAccumulator::default();
        assert_eq!(acc.accumulate(-0.6), 0);
        assert_eq!(acc.accumulate(-0.6), -120);
        assert!((acc.remainder + 0.2).abs() < 1e-3);
    }

    #[test]
    fn wheel_passes_whole_lines_through() {
        let mut acc = WheelAccumulator::default();
        assert_eq!(acc.accumulate(3.0), 360);
        assert_eq!(acc.accumulate(0.0), 0);
    }
}
