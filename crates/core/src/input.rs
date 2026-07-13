use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// An input event forwarded from client to host over the control channel.
///
/// Mouse coordinates are normalized to `0.0..=1.0` of the streamed monitor,
/// so client-side scaling/letterboxing never desyncs the pointer.
///
/// Keys are transmitted as PC set-1 ("XT") scancodes with an extended flag —
/// the layout-independent representation Windows `SendInput` accepts directly
/// via `KEYEVENTF_SCANCODE`, and which maps cleanly to evdev/HID codes for
/// the Linux/macOS backends later.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum InputEvent {
    MouseMove {
        /// 0.0 = left edge, 1.0 = right edge of the streamed monitor.
        x: f64,
        /// 0.0 = top edge, 1.0 = bottom edge.
        y: f64,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    MouseWheel {
        /// Horizontal scroll in lines (positive = right).
        delta_x: f32,
        /// Vertical scroll in lines (positive = away from user).
        delta_y: f32,
    },
    Key {
        /// PC set-1 scancode (low byte).
        scancode: u16,
        /// True for extended keys (arrows, right ctrl/alt, ins/del block…).
        extended: bool,
        pressed: bool,
    },
}
