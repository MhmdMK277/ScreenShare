//! winit event → `screenshare_core::input::InputEvent` conversion.

use screenshare_core::input::{InputEvent, MouseButton};
use winit::event::{ElementState, KeyEvent, MouseScrollDelta};
use winit::platform::scancode::PhysicalKeyExtScancode;

/// Pixels-per-line for trackpads that report pixel deltas.
const PIXELS_PER_LINE: f32 = 40.0;

pub fn mouse_button(
    button: winit::event::MouseButton,
    state: ElementState,
) -> Option<InputEvent> {
    let button = match button {
        winit::event::MouseButton::Left => MouseButton::Left,
        winit::event::MouseButton::Right => MouseButton::Right,
        winit::event::MouseButton::Middle => MouseButton::Middle,
        winit::event::MouseButton::Back => MouseButton::Back,
        winit::event::MouseButton::Forward => MouseButton::Forward,
        winit::event::MouseButton::Other(_) => return None,
    };
    Some(InputEvent::MouseButton {
        button,
        pressed: state == ElementState::Pressed,
    })
}

pub fn wheel(delta: MouseScrollDelta) -> InputEvent {
    let (delta_x, delta_y) = match delta {
        MouseScrollDelta::LineDelta(x, y) => (x, y),
        MouseScrollDelta::PixelDelta(pos) => (
            pos.x as f32 / PIXELS_PER_LINE,
            pos.y as f32 / PIXELS_PER_LINE,
        ),
    };
    InputEvent::MouseWheel { delta_x, delta_y }
}

/// Convert a key event to a wire event. winit's Windows scancodes are PC
/// set-1 with extended keys carrying an `0xE0` prefix byte (e.g. right
/// arrow = `0xE04D`); the wire format splits that into (scancode, extended).
pub fn key(event: &KeyEvent) -> Option<InputEvent> {
    let sc = event.physical_key.to_scancode()?;
    Some(InputEvent::Key {
        scancode: (sc & 0xFF) as u16,
        extended: (sc & 0xFF00) == 0xE000,
        pressed: event.state == ElementState::Pressed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixel_delta_scales_to_lines() {
        let ev = wheel(MouseScrollDelta::PixelDelta(
            winit::dpi::PhysicalPosition::new(0.0, -80.0),
        ));
        match ev {
            InputEvent::MouseWheel { delta_x, delta_y } => {
                assert_eq!(delta_x, 0.0);
                assert_eq!(delta_y, -2.0);
            }
            other => panic!("wrong event: {other:?}"),
        }
    }

    #[test]
    fn line_delta_passes_through() {
        let ev = wheel(MouseScrollDelta::LineDelta(1.0, -3.0));
        assert!(
            matches!(ev, InputEvent::MouseWheel { delta_x, delta_y } if delta_x == 1.0 && delta_y == -3.0)
        );
    }

    #[test]
    fn other_buttons_are_dropped() {
        assert!(mouse_button(winit::event::MouseButton::Other(7), ElementState::Pressed).is_none());
    }
}
