//! Windows `SendInput`-based injector.

use screenshare_core::input::{InputEvent, MouseButton};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, MOUSE_EVENT_FLAGS,
    VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

use crate::mapping::{self, VirtualScreen, WheelAccumulator};
use crate::{InputError, InputInjector, TargetBounds};

/// `mouseData` payloads for `MOUSEEVENTF_XDOWN`/`XUP` (WinUser XBUTTON1/2).
const XBUTTON1: i32 = 1;
const XBUTTON2: i32 = 2;

pub(crate) struct SendInputInjector {
    bounds: Option<TargetBounds>,
    /// Cached virtual-screen metrics; refreshed on `set_target_bounds` and
    /// when a move lands outside the cached rectangle (stale layout).
    virtual_screen: VirtualScreen,
    wheel_vertical: WheelAccumulator,
    wheel_horizontal: WheelAccumulator,
}

impl SendInputInjector {
    pub(crate) fn new() -> Self {
        Self {
            bounds: None,
            virtual_screen: read_virtual_screen(),
            wheel_vertical: WheelAccumulator::default(),
            wheel_horizontal: WheelAccumulator::default(),
        }
    }

    fn send(&self, inputs: &[INPUT]) -> Result<(), InputError> {
        let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent as usize != inputs.len() {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            tracing::warn!(
                code,
                sent,
                expected = inputs.len(),
                "SendInput rejected input"
            );
            return Err(InputError::Rejected(code));
        }
        Ok(())
    }

    fn inject_mouse_move(&mut self, x: f64, y: f64) -> Result<(), InputError> {
        let bounds = self.bounds.ok_or(InputError::NoTargetBounds)?;
        let (px, py) = mapping::normalized_to_pixel(x, y, &bounds);
        if !self.virtual_screen.contains(px, py) {
            // The target pixel is outside the cached virtual screen — the
            // monitor layout may have changed since we last looked.
            self.virtual_screen = read_virtual_screen();
        }
        let (ax, ay) = mapping::pixel_to_absolute(px, py, &self.virtual_screen);
        self.send(&[mouse_input(
            ax,
            ay,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        )])
    }

    fn inject_mouse_button(
        &mut self,
        button: MouseButton,
        pressed: bool,
    ) -> Result<(), InputError> {
        let (flags, data) = match (button, pressed) {
            (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MouseButton::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
            (MouseButton::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1),
            (MouseButton::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
            (MouseButton::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2),
        };
        self.send(&[mouse_input(0, 0, data, flags)])
    }

    fn inject_mouse_wheel(&mut self, delta_x: f32, delta_y: f32) -> Result<(), InputError> {
        let mut inputs = Vec::with_capacity(2);
        let vertical = self.wheel_vertical.accumulate(delta_y);
        if vertical != 0 {
            inputs.push(mouse_input(0, 0, vertical, MOUSEEVENTF_WHEEL));
        }
        let horizontal = self.wheel_horizontal.accumulate(delta_x);
        if horizontal != 0 {
            inputs.push(mouse_input(0, 0, horizontal, MOUSEEVENTF_HWHEEL));
        }
        if inputs.is_empty() {
            return Ok(()); // Fraction carried over; nothing to emit yet.
        }
        self.send(&inputs)
    }

    fn inject_key(
        &mut self,
        scancode: u16,
        extended: bool,
        pressed: bool,
    ) -> Result<(), InputError> {
        let mut flags = KEYEVENTF_SCANCODE;
        if extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }
        self.send(&[INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: scancode,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }])
    }
}

impl InputInjector for SendInputInjector {
    fn set_target_bounds(&mut self, bounds: TargetBounds) {
        self.virtual_screen = read_virtual_screen();
        self.bounds = Some(bounds);
    }

    fn inject(&mut self, event: InputEvent) -> Result<(), InputError> {
        match event {
            InputEvent::MouseMove { x, y } => self.inject_mouse_move(x, y),
            InputEvent::MouseButton { button, pressed } => {
                self.inject_mouse_button(button, pressed)
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                self.inject_mouse_wheel(delta_x, delta_y)
            }
            InputEvent::Key {
                scancode,
                extended,
                pressed,
            } => self.inject_key(scancode, extended, pressed),
        }
    }
}

fn mouse_input(dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                // `mouseData` is declared `u32` but carries signed wheel
                // deltas; the OS reinterprets the bit pattern as signed.
                mouseData: data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn read_virtual_screen() -> VirtualScreen {
    unsafe {
        VirtualScreen {
            left: GetSystemMetrics(SM_XVIRTUALSCREEN),
            top: GetSystemMetrics(SM_YVIRTUALSCREEN),
            width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
            height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
        }
    }
}
