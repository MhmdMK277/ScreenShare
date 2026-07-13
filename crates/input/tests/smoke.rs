//! Real-injection smoke test — intentionally `#[ignore]`d because it calls
//! `SendInput` for real. Run manually with:
//! `cargo test -p screenshare-input -- --ignored`
#![cfg(windows)]

use screenshare_core::input::InputEvent;
use screenshare_input::{create_injector, TargetBounds};
use windows::Win32::Foundation::POINT;
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
};

#[test]
#[ignore = "injects real mouse input into the interactive session"]
fn zero_delta_mouse_move_round_trip() {
    let (left, top, width, height) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    assert!(width > 1 && height > 1, "no usable virtual screen");

    let mut before = POINT::default();
    unsafe { GetCursorPos(&mut before) }.expect("GetCursorPos (before)");

    let mut injector = create_injector().expect("create_injector");
    injector.set_target_bounds(TargetBounds {
        left,
        top,
        width: width as u32,
        height: height as u32,
    });

    // Normalized coordinates of the current cursor position, so injecting
    // them is a zero-delta move.
    let nx = f64::from(before.x - left) / f64::from(width - 1);
    let ny = f64::from(before.y - top) / f64::from(height - 1);
    injector
        .inject(InputEvent::MouseMove { x: nx, y: ny })
        .expect("inject MouseMove");

    let mut after = POINT::default();
    unsafe { GetCursorPos(&mut after) }.expect("GetCursorPos (after)");

    // Allow 1px slack for rounding through the 0..=65535 absolute space.
    assert!(
        (after.x - before.x).abs() <= 1 && (after.y - before.y).abs() <= 1,
        "cursor moved: {before:?} -> {after:?}"
    );
}
