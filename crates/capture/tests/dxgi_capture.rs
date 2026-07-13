//! Integration test that exercises the real DXGI Desktop Duplication path.
//!
//! Ignored by default: it needs an interactive desktop session (a GPU and a
//! logged-in desktop), which headless CI does not have. Run locally with
//! `cargo test -p screenshare-capture -- --ignored`.

#![cfg(windows)]

use screenshare_capture::create_backend;

#[test]
#[ignore = "requires an interactive desktop session (not available in headless CI)"]
fn captures_a_real_frame() {
    let mut backend = create_backend().expect("create DXGI backend");

    let monitors = backend.monitors().expect("enumerate monitors");
    assert!(!monitors.is_empty(), "no monitors attached to the desktop");
    for m in &monitors {
        assert!(
            m.info.width > 0 && m.info.height > 0,
            "monitor {m:?} has empty bounds"
        );
    }

    let target = &monitors[0];
    let mut capture = backend.open(target.info.id).expect("open duplication");
    assert_eq!(capture.desc().info.id, target.info.id);

    // The first acquire after DuplicateOutput normally delivers the current
    // desktop image immediately, but allow a few polls for slow starts or
    // an idle desktop.
    let mut frame = None;
    for _ in 0..100 {
        if let Some(f) = capture.next_frame(100).expect("next_frame") {
            frame = Some(f);
            break;
        }
    }
    let frame = frame.expect("no frame delivered within ~10s of polling");

    assert!(frame.width > 0 && frame.height > 0);
    assert!(!frame.data.is_empty());
    assert!(
        frame.stride >= frame.width as usize * frame.format.bytes_per_pixel(),
        "stride {} shorter than a row of {} pixels",
        frame.stride,
        frame.width
    );
    assert_eq!(frame.data.len(), frame.stride * frame.height as usize);

    // A real desktop is never all-zero: some pixel somewhere is lit.
    assert!(
        frame.rows().any(|row| row.iter().any(|&b| b != 0)),
        "captured frame is entirely black/transparent"
    );
}
