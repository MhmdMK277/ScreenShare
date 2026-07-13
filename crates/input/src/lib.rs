//! Input injection backends.
//!
//! Consumes [`screenshare_core::input::InputEvent`] (normalized 0..1 mouse
//! coordinates, PC set-1 scancodes) and replays it on the host. On Windows
//! this is backed by `SendInput`; other platforms return
//! [`InputError::Unsupported`] for now.

#[cfg_attr(not(windows), allow(dead_code))]
mod mapping;
#[cfg(windows)]
mod win32;

use screenshare_core::input::InputEvent;

/// Pixel bounds of the streamed monitor on the host's virtual desktop.
/// Host-service sets this from the capture crate's `MonitorDesc`.
#[derive(Debug, Clone, Copy)]
pub struct TargetBounds {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

/// Errors surfaced by an [`InputInjector`].
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// No injection backend exists for this platform.
    #[error("input injection is not supported on this platform")]
    Unsupported,
    /// A mouse move arrived before `set_target_bounds` was called.
    #[error("no target bounds set; call set_target_bounds first")]
    NoTargetBounds,
    /// The OS rejected the event (`SendInput` returned 0); payload is the
    /// `GetLastError` code.
    #[error("input injection rejected by the OS (GetLastError = {0})")]
    Rejected(u32),
}

/// Replays remote [`InputEvent`]s on the local desktop.
pub trait InputInjector: Send {
    /// Sets the pixel rectangle that normalized mouse coordinates map onto.
    /// Also refreshes any cached screen metrics.
    fn set_target_bounds(&mut self, bounds: TargetBounds);

    /// Injects a single event.
    fn inject(&mut self, event: InputEvent) -> Result<(), InputError>;
}

/// Creates the platform injector: `SendInput`-based on Windows.
#[cfg(windows)]
pub fn create_injector() -> Result<Box<dyn InputInjector>, InputError> {
    Ok(Box::new(win32::SendInputInjector::new()))
}

/// Creates the platform injector: unsupported off Windows.
#[cfg(not(windows))]
pub fn create_injector() -> Result<Box<dyn InputInjector>, InputError> {
    Err(InputError::Unsupported)
}
