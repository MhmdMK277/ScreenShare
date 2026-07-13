//! Shared types, protocol definitions, and crypto for ScreenShare.
//!
//! Every other crate in the workspace programs against the contracts defined
//! here: raw/encoded frame types, the codec traits, the TCP control protocol,
//! the UDP wire format, and the session crypto.

pub mod codec;
pub mod crypto;
pub mod error;
pub mod frame;
pub mod input;
pub mod protocol;
pub mod wire;

pub use error::CoreError;

/// Protocol version. Bumped on any incompatible wire or control change.
pub const PROTOCOL_VERSION: u16 = 1;

/// Default TCP port for the control channel (handshake, auth, input, chat).
pub const DEFAULT_CONTROL_PORT: u16 = 47800;

/// Default UDP port for the media stream (video now; audio later).
pub const DEFAULT_STREAM_PORT: u16 = 47801;

/// Maximum UDP payload we put in a single packet. Conservative so that
/// header + payload + AEAD tag stays under typical 1500-byte MTUs with
/// headroom for tunnels/VPNs.
pub const MAX_CHUNK_PAYLOAD: usize = 1200;
