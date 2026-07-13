//! TCP control-channel protocol.
//!
//! Messages are bincode-encoded and length-prefixed with a u32 (little
//! endian). The handshake (`ClientHello`/`HostHello`/`AuthProof`/`AuthResult`)
//! is sent in the clear — it carries only public keys and MACs — and
//! everything after `AuthResult` is encrypted with the session keys derived
//! in [`crate::crypto`].

use serde::{Deserialize, Serialize};

use crate::frame::MonitorInfo;
use crate::input::InputEvent;

/// Maximum accepted control message size. Prevents a hostile peer from
/// forcing a huge allocation via the length prefix.
pub const MAX_CONTROL_MESSAGE: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamConfig {
    /// Frame-rate cap. The host never sends faster than this.
    pub max_fps: u32,
}

impl Default for StreamConfig {
    fn default() -> Self {
        StreamConfig { max_fps: 60 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    // ---- handshake (cleartext) ----
    /// First message on the wire, client → host.
    ClientHello {
        version: u16,
        /// Client's ephemeral x25519 public key.
        public_key: [u8; 32],
        /// Human-readable client name shown in host-side prompts/logs.
        name: String,
    },
    /// Host's reply. After this both sides can derive session keys.
    HostHello {
        version: u16,
        /// Host's ephemeral x25519 public key.
        public_key: [u8; 32],
        name: String,
    },
    /// Client proves knowledge of the host password: an HMAC over the
    /// handshake transcript keyed by a password-derived key.
    AuthProof { proof: [u8; 32] },
    /// Host's verdict. On success, all subsequent traffic is encrypted.
    AuthResult { ok: bool },

    // ---- session (encrypted) ----
    /// Host → client after auth: what can be streamed.
    MonitorList { monitors: Vec<MonitorInfo> },
    /// Client → host: begin streaming this monitor to my UDP port.
    StartStream {
        monitor_id: u32,
        /// UDP port on the client that video packets should target.
        udp_port: u16,
        config: StreamConfig,
    },
    StopStream,
    /// Client → host: decoder is missing reference state, send a keyframe.
    RequestKeyframe,
    Input(InputEvent),
    Ping { timestamp_us: u64 },
    Pong { timestamp_us: u64 },
    /// Fatal error; sender closes the connection after this.
    Error { message: String },
}

impl ControlMessage {
    pub fn encode(&self) -> Result<Vec<u8>, crate::CoreError> {
        Ok(bincode::serialize(self)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, crate::CoreError> {
        Ok(bincode::deserialize(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_control_message() {
        let msg = ControlMessage::StartStream {
            monitor_id: 1,
            udp_port: 47801,
            config: StreamConfig { max_fps: 60 },
        };
        let bytes = msg.encode().unwrap();
        match ControlMessage::decode(&bytes).unwrap() {
            ControlMessage::StartStream {
                monitor_id,
                udp_port,
                config,
            } => {
                assert_eq!(monitor_id, 1);
                assert_eq!(udp_port, 47801);
                assert_eq!(config.max_fps, 60);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }
}
