//! Networking for ScreenShare.
//!
//! - [`packetize`]: split an encoded frame into encrypted UDP datagrams.
//! - [`Reassembler`]: rebuild frames from (possibly reordered/lossy) datagrams.
//! - [`ControlChannel`] / [`SecureControl`]: length-prefixed TCP control
//!   protocol, cleartext during the handshake and AEAD-sealed afterwards.
//! - [`client_handshake`] / [`host_handshake`]: hello/auth orchestration.
//! - [`VideoSender`] / [`VideoReceiver`]: thin UDP socket wrappers.

use thiserror::Error;

pub mod control;
pub mod handshake;
pub mod packetize;
pub mod reassemble;
pub mod stream;

pub use control::{ControlChannel, SecureControl, SecureControlRx, SecureControlTx};
pub use handshake::{client_handshake, host_handshake};
pub use packetize::packetize;
pub use reassemble::{Reassembler, ReassemblyEvent};
pub use stream::{VideoReceiver, VideoSender};

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Core(#[from] screenshare_core::CoreError),

    #[error("peer closed the connection")]
    Closed,

    #[error("control message too large: {len} bytes (max {max})")]
    MessageTooLarge { len: usize, max: usize },

    #[error("protocol version mismatch: ours {ours}, peer's {theirs}")]
    VersionMismatch { ours: u16, theirs: u16 },

    #[error("authentication failed")]
    AuthFailed,

    #[error("unexpected control message: {0}")]
    UnexpectedMessage(&'static str),

    #[error("peer reported error: {0}")]
    PeerError(String),
}

#[cfg(test)]
pub(crate) mod testutil {
    use screenshare_core::crypto::{Keypair, SessionKeys};
    use tokio::net::{TcpListener, TcpStream};

    /// Derive a matching (client, host) pair of session keys, the same way
    /// the real handshake does.
    pub fn key_pair() -> (SessionKeys, SessionKeys) {
        let client = Keypair::generate();
        let host = Keypair::generate();
        let client_pub = client.public;
        let host_pub = host.public;
        (
            client.into_session(&host_pub, true),
            host.into_session(&client_pub, false),
        )
    }

    /// Connected localhost TCP pair: (client end, host end).
    pub async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let (connected, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (connected.expect("connect"), accepted.expect("accept").0)
    }
}
