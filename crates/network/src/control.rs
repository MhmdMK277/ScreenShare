//! TCP control channel: length-prefixed frames, cleartext for the handshake,
//! AEAD-sealed for everything after.
//!
//! Wire format: `u32` little-endian length prefix followed by the payload.
//! For encrypted messages the payload is
//! `keys.seal(counter_nonce(n), bincode(msg), aad = b"ctrl")`, where `n` is a
//! per-direction counter starting at 0 — so send and receive halves can be
//! split across tasks without sharing nonce state.

use std::sync::Arc;

use screenshare_core::crypto::{counter_nonce, SessionKeys};
use screenshare_core::protocol::{ControlMessage, MAX_CONTROL_MESSAGE};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use crate::NetworkError;

const CONTROL_AAD: &[u8] = b"ctrl";
/// ChaCha20-Poly1305 tag appended by `seal`.
const TAG_LEN: usize = 16;

fn map_eof(err: std::io::Error) -> NetworkError {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        NetworkError::Closed
    } else {
        NetworkError::Io(err)
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), NetworkError> {
    let len = u32::try_from(payload.len()).map_err(|_| NetworkError::MessageTooLarge {
        len: payload.len(),
        max: u32::MAX as usize,
    })?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one length-prefixed frame, rejecting lengths above `max` *before*
/// allocating anything.
async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>, NetworkError> {
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await.map_err(map_eof)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > max {
        return Err(NetworkError::MessageTooLarge { len, max });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.map_err(map_eof)?;
    Ok(payload)
}

/// Cleartext control channel, used only during the handshake.
pub struct ControlChannel {
    stream: TcpStream,
}

impl ControlChannel {
    pub fn new(stream: TcpStream) -> Self {
        ControlChannel { stream }
    }

    pub async fn send_plain(&mut self, msg: &ControlMessage) -> Result<(), NetworkError> {
        let payload = msg.encode()?;
        if payload.len() > MAX_CONTROL_MESSAGE {
            return Err(NetworkError::MessageTooLarge {
                len: payload.len(),
                max: MAX_CONTROL_MESSAGE,
            });
        }
        write_frame(&mut self.stream, &payload).await
    }

    pub async fn recv_plain(&mut self) -> Result<ControlMessage, NetworkError> {
        let payload = read_frame(&mut self.stream, MAX_CONTROL_MESSAGE).await?;
        Ok(ControlMessage::decode(&payload)?)
    }

    /// Upgrade to encrypted transport after a successful handshake.
    pub fn into_secure(self, keys: SessionKeys) -> SecureControl {
        let (reader, writer) = self.stream.into_split();
        let keys = Arc::new(keys);
        SecureControl {
            tx: SecureControlTx {
                writer,
                keys: Arc::clone(&keys),
                counter: 0,
            },
            rx: SecureControlRx {
                reader,
                keys,
                counter: 0,
            },
        }
    }
}

/// Encrypted control channel (both directions).
pub struct SecureControl {
    tx: SecureControlTx,
    rx: SecureControlRx,
}

impl SecureControl {
    pub async fn send(&mut self, msg: &ControlMessage) -> Result<(), NetworkError> {
        self.tx.send(msg).await
    }

    pub async fn recv(&mut self) -> Result<ControlMessage, NetworkError> {
        self.rx.recv().await
    }

    /// Session keys, shareable with the UDP video path
    /// ([`crate::VideoSender`] / [`crate::VideoReceiver`]).
    pub fn keys(&self) -> Arc<SessionKeys> {
        Arc::clone(&self.tx.keys)
    }

    /// Split into independently owned halves for concurrent read/write from
    /// separate tasks. Each half keeps its own nonce counter.
    pub fn split(self) -> (SecureControlTx, SecureControlRx) {
        (self.tx, self.rx)
    }
}

/// Sending half of a [`SecureControl`].
pub struct SecureControlTx {
    writer: OwnedWriteHalf,
    keys: Arc<SessionKeys>,
    counter: u64,
}

impl SecureControlTx {
    pub async fn send(&mut self, msg: &ControlMessage) -> Result<(), NetworkError> {
        let plaintext = msg.encode()?;
        if plaintext.len() > MAX_CONTROL_MESSAGE {
            return Err(NetworkError::MessageTooLarge {
                len: plaintext.len(),
                max: MAX_CONTROL_MESSAGE,
            });
        }
        let sealed = self
            .keys
            .seal(&counter_nonce(self.counter), &plaintext, CONTROL_AAD);
        // Advance even if the write fails: a nonce must never be reused.
        self.counter += 1;
        write_frame(&mut self.writer, &sealed).await
    }
}

/// Receiving half of a [`SecureControl`].
pub struct SecureControlRx {
    reader: OwnedReadHalf,
    keys: Arc<SessionKeys>,
    counter: u64,
}

impl SecureControlRx {
    pub async fn recv(&mut self) -> Result<ControlMessage, NetworkError> {
        let sealed = read_frame(&mut self.reader, MAX_CONTROL_MESSAGE + TAG_LEN).await?;
        let plaintext = self
            .keys
            .open(&counter_nonce(self.counter), &sealed, CONTROL_AAD)?;
        self.counter += 1;
        Ok(ControlMessage::decode(&plaintext)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{key_pair, tcp_pair};

    #[tokio::test]
    async fn plain_roundtrip() {
        let (a, b) = tcp_pair().await;
        let mut sender = ControlChannel::new(a);
        let mut receiver = ControlChannel::new(b);

        let msg = ControlMessage::ClientHello {
            version: 1,
            public_key: [7u8; 32],
            name: "laptop".into(),
        };
        let (sent, received) = tokio::join!(sender.send_plain(&msg), receiver.recv_plain());
        sent.unwrap();
        match received.unwrap() {
            ControlMessage::ClientHello {
                version,
                public_key,
                name,
            } => {
                assert_eq!(version, 1);
                assert_eq!(public_key, [7u8; 32]);
                assert_eq!(name, "laptop");
            }
            other => panic!("wrong message: {other:?}"),
        }
    }

    #[tokio::test]
    async fn length_prefix_bomb_rejected() {
        let (mut raw, b) = tcp_pair().await;
        let mut receiver = ControlChannel::new(b);

        // A 1 GiB length prefix must be rejected before any allocation, from
        // the prefix alone (no body follows).
        let (written, received) = tokio::join!(
            async move { raw.write_all(&(1u32 << 30).to_le_bytes()).await },
            receiver.recv_plain(),
        );
        written.unwrap();
        match received {
            Err(NetworkError::MessageTooLarge { len, max }) => {
                assert_eq!(len, 1 << 30);
                assert_eq!(max, MAX_CONTROL_MESSAGE);
            }
            other => panic!("expected MessageTooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn secure_roundtrip_and_split() {
        let (a, b) = tcp_pair().await;
        let (client_keys, host_keys) = key_pair();
        let mut client = ControlChannel::new(a).into_secure(client_keys);
        let mut host = ControlChannel::new(b).into_secure(host_keys);

        // Two messages each way: exercises the per-direction counters.
        for stamp in [1u64, 2] {
            let ping = ControlMessage::Ping {
                timestamp_us: stamp,
            };
            let (sent, received) = tokio::join!(client.send(&ping), host.recv());
            sent.unwrap();
            assert!(matches!(
                received.unwrap(),
                ControlMessage::Ping { timestamp_us } if timestamp_us == stamp
            ));
        }

        // Counters survive splitting.
        let (mut client_tx, mut client_rx) = client.split();
        let (mut host_tx, mut host_rx) = host.split();
        let (client_side, host_side) = tokio::join!(
            async {
                client_tx
                    .send(&ControlMessage::Ping { timestamp_us: 3 })
                    .await
                    .unwrap();
                client_rx.recv().await.unwrap()
            },
            async {
                let msg = host_rx.recv().await.unwrap();
                assert!(matches!(msg, ControlMessage::Ping { timestamp_us: 3 }));
                host_tx
                    .send(&ControlMessage::Pong { timestamp_us: 3 })
                    .await
                    .unwrap();
                msg
            },
        );
        assert!(matches!(
            client_side,
            ControlMessage::Pong { timestamp_us: 3 }
        ));
        assert!(matches!(
            host_side,
            ControlMessage::Ping { timestamp_us: 3 }
        ));
    }
}
