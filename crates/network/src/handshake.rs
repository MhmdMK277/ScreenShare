//! Handshake orchestration over a fresh TCP connection.
//!
//! ```text
//! client                                host
//!   | -- ClientHello {ver, pub, name} --> |
//!   | <-- HostHello {ver, pub, name} ---- |   (both derive session keys)
//!   | -- AuthProof {hmac} --------------> |   (client proves the password)
//!   | <-- AuthResult {ok} --------------- |
//!   |     ... everything encrypted ...    |
//! ```
//!
//! The hello/auth messages travel in cleartext frames by design: they carry
//! only public keys, names, and MACs (see `screenshare_core::crypto`).

use std::time::Duration;

use screenshare_core::crypto::Keypair;
use screenshare_core::protocol::ControlMessage;
use screenshare_core::PROTOCOL_VERSION;
use tokio::net::TcpStream;

use crate::control::{ControlChannel, SecureControl};
use crate::NetworkError;

/// Delay before answering a failed password proof, to slow brute force.
const AUTH_FAILURE_DELAY: Duration = Duration::from_millis(500);

/// Client side: send `ClientHello`, process `HostHello`, prove the password,
/// await the verdict. On success the channel is upgraded to encrypted.
pub async fn client_handshake(
    stream: TcpStream,
    client_name: &str,
    password: &str,
) -> Result<SecureControl, NetworkError> {
    let keypair = Keypair::generate();
    let mut channel = ControlChannel::new(stream);

    channel
        .send_plain(&ControlMessage::ClientHello {
            version: PROTOCOL_VERSION,
            public_key: keypair.public,
            name: client_name.to_owned(),
        })
        .await?;

    let (host_version, host_public) = match channel.recv_plain().await? {
        ControlMessage::HostHello {
            version,
            public_key,
            ..
        } => (version, public_key),
        ControlMessage::Error { message } => return Err(NetworkError::PeerError(message)),
        _ => return Err(NetworkError::UnexpectedMessage("expected HostHello")),
    };
    if host_version != PROTOCOL_VERSION {
        let _ = channel
            .send_plain(&ControlMessage::Error {
                message: format!(
                    "protocol version mismatch: client {PROTOCOL_VERSION}, host {host_version}"
                ),
            })
            .await;
        return Err(NetworkError::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs: host_version,
        });
    }

    let keys = keypair.into_session(&host_public, true);
    channel
        .send_plain(&ControlMessage::AuthProof {
            proof: keys.password_proof(password),
        })
        .await?;

    match channel.recv_plain().await? {
        ControlMessage::AuthResult { ok: true } => Ok(channel.into_secure(keys)),
        ControlMessage::AuthResult { ok: false } => Err(NetworkError::AuthFailed),
        ControlMessage::Error { message } => Err(NetworkError::PeerError(message)),
        _ => Err(NetworkError::UnexpectedMessage("expected AuthResult")),
    }
}

/// Host side: accept `ClientHello`, reply `HostHello`, verify the client's
/// password proof. Returns the encrypted channel and the client's name.
pub async fn host_handshake(
    stream: TcpStream,
    host_name: &str,
    password: &str,
) -> Result<(SecureControl, String), NetworkError> {
    let mut channel = ControlChannel::new(stream);

    let (client_version, client_public, client_name) = match channel.recv_plain().await? {
        ControlMessage::ClientHello {
            version,
            public_key,
            name,
        } => (version, public_key, name),
        ControlMessage::Error { message } => return Err(NetworkError::PeerError(message)),
        _ => return Err(NetworkError::UnexpectedMessage("expected ClientHello")),
    };
    if client_version != PROTOCOL_VERSION {
        let _ = channel
            .send_plain(&ControlMessage::Error {
                message: format!(
                    "protocol version mismatch: host {PROTOCOL_VERSION}, client {client_version}"
                ),
            })
            .await;
        return Err(NetworkError::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs: client_version,
        });
    }

    let keypair = Keypair::generate();
    channel
        .send_plain(&ControlMessage::HostHello {
            version: PROTOCOL_VERSION,
            public_key: keypair.public,
            name: host_name.to_owned(),
        })
        .await?;
    let keys = keypair.into_session(&client_public, false);

    let proof = match channel.recv_plain().await? {
        ControlMessage::AuthProof { proof } => proof,
        ControlMessage::Error { message } => return Err(NetworkError::PeerError(message)),
        _ => return Err(NetworkError::UnexpectedMessage("expected AuthProof")),
    };
    if !keys.verify_password_proof(password, &proof) {
        tracing::warn!(client = %client_name, "rejecting client: bad password proof");
        tokio::time::sleep(AUTH_FAILURE_DELAY).await;
        let _ = channel
            .send_plain(&ControlMessage::AuthResult { ok: false })
            .await;
        return Err(NetworkError::AuthFailed);
    }

    channel
        .send_plain(&ControlMessage::AuthResult { ok: true })
        .await?;
    Ok((channel.into_secure(keys), client_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::tcp_pair;
    use screenshare_core::input::InputEvent;

    #[tokio::test]
    async fn handshake_then_encrypted_exchange() {
        let (client_stream, host_stream) = tcp_pair().await;
        let (client_result, host_result) = tokio::join!(
            client_handshake(client_stream, "laptop", "hunter2"),
            host_handshake(host_stream, "desktop", "hunter2"),
        );
        let mut client = client_result.expect("client handshake");
        let (mut host, client_name) = host_result.expect("host handshake");
        assert_eq!(client_name, "laptop");

        // Client → host: an input event, then a ping.
        client
            .send(&ControlMessage::Input(InputEvent::MouseMove {
                x: 0.5,
                y: 0.25,
            }))
            .await
            .unwrap();
        client
            .send(&ControlMessage::Ping { timestamp_us: 42 })
            .await
            .unwrap();

        match host.recv().await.unwrap() {
            ControlMessage::Input(InputEvent::MouseMove { x, y }) => {
                assert_eq!(x, 0.5);
                assert_eq!(y, 0.25);
            }
            other => panic!("expected Input, got {other:?}"),
        }
        match host.recv().await.unwrap() {
            ControlMessage::Ping { timestamp_us } => {
                host.send(&ControlMessage::Pong { timestamp_us })
                    .await
                    .unwrap();
            }
            other => panic!("expected Ping, got {other:?}"),
        }
        assert!(matches!(
            client.recv().await.unwrap(),
            ControlMessage::Pong { timestamp_us: 42 }
        ));
    }

    #[tokio::test]
    async fn wrong_password_rejected_on_both_sides() {
        let (client_stream, host_stream) = tcp_pair().await;
        let (client_result, host_result) = tokio::join!(
            client_handshake(client_stream, "laptop", "wrong"),
            host_handshake(host_stream, "desktop", "right"),
        );
        assert!(matches!(client_result, Err(NetworkError::AuthFailed)));
        assert!(matches!(host_result, Err(NetworkError::AuthFailed)));
    }

    #[tokio::test]
    async fn version_mismatch_rejected_with_error_message() {
        let (client_stream, host_stream) = tcp_pair().await;
        let mut old_client = ControlChannel::new(client_stream);
        let (client_seen, host_result) = tokio::join!(
            async {
                old_client
                    .send_plain(&ControlMessage::ClientHello {
                        version: PROTOCOL_VERSION + 1,
                        public_key: [0u8; 32],
                        name: "future".into(),
                    })
                    .await
                    .unwrap();
                old_client.recv_plain().await
            },
            host_handshake(host_stream, "desktop", "pw"),
        );
        assert!(matches!(
            host_result,
            Err(NetworkError::VersionMismatch { theirs, .. }) if theirs == PROTOCOL_VERSION + 1
        ));
        assert!(matches!(client_seen.unwrap(), ControlMessage::Error { .. }));
    }
}
