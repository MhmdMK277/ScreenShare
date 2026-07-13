//! Thin UDP wrappers around [`crate::packetize`] and [`crate::Reassembler`].

use std::net::SocketAddr;
use std::sync::Arc;

use screenshare_core::codec::EncodedFrame;
use screenshare_core::crypto::SessionKeys;
use screenshare_core::wire::HEADER_LEN;
use screenshare_core::MAX_CHUNK_PAYLOAD;
use tokio::net::UdpSocket;

use crate::packetize::packetize;
use crate::reassemble::{Reassembler, ReassemblyEvent};
use crate::NetworkError;

/// Room for header + max chunk + AEAD tag, with slack for future channels.
const RECV_BUF_LEN: usize = (HEADER_LEN + MAX_CHUNK_PAYLOAD + 16) * 2;

/// Host side: packetizes frames and sends them to the client's UDP port.
pub struct VideoSender {
    socket: UdpSocket,
    peer: SocketAddr,
    keys: Arc<SessionKeys>,
}

impl VideoSender {
    pub fn new(socket: UdpSocket, peer: SocketAddr, keys: impl Into<Arc<SessionKeys>>) -> Self {
        VideoSender {
            socket,
            peer,
            keys: keys.into(),
        }
    }

    /// Packetize and transmit one frame. Returns the number of datagrams
    /// sent.
    pub async fn send_frame(&self, frame: &EncodedFrame) -> Result<usize, NetworkError> {
        let packets = packetize(frame, &self.keys);
        for packet in &packets {
            self.socket.send_to(packet, self.peer).await?;
        }
        Ok(packets.len())
    }
}

/// Client side: receives datagrams and feeds them to a [`Reassembler`].
pub struct VideoReceiver {
    socket: UdpSocket,
    reassembler: Reassembler,
    buf: Vec<u8>,
}

impl VideoReceiver {
    pub fn new(socket: UdpSocket, keys: impl Into<Arc<SessionKeys>>) -> Self {
        VideoReceiver {
            socket,
            reassembler: Reassembler::new(keys),
            buf: vec![0u8; RECV_BUF_LEN],
        }
    }

    /// Await the next reassembly event: a complete frame, or a signal that
    /// the caller should request a keyframe.
    pub async fn next_event(&mut self) -> Result<ReassemblyEvent, NetworkError> {
        loop {
            let (len, _from) = self.socket.recv_from(&mut self.buf).await?;
            if let Some(event) = self.reassembler.push(&self.buf[..len])? {
                return Ok(event);
            }
        }
    }

    /// Datagrams dropped because AEAD authentication failed.
    pub fn auth_failures(&self) -> u64 {
        self.reassembler.auth_failures()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::key_pair;
    use screenshare_core::codec::CodecKind;

    #[tokio::test]
    async fn udp_frame_roundtrip() {
        let (client_keys, host_keys) = key_pair();

        let recv_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = recv_socket.local_addr().unwrap();
        let send_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let sender = VideoSender::new(send_socket, client_addr, host_keys);
        let mut receiver = VideoReceiver::new(recv_socket, client_keys);

        let frame = EncodedFrame {
            codec: CodecKind::Lz4Delta,
            sequence: 1,
            keyframe: true,
            width: 1280,
            height: 720,
            data: (0..50_000).map(|i| (i % 251) as u8).collect(),
        };

        let sent = sender.send_frame(&frame).await.unwrap();
        assert!(sent > 1, "50 KB frame must span multiple datagrams");

        match receiver.next_event().await.unwrap() {
            ReassemblyEvent::Frame(received) => {
                assert_eq!(received.sequence, frame.sequence);
                assert_eq!(received.width, frame.width);
                assert_eq!(received.height, frame.height);
                assert_eq!(received.keyframe, frame.keyframe);
                assert_eq!(received.data, frame.data);
            }
            ReassemblyEvent::NeedKeyframe => panic!("unexpected NeedKeyframe"),
        }
        assert_eq!(receiver.auth_failures(), 0);
    }
}
