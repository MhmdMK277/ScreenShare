//! Connection setup and the background network tasks: control channel,
//! video receive/decode, keepalive.

use anyhow::{bail, Context};
use screenshare_core::codec::VideoDecoder;
use screenshare_core::frame::MonitorInfo;
use screenshare_core::protocol::{ControlMessage, StreamConfig};
use screenshare_core::DEFAULT_CONTROL_PORT;
use screenshare_decoder::Lz4DeltaDecoder;
use screenshare_network::{client_handshake, ReassemblyEvent, VideoReceiver};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use winit::event_loop::EventLoopProxy;

use crate::{Args, UserEvent};

pub struct Session {
    /// Control messages funneled to the host through the sender task.
    pub msg_tx: mpsc::UnboundedSender<ControlMessage>,
    /// The monitor being streamed.
    pub monitor: MonitorInfo,
}

/// Keepalive ping cadence (also measures RTT in logs).
const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

pub async fn connect(args: &Args, proxy: EventLoopProxy<UserEvent>) -> anyhow::Result<Session> {
    let addr = if args.connect.contains(':') {
        args.connect.clone()
    } else {
        format!("{}:{}", args.connect, DEFAULT_CONTROL_PORT)
    };
    let client_name = args.name.clone().unwrap_or_else(|| {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "screenshare-client".into())
    });

    let stream = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connecting to {addr}"))?;
    stream.set_nodelay(true).ok();
    let mut control = client_handshake(stream, &client_name, &args.password)
        .await
        .context("handshake failed (wrong password?)")?;

    // Host offers its monitors; pick the requested one, else primary/first.
    let monitors = match control.recv().await? {
        ControlMessage::MonitorList { monitors } => monitors,
        ControlMessage::Error { message } => bail!("host error: {message}"),
        other => bail!("expected MonitorList, got {other:?}"),
    };
    let monitor = match args.monitor {
        Some(id) => monitors
            .iter()
            .find(|m| m.id == id)
            .with_context(|| format!("host has no monitor {id}"))?,
        None => monitors
            .iter()
            .find(|m| m.primary)
            .or_else(|| monitors.first())
            .context("host offered no monitors")?,
    }
    .clone();

    // Video arrives on our UDP socket; tell the host which port.
    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    let udp_port = udp.local_addr()?.port();
    control
        .send(&ControlMessage::StartStream {
            monitor_id: monitor.id,
            udp_port,
            config: StreamConfig { max_fps: args.fps },
        })
        .await?;

    let keys = control.keys();
    let (mut tx, mut rx) = control.split();
    let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<ControlMessage>();

    // Sender task: single owner of the encrypted tx half.
    tokio::spawn(async move {
        while let Some(msg) = msg_rx.recv().await {
            if let Err(err) = tx.send(&msg).await {
                tracing::warn!(error = %err, "control send failed");
                break;
            }
        }
    });

    // Video task: receive → reassemble → decode → hand frames to the UI.
    let video_proxy = proxy.clone();
    let video_msg_tx = msg_tx.clone();
    tokio::spawn(async move {
        let mut receiver = VideoReceiver::new(udp, keys);
        let mut decoder = Lz4DeltaDecoder::new();
        loop {
            match receiver.next_event().await {
                Ok(ReassemblyEvent::Frame(encoded)) => match decoder.decode(&encoded) {
                    Ok(Some(raw)) => {
                        if video_proxy.send_event(UserEvent::Frame(raw)).is_err() {
                            break; // UI gone
                        }
                    }
                    Ok(None) => {
                        video_msg_tx.send(ControlMessage::RequestKeyframe).ok();
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "decode failed, requesting keyframe");
                        video_msg_tx.send(ControlMessage::RequestKeyframe).ok();
                    }
                },
                Ok(ReassemblyEvent::NeedKeyframe) => {
                    video_msg_tx.send(ControlMessage::RequestKeyframe).ok();
                }
                Err(err) => {
                    video_proxy
                        .send_event(UserEvent::Disconnected(format!("video: {err}")))
                        .ok();
                    break;
                }
            }
        }
    });

    // Control receive task: pongs, host errors, disconnect detection.
    let ctrl_proxy = proxy;
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ControlMessage::Pong { timestamp_us }) => {
                    let now = now_us();
                    if now >= timestamp_us {
                        tracing::debug!(rtt_us = now - timestamp_us, "pong");
                    }
                }
                Ok(ControlMessage::Error { message }) => {
                    ctrl_proxy
                        .send_event(UserEvent::Disconnected(format!("host: {message}")))
                        .ok();
                    break;
                }
                Ok(other) => tracing::debug!(?other, "ignoring control message"),
                Err(err) => {
                    ctrl_proxy
                        .send_event(UserEvent::Disconnected(err.to_string()))
                        .ok();
                    break;
                }
            }
        }
    });

    // Keepalive pings.
    let ping_tx = msg_tx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PING_INTERVAL);
        loop {
            interval.tick().await;
            if ping_tx
                .send(ControlMessage::Ping {
                    timestamp_us: now_us(),
                })
                .is_err()
            {
                break;
            }
        }
    });

    Ok(Session { msg_tx, monitor })
}

fn now_us() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64
}
