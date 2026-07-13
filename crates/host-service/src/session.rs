//! One streaming session: monitor offer → StartStream → capture/encode/send
//! loop plus input replay, until the client disconnects or stops the stream.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use screenshare_capture::{create_backend, MonitorDesc};
use screenshare_core::codec::{EncodedFrame, VideoEncoder};
use screenshare_core::protocol::{ControlMessage, StreamConfig};
use screenshare_encoder::Lz4DeltaEncoder;
use screenshare_input::{create_injector, TargetBounds};
use screenshare_network::{SecureControl, VideoSender};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Encoded frames buffered between the capture thread and the UDP sender.
/// Small on purpose: when the network can't keep up we skip *capturing*
/// (latency first), never queue stale frames.
const FRAME_QUEUE: usize = 2;

pub async fn run(mut control: SecureControl, peer: SocketAddr) -> anyhow::Result<()> {
    // Enumerate monitors on a blocking thread (DXGI enumeration is sync).
    let monitors: Vec<MonitorDesc> =
        tokio::task::spawn_blocking(|| -> anyhow::Result<Vec<MonitorDesc>> {
            let mut backend = create_backend().context("creating capture backend")?;
            Ok(backend.monitors()?)
        })
        .await??;
    if monitors.is_empty() {
        control
            .send(&ControlMessage::Error {
                message: "host has no capturable monitors".into(),
            })
            .await
            .ok();
        bail!("no capturable monitors");
    }

    control
        .send(&ControlMessage::MonitorList {
            monitors: monitors.iter().map(|m| m.info.clone()).collect(),
        })
        .await?;

    // Wait for the client to pick a monitor.
    let (monitor_id, udp_port, config) = loop {
        match control.recv().await? {
            ControlMessage::StartStream {
                monitor_id,
                udp_port,
                config,
            } => break (monitor_id, udp_port, config),
            ControlMessage::Ping { timestamp_us } => {
                control
                    .send(&ControlMessage::Pong { timestamp_us })
                    .await?;
            }
            ControlMessage::StopStream => return Ok(()),
            other => bail!("expected StartStream, got {other:?}"),
        }
    };
    let monitor = monitors
        .iter()
        .find(|m| m.info.id == monitor_id)
        .with_context(|| format!("client requested unknown monitor {monitor_id}"))?;
    tracing::info!(
        monitor = %monitor.info.name,
        width = monitor.info.width,
        height = monitor.info.height,
        fps_cap = config.max_fps,
        "starting stream"
    );

    // Input injection targets the streamed monitor's rectangle.
    let mut injector = create_injector().context("creating input injector")?;
    injector.set_target_bounds(TargetBounds {
        left: monitor.left,
        top: monitor.top,
        width: monitor.info.width,
        height: monitor.info.height,
    });

    // Video goes to the client's address on the port it told us.
    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    let sender = VideoSender::new(udp, SocketAddr::new(peer.ip(), udp_port), control.keys());

    let (frame_tx, mut frame_rx) = mpsc::channel::<EncodedFrame>(FRAME_QUEUE);
    let keyframe_wanted = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));

    let capture_thread = std::thread::spawn({
        let keyframe_wanted = Arc::clone(&keyframe_wanted);
        let stop = Arc::clone(&stop);
        move || capture_encode_loop(monitor_id, config, frame_tx, keyframe_wanted, stop)
    });

    let send_task = tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if let Err(err) = sender.send_frame(&frame).await {
                tracing::warn!(error = %err, "sending frame failed");
                break;
            }
        }
    });

    // Control loop: input replay, keyframe requests, keepalive.
    let (mut tx, mut rx) = control.split();
    let result: anyhow::Result<()> = async {
        loop {
            match rx.recv().await {
                Ok(ControlMessage::Input(event)) => {
                    if let Err(err) = injector.inject(event) {
                        tracing::warn!(error = %err, "input injection failed");
                    }
                }
                Ok(ControlMessage::RequestKeyframe) => {
                    keyframe_wanted.store(true, Ordering::Relaxed);
                }
                Ok(ControlMessage::Ping { timestamp_us }) => {
                    tx.send(&ControlMessage::Pong { timestamp_us }).await?;
                }
                Ok(ControlMessage::StopStream) => return Ok(()),
                Ok(ControlMessage::Error { message }) => bail!("client error: {message}"),
                Ok(other) => tracing::debug!(?other, "ignoring control message"),
                Err(screenshare_network::NetworkError::Closed) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
    }
    .await;

    stop.store(true, Ordering::Relaxed);
    send_task.abort();
    if let Err(panic) = capture_thread.join() {
        tracing::error!(?panic, "capture thread panicked");
    }
    result
}

/// Blocking loop on its own thread: paced capture → delta encode → queue.
/// Skips capture (not encoding) when the queue is full so the delta chain
/// stays unbroken and nothing stale is ever sent.
fn capture_encode_loop(
    monitor_id: u32,
    config: StreamConfig,
    frame_tx: mpsc::Sender<EncodedFrame>,
    keyframe_wanted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let result = (|| -> anyhow::Result<()> {
        let mut backend = create_backend()?;
        let mut capture = backend.open(monitor_id)?;
        let mut encoder = Lz4DeltaEncoder::new();

        let interval = Duration::from_secs_f64(1.0 / config.max_fps.clamp(1, 240) as f64);
        let mut next_frame_at = Instant::now();

        // First frame must be a keyframe so the client can start decoding.
        keyframe_wanted.store(true, Ordering::Relaxed);

        while !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now < next_frame_at {
                std::thread::sleep(next_frame_at - now);
            }

            let Some(raw) = capture.next_frame(100)? else {
                continue; // timeout or unchanged screen
            };
            next_frame_at = Instant::now() + interval;

            // Backpressure: queue full means the network is behind — skip
            // this capture entirely rather than encode a frame we'd drop.
            if frame_tx.capacity() == 0 {
                continue;
            }

            let force = keyframe_wanted.swap(false, Ordering::Relaxed);
            let encoded = encoder.encode(&raw, force)?;
            if frame_tx.blocking_send(encoded).is_err() {
                break; // session over
            }
        }
        Ok(())
    })();

    if let Err(err) = result {
        if !stop.load(Ordering::Relaxed) {
            tracing::error!(error = %err, "capture loop failed");
        }
    }
}
