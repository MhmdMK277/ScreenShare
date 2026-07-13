//! ScreenShare client: connects to a host, shows the remote desktop in a
//! window, and forwards keyboard/mouse input.

mod inputmap;
mod net;
mod view;

use std::num::NonZeroU32;
use std::rc::Rc;

use anyhow::Context;
use clap::Parser;
use screenshare_core::frame::RawFrame;
use screenshare_core::protocol::ControlMessage;
use winit::event::{Event, WindowEvent};
use winit::event_loop::{ControlFlow, EventLoopBuilder};
use winit::window::WindowBuilder;

#[derive(Parser)]
#[command(name = "screenshare-client", about = "ScreenShare client viewer")]
struct Args {
    /// Host to connect to: ip or ip:port.
    #[arg(long)]
    connect: String,

    /// Host password.
    #[arg(long, env = "SCREENSHARE_PASSWORD")]
    password: String,

    /// Client name shown on the host.
    #[arg(long)]
    name: Option<String>,

    /// Monitor id to stream (defaults to the host's primary monitor).
    #[arg(long)]
    monitor: Option<u32>,

    /// Frame-rate cap requested from the host.
    #[arg(long, default_value_t = 60)]
    fps: u32,
}

/// Events delivered from the network tasks into the winit loop.
pub enum UserEvent {
    Frame(RawFrame),
    Disconnected(String),
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event()
        .build()
        .context("creating event loop")?;
    let proxy = event_loop.create_proxy();

    // Networking runs on a tokio runtime in background threads; the winit
    // loop stays on the main thread and receives frames via the proxy.
    let runtime = tokio::runtime::Runtime::new()?;
    let session = runtime.block_on(net::connect(&args, proxy))?;
    tracing::info!(
        monitor = %session.monitor.name,
        width = session.monitor.width,
        height = session.monitor.height,
        "connected, streaming"
    );

    let window = Rc::new(
        WindowBuilder::new()
            .with_title(format!(
                "ScreenShare — {} ({}×{})",
                args.connect, session.monitor.width, session.monitor.height
            ))
            .with_inner_size(winit::dpi::PhysicalSize::new(1280u32, 720u32))
            .build(&event_loop)?,
    );
    let context = softbuffer::Context::new(window.clone())
        .map_err(|e| anyhow::anyhow!("softbuffer context: {e}"))?;
    let mut surface = softbuffer::Surface::new(&context, window.clone())
        .map_err(|e| anyhow::anyhow!("softbuffer surface: {e}"))?;

    let msg_tx = session.msg_tx.clone();
    let mut current: Option<RawFrame> = None;
    let mut cursor_norm: Option<(f64, f64)> = None;
    let _runtime = runtime; // keep network tasks alive for the loop's lifetime

    event_loop.run(move |event, elwt| {
        elwt.set_control_flow(ControlFlow::Wait);
        match event {
            Event::UserEvent(UserEvent::Frame(frame)) => {
                current = Some(frame);
                window.request_redraw();
            }
            Event::UserEvent(UserEvent::Disconnected(reason)) => {
                tracing::info!(%reason, "disconnected");
                elwt.exit();
            }
            Event::WindowEvent { event, .. } => match event {
                WindowEvent::CloseRequested => {
                    msg_tx.send(ControlMessage::StopStream).ok();
                    elwt.exit();
                }
                WindowEvent::RedrawRequested => {
                    let size = window.inner_size();
                    let (Some(w), Some(h)) =
                        (NonZeroU32::new(size.width), NonZeroU32::new(size.height))
                    else {
                        return; // minimized
                    };
                    if surface.resize(w, h).is_err() {
                        return;
                    }
                    let Ok(mut buffer) = surface.buffer_mut() else {
                        return;
                    };
                    match &current {
                        Some(frame) => {
                            view::blit(frame, &mut buffer, size.width, size.height)
                        }
                        None => buffer.fill(0),
                    }
                    buffer.present().ok();
                }
                WindowEvent::CursorMoved { position, .. } => {
                    let Some(frame) = &current else { return };
                    let size = window.inner_size();
                    if let Some((x, y)) = view::map_cursor(
                        (position.x, position.y),
                        (size.width, size.height),
                        (frame.width, frame.height),
                    ) {
                        cursor_norm = Some((x, y));
                        msg_tx
                            .send(ControlMessage::Input(
                                screenshare_core::input::InputEvent::MouseMove { x, y },
                            ))
                            .ok();
                    }
                }
                WindowEvent::MouseInput { state, button, .. } => {
                    // Only forward clicks that land on the remote image.
                    if cursor_norm.is_none() {
                        return;
                    }
                    if let Some(ev) = inputmap::mouse_button(button, state) {
                        msg_tx.send(ControlMessage::Input(ev)).ok();
                    }
                }
                WindowEvent::MouseWheel { delta, .. } => {
                    msg_tx
                        .send(ControlMessage::Input(inputmap::wheel(delta)))
                        .ok();
                }
                WindowEvent::KeyboardInput { event, .. } => {
                    if let Some(ev) = inputmap::key(&event) {
                        msg_tx.send(ControlMessage::Input(ev)).ok();
                    }
                }
                _ => {}
            },
            _ => {}
        }
    })?;
    Ok(())
}
