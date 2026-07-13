//! ScreenShare host: accepts a client over TCP, streams the selected monitor
//! over encrypted UDP, and replays received input events.
//!
//! Phase 1: direct-IP connections, one session at a time.

mod session;

use anyhow::Context;
use clap::Parser;
use screenshare_network::host_handshake;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(name = "screenshare-host", about = "ScreenShare host service")]
struct Args {
    /// Password clients must present to connect.
    #[arg(long, env = "SCREENSHARE_PASSWORD")]
    password: String,

    /// Name shown to connecting clients. Defaults to the computer name.
    #[arg(long)]
    name: Option<String>,

    /// Address to listen on.
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    /// TCP control port.
    #[arg(long, default_value_t = screenshare_core::DEFAULT_CONTROL_PORT)]
    port: u16,
}

fn host_name(args: &Args) -> String {
    args.name.clone().unwrap_or_else(|| {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "screenshare-host".into())
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let name = host_name(&args);

    let listener = TcpListener::bind((args.bind.as_str(), args.port))
        .await
        .with_context(|| format!("binding {}:{}", args.bind, args.port))?;
    tracing::info!(%name, addr = %listener.local_addr()?, "host listening");

    // Phase 1: sessions are handled one at a time; a second client connects
    // when the first session ends.
    loop {
        let (stream, peer) = listener.accept().await?;
        tracing::info!(%peer, "incoming connection");
        stream.set_nodelay(true).ok();

        match host_handshake(stream, &name, &args.password).await {
            Ok((control, client_name)) => {
                tracing::info!(%peer, client = %client_name, "client authenticated");
                if let Err(err) = session::run(control, peer).await {
                    tracing::warn!(%peer, error = %err, "session ended with error");
                } else {
                    tracing::info!(%peer, "session ended");
                }
            }
            Err(err) => tracing::warn!(%peer, error = %err, "handshake failed"),
        }
    }
}
