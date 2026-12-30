use std::path::PathBuf;
use std::process::ExitCode;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Parser, Subcommand};
use kconnect_server::config::{AccessMode, ServerConfig};
use kconnect_server::storage::rotate_access_token;
use kconnect_server::{build_invite_uri, has_persisted_identity, start_server};
use qrcode::QrCode;
use qrcode::render::unicode;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "kconnect-server",
    version,
    about = "Self-hosted PQ-TLS signaling, STUN-lite, and zero-knowledge blind relay for K-Connect"
)]
struct Cli {
    /// Path to TOML configuration file (defaults to /etc/kconnect/server.toml if present)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Override persistent data directory (cert, key, access token)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the PQ-TLS signaling/relay TCP server, UDP STUN-lite responder, and health endpoint
    Serve {
        /// Override TCP listen address (e.g. 0.0.0.0:7443)
        #[arg(long)]
        listen: Option<String>,
        /// Override UDP STUN-lite listen address (e.g. 0.0.0.0:3478)
        #[arg(long)]
        stun: Option<String>,
        /// Override loopback HTTP health address (e.g. 127.0.0.1:7445, or "none" to disable)
        #[arg(long)]
        health: Option<String>,
        /// Override access mode ("private" or "open")
        #[arg(long)]
        mode: Option<AccessMode>,
    },
    /// Print the kconnect:// invite URI and terminal QR code from persisted server identity
    Invite {
        /// Public DNS hostname or IP address clients should connect to
        #[arg(long)]
        host: Option<String>,
        /// Public TCP signaling port (defaults to configured listen port)
        #[arg(long)]
        port: Option<u16>,
        /// Optional friendly server label embedded in the invite URI
        #[arg(long)]
        name: Option<String>,
        /// Omit terminal QR code output
        #[arg(long)]
        no_qr: bool,
    },
    /// Generate and persist a fresh access token (invalidating the previous token)
    RotateToken {
        /// Optional public host to also display the updated invite URI
        #[arg(long)]
        host: Option<String>,
        /// Optional public TCP port for the updated invite URI
        #[arg(long)]
        port: Option<u16>,
    },
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    let cli = Cli::parse();

    let mut cfg = match ServerConfig::load(cli.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = cli.data_dir {
        cfg.data_dir = dir;
    }

    match cli.command {
        Command::Serve {
            listen,
            stun,
            health,
            mode,
        } => {
            if let Some(l) = listen {
                cfg.listen_addr = l;
            }
            if let Some(s) = stun {
                cfg.udp_stun_addr = s;
            }
            if let Some(h) = health {
                let t = h.trim();
                cfg.health_addr = if t.is_empty()
                    || t.eq_ignore_ascii_case("none")
                    || t.eq_ignore_ascii_case("off")
                {
                    None
                } else {
                    Some(t.to_string())
                };
            }
            if let Some(m) = mode {
                cfg.access_mode = m;
            }

            let server = match start_server(cfg.clone()).await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to start server: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let spk_b64 = URL_SAFE_NO_PAD.encode(server.spk);
            println!("K-Connect Server listening:");
            println!("  TCP PQ-TLS : {}", server.tcp_addr);
            println!("  UDP STUN   : {}", server.udp_stun_addr);
            if let Some(h) = server.health_addr {
                println!("  Healthz    : http://{h}/healthz");
            }
            println!("  Mode       : {}", cfg.access_mode.as_str());
            println!("  SPK Pin    : {spk_b64}");

            wait_for_shutdown_signal().await;
            println!("Shutting down kconnect-server...");
            server.shutdown();
            ExitCode::SUCCESS
        }
        Command::Invite {
            host,
            port,
            name,
            no_qr,
        } => {
            let invite = match build_invite_uri(
                &cfg,
                host.as_deref(),
                port,
                name.as_deref(),
            ) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let uri_str = match invite.to_uri_string() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };

            println!("{uri_str}");
            if !no_qr {
                match QrCode::new(uri_str.as_bytes()) {
                    Ok(code) => {
                        let qr = code
                            .render::<unicode::Dense1x2>()
                            .dark_color(unicode::Dense1x2::Light)
                            .light_color(unicode::Dense1x2::Dark)
                            .quiet_zone(true)
                            .build();
                        println!("\n{qr}");
                    }
                    Err(e) => {
                        eprintln!("warning: failed to render QR code: {e}");
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Command::RotateToken { host, port } => {
            let new_token = match rotate_access_token(&cfg.data_dir) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error rotating token: {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!("Rotated access token in {}", cfg.data_dir.display());
            println!("New access token: {}", new_token.as_str());

            if has_persisted_identity(&cfg.data_dir)
                && (host.is_some() || cfg.public_host.is_some())
                && let Ok(invite) = build_invite_uri(&cfg, host.as_deref(), port, None)
                && let Ok(uri_str) = invite.to_uri_string()
            {
                println!("Updated invite URI:\n{uri_str}");
            }
            ExitCode::SUCCESS
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
