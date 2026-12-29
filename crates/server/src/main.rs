//! PortGate single-binary server entry point.
//!
//! Hosts the unified TLS 1.3 ALPN ingress (`portgate-tunnel/1` + HTTPS management API &
//! embedded React Web UI), optional UDP QUIC ingress, dynamic TCP/UDP port-pool gateway,
//! and clean `SIGINT`/`SIGTERM` graceful shutdown.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use portgate_server::gateway::{ServerConfig, ServerRuntime};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// PortGate controlled TCP/UDP reverse-tunnel & web management server.
#[derive(Debug, Parser)]
#[command(name = "portgate-server", version, about)]
struct Cli {
    /// Unified TCP TLS 1.3 ALPN listen address (env: PORTGATE_LISTEN, default: 0.0.0.0:443).
    #[arg(long)]
    listen: Option<SocketAddr>,

    /// Optional explicit UDP QUIC listen address (defaults to same address/port as --listen).
    #[arg(long)]
    quic_listen: Option<SocketAddr>,

    /// Optional plain HTTP listen address for local development/debugging (disabled by default).
    #[arg(long)]
    plain_http_listen: Option<SocketAddr>,

    /// Persistent data directory for SQLite DB, 0600 master key, TLS certs, GeoIP & artifacts
    /// (env: PORTGATE_DATA_DIR, default: ./data).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Path to PEM TLS certificate chain (env: PORTGATE_TLS_CERT; auto-generates self-signed if omitted).
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// Path to PEM TLS private key (env: PORTGATE_TLS_KEY).
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Public hostname or IP advertised to clients and shown in Web UI (env: PORTGATE_PUBLIC_HOST).
    #[arg(long)]
    public_host: Option<String>,

    /// Enable optional UDP QUIC tunnel ingress (env: PORTGATE_ENABLE_QUIC, default: true).
    #[arg(long, default_missing_value = "true", num_args = 0..=1)]
    enable_quic: Option<bool>,

    /// Tracing log level filter (env: PORTGATE_LOG_LEVEL or RUST_LOG, default: info).
    #[arg(long)]
    log_level: Option<String>,
}

fn env_var_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_env_bool(key: &str) -> Result<Option<bool>> {
    match env_var_non_empty(key) {
        None => Ok(None),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            _ => anyhow::bail!("invalid boolean value for {key}: '{raw}'"),
        },
    }
}

fn resolve_config(cli: Cli) -> Result<(ServerConfig, String)> {
    let mut cfg = ServerConfig::default();

    if let Some(addr) = cli.listen {
        cfg.listen_addr = addr;
    } else if let Some(raw) = env_var_non_empty("PORTGATE_LISTEN") {
        cfg.listen_addr = raw
            .parse()
            .with_context(|| format!("invalid PORTGATE_LISTEN socket address '{raw}'"))?;
    }

    if let Some(addr) = cli.quic_listen {
        cfg.quic_listen_addr = Some(addr);
    } else if let Some(raw) = env_var_non_empty("PORTGATE_QUIC_LISTEN") {
        cfg.quic_listen_addr = Some(
            raw.parse()
                .with_context(|| format!("invalid PORTGATE_QUIC_LISTEN socket address '{raw}'"))?,
        );
    }

    if let Some(addr) = cli.plain_http_listen {
        cfg.plain_http_listen_addr = Some(addr);
    } else if let Some(raw) = env_var_non_empty("PORTGATE_PLAIN_HTTP_LISTEN") {
        cfg.plain_http_listen_addr = Some(raw.parse().with_context(|| {
            format!("invalid PORTGATE_PLAIN_HTTP_LISTEN socket address '{raw}'")
        })?);
    }

    if let Some(dir) = cli.data_dir {
        cfg.data_dir = dir;
    } else if let Some(raw) = env_var_non_empty("PORTGATE_DATA_DIR") {
        cfg.data_dir = PathBuf::from(raw);
    }

    cfg.tls_cert_path = cli
        .tls_cert
        .or_else(|| env_var_non_empty("PORTGATE_TLS_CERT").map(PathBuf::from));
    cfg.tls_key_path = cli
        .tls_key
        .or_else(|| env_var_non_empty("PORTGATE_TLS_KEY").map(PathBuf::from));
    cfg.public_host = cli
        .public_host
        .or_else(|| env_var_non_empty("PORTGATE_PUBLIC_HOST"));

    if let Some(flag) = cli.enable_quic {
        cfg.enable_quic = flag;
    } else if let Some(flag) = parse_env_bool("PORTGATE_ENABLE_QUIC")? {
        cfg.enable_quic = flag;
    }

    let log_level = cli
        .log_level
        .or_else(|| env_var_non_empty("PORTGATE_LOG_LEVEL"))
        .or_else(|| env_var_non_empty("RUST_LOG"))
        .unwrap_or_else(|| "info".to_owned());

    Ok((cfg, log_level))
}

fn init_tracing(log_level: &str) {
    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("received SIGINT (Ctrl+C), shutting down");
        }
        _ = terminate => {
            info!("received SIGTERM, shutting down");
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let (config, log_level) = resolve_config(cli)?;
    init_tracing(&log_level);

    let runtime = ServerRuntime::start(config).await?;
    println!("PortGate Server v{}", env!("CARGO_PKG_VERSION"));
    println!("  TLS ALPN Ingress : https://{} (ALPN: portgate-tunnel/1, h2, http/1.1)", runtime.tls_addr());
    if let Some(quic_addr) = runtime.quic_addr() {
        println!("  QUIC UDP Ingress : udp://{} (ALPN: portgate-tunnel/1)", quic_addr);
    }
    if let Some(http_addr) = runtime.plain_http_addr() {
        println!("  Plain HTTP Dev   : http://{}", http_addr);
    }
    println!("  TLS Cert SHA-256 : {}", runtime.cert_sha256());

    wait_for_shutdown_signal().await;
    runtime.shutdown().await?;
    Ok(())
}
