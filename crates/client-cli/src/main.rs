//! PortGate Linux CLI entrypoint (`portgate`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use portgate_client_cli::commands::{
    cmd_export_logs, cmd_probe, cmd_reload, cmd_renew, cmd_run, cmd_service_install,
    cmd_service_start, cmd_service_stop, cmd_service_uninstall, cmd_status, RunArgs,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "portgate",
    version,
    about = "PortGate tunnel client CLI for Linux"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the tunnel client in the foreground and expose the local Unix IPC socket
    Run {
        /// Path to declarative config.toml
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override initial session duration (e.g. 30m, 4h, 1h30m, 1d)
        #[arg(long)]
        duration: Option<String>,
        /// Override user configuration directory
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Override bootstrap auto-import hint directory
        #[arg(long)]
        bootstrap_dir: Option<PathBuf>,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Query current tunnel status, authoritative countdown, and mappings over local IPC
    Status {
        /// Output machine-readable JSON instead of formatted tables
        #[arg(long)]
        json: bool,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Zero-downtime hot reload of config.toml mappings over local IPC
    Reload {
        /// Path to updated config.toml (defaults to running process config path)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Request unified session renewal over local IPC
    Renew {
        /// Extension duration (e.g. 30m, 2h, 1h30m)
        #[arg(long)]
        duration: String,
        /// Optional renewal reason sent to administrators
        #[arg(long)]
        reason: Option<String>,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Locally probe private LAN targets (does not require server connectivity)
    Probe {
        /// Path to config.toml containing target mappings
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Override user configuration directory (used when daemon is offline)
        #[arg(long)]
        config_dir: Option<PathBuf>,
    },

    /// Export sanitized diagnostic logs and state snapshot as a ZIP archive
    ExportLogs {
        /// Destination ZIP archive path
        #[arg(long)]
        out: PathBuf,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Override user configuration directory (used when daemon is offline)
        #[arg(long)]
        config_dir: Option<PathBuf>,
    },

    /// Manage Linux systemd service integration
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceAction {
    /// Generate, install, and enable portgate.service
    Install {
        /// Path to config.toml
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override user configuration directory
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Override local Unix IPC socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Install as a per-user systemd unit (`systemctl --user`)
        #[arg(long)]
        user: bool,
    },
    /// Disable, stop, and remove portgate.service
    Uninstall {
        /// Operate on the per-user systemd unit (`systemctl --user`)
        #[arg(long)]
        user: bool,
    },
    /// Start portgate.service
    Start {
        /// Operate on the per-user systemd unit (`systemctl --user`)
        #[arg(long)]
        user: bool,
    },
    /// Stop portgate.service
    Stop {
        /// Operate on the per-user systemd unit (`systemctl --user`)
        #[arg(long)]
        user: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if matches!(cli.command, Commands::Run { .. }) {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    }

    let result = match cli.command {
        Commands::Run {
            config,
            duration,
            config_dir,
            bootstrap_dir,
            socket,
        } => {
            cmd_run(RunArgs {
                config,
                duration,
                config_dir,
                bootstrap_dir,
                socket,
            })
            .await
            .map(|()| None)
        }
        Commands::Status { json, socket } => cmd_status(socket, json).await.map(Some),
        Commands::Reload { config, socket } => cmd_reload(config, socket).await.map(Some),
        Commands::Renew {
            duration,
            reason,
            socket,
        } => cmd_renew(&duration, reason, socket).await.map(Some),
        Commands::Probe {
            config,
            socket,
            config_dir,
        } => cmd_probe(config, socket, config_dir).await.map(Some),
        Commands::ExportLogs {
            out,
            socket,
            config_dir,
        } => cmd_export_logs(&out, socket, config_dir).await.map(Some),
        Commands::Service { action } => match action {
            ServiceAction::Install {
                config,
                config_dir,
                socket,
                user,
            } => cmd_service_install(config, config_dir, socket, user).map(Some),
            ServiceAction::Uninstall { user } => cmd_service_uninstall(user).map(Some),
            ServiceAction::Start { user } => cmd_service_start(user).map(Some),
            ServiceAction::Stop { user } => cmd_service_stop(user).map(Some),
        },
    };

    match result {
        Ok(Some(output)) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
