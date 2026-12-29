#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "--version" | "-V" => {
                println!("portgate-desktop {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--smoke-verify" => {
                let report_path = args.get(1).map(PathBuf::from);
                if let Err(err) = portgate_windows::app::run_smoke_verify(report_path.as_deref()) {
                    eprintln!("PortGate smoke-verify failed: {err}");
                    std::process::exit(1);
                }
                return;
            }
            _ => {}
        }
    }

    if let Err(err) = portgate_windows::app::run_desktop_app() {
        eprintln!("PortGate desktop fatal error: {err}");
        std::process::exit(1);
    }
}
