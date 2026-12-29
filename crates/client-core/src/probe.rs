//! Strict LAN target validation and concurrent local TCP / UDP connectivity probing.
//!
//! Runs completely independently of the tunnel connection so operators can pre-check
//! private LAN targets even before connecting or while the server is offline.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use portgate_protocol::{
    validate_port, validate_target_ip, IpcProbeResult, IpcProbeTarget, MappingProtocol,
};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

/// Default per-target connectivity probe timeout (`3s`, LLD & Wave 2B spec).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Wait window after sending a UDP probe datagram to detect immediate responses or
/// kernel ICMP Port Unreachable (`ECONNREFUSED`) feedback without stalling silent UDP services.
const UDP_ICMP_WAIT_CAP: Duration = Duration::from_millis(200);

/// Maximum concurrent local probe tasks.
const MAX_CONCURRENT_PROBES: usize = 32;

/// Validates a probe target strictly: IPv4/IPv6 literal only (domains rejected) and port `1..=65535`.
pub fn validate_probe_target(target: &IpcProbeTarget) -> Result<SocketAddr, String> {
    let ip = validate_target_ip(&target.target_ip).map_err(|e| e.to_string())?;
    let port = validate_port(target.target_port).map_err(|e| e.to_string())?;
    Ok(SocketAddr::new(ip, port))
}

/// Probes a single private LAN TCP or UDP target with bounded timeout.
pub async fn probe_single_target(target: IpcProbeTarget, timeout: Duration) -> IpcProbeResult {
    let addr = match validate_probe_target(&target) {
        Ok(addr) => addr,
        Err(reason) => {
            return IpcProbeResult {
                local_rule_id: target.local_rule_id,
                protocol: target.protocol,
                target_ip: target.target_ip,
                target_port: target.target_port,
                reachable: false,
                rtt_ms: None,
                error_msg: Some(reason),
            };
        }
    };

    match target.protocol {
        MappingProtocol::Tcp => probe_tcp(target, addr, timeout).await,
        MappingProtocol::Udp => probe_udp(target, addr, timeout).await,
    }
}

/// Concurrently probes all supplied targets while preserving their original order.
pub async fn probe_targets_concurrent(
    targets: Vec<IpcProbeTarget>,
    timeout: Duration,
) -> Vec<IpcProbeResult> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
    let futures = targets.into_iter().map(|target| {
        let sem = Arc::clone(&sem);
        async move {
            let _permit = sem.acquire_owned().await;
            probe_single_target(target, timeout).await
        }
    });
    join_all(futures).await
}

async fn probe_tcp(target: IpcProbeTarget, addr: SocketAddr, timeout: Duration) -> IpcProbeResult {
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            IpcProbeResult {
                local_rule_id: target.local_rule_id,
                protocol: target.protocol,
                target_ip: target.target_ip,
                target_port: target.target_port,
                reachable: true,
                rtt_ms: Some(started.elapsed().as_millis() as u64),
                error_msg: None,
            }
        }
        Ok(Err(err)) => IpcProbeResult {
            local_rule_id: target.local_rule_id,
            protocol: target.protocol,
            target_ip: target.target_ip,
            target_port: target.target_port,
            reachable: false,
            rtt_ms: None,
            error_msg: Some(describe_io_error("TCP", &err)),
        },
        Err(_) => IpcProbeResult {
            local_rule_id: target.local_rule_id,
            protocol: target.protocol,
            target_ip: target.target_ip,
            target_port: target.target_port,
            reachable: false,
            rtt_ms: None,
            error_msg: Some(format!(
                "TCP connection timed out after {}ms",
                timeout.as_millis()
            )),
        },
    }
}

async fn probe_udp(target: IpcProbeTarget, addr: SocketAddr, timeout: Duration) -> IpcProbeResult {
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(err) => {
            return IpcProbeResult {
                local_rule_id: target.local_rule_id,
                protocol: target.protocol,
                target_ip: target.target_ip,
                target_port: target.target_port,
                reachable: false,
                rtt_ms: None,
                error_msg: Some(format!("failed to bind local UDP socket: {err}")),
            };
        }
    };

    // Connecting a UDP socket validates local routing table reachability and enables
    // OS delivery of asynchronous ICMP Port/Host Unreachable errors on recv/send.
    if let Err(err) = socket.connect(addr).await {
        return IpcProbeResult {
            local_rule_id: target.local_rule_id,
            protocol: target.protocol,
            target_ip: target.target_ip,
            target_port: target.target_port,
            reachable: false,
            rtt_ms: None,
            error_msg: Some(describe_io_error("UDP route/connect", &err)),
        };
    }

    let started = Instant::now();
    // Send a minimal 2-byte probe packet so active echo services respond and closed
    // local/LAN ports trigger immediate ICMP Port Unreachable.
    if let Err(err) = socket.send(b"PG").await {
        return IpcProbeResult {
            local_rule_id: target.local_rule_id,
            protocol: target.protocol,
            target_ip: target.target_ip,
            target_port: target.target_port,
            reachable: false,
            rtt_ms: None,
            error_msg: Some(describe_io_error("UDP send", &err)),
        };
    }
    let send_elapsed_ms = started.elapsed().as_millis() as u64;

    let wait_window = timeout.min(UDP_ICMP_WAIT_CAP);
    let mut buf = [0u8; 64];
    match tokio::time::timeout(wait_window, socket.recv(&mut buf)).await {
        Ok(Ok(_n)) => IpcProbeResult {
            local_rule_id: target.local_rule_id,
            protocol: target.protocol,
            target_ip: target.target_ip,
            target_port: target.target_port,
            reachable: true,
            rtt_ms: Some(started.elapsed().as_millis() as u64),
            error_msg: None,
        },
        Ok(Err(err)) => IpcProbeResult {
            local_rule_id: target.local_rule_id,
            protocol: target.protocol,
            target_ip: target.target_ip,
            target_port: target.target_port,
            reachable: false,
            rtt_ms: None,
            error_msg: Some(describe_io_error("UDP", &err)),
        },
        Err(_) => {
            // Re-check any queued asynchronous socket error (e.g. ICMP Port Unreachable).
            if let Ok(Some(err)) = socket.take_error() {
                return IpcProbeResult {
                    local_rule_id: target.local_rule_id,
                    protocol: target.protocol,
                    target_ip: target.target_ip,
                    target_port: target.target_port,
                    reachable: false,
                    rtt_ms: None,
                    error_msg: Some(describe_io_error("UDP", &err)),
                };
            }
            // Route is valid, datagram transmitted, and no ICMP rejection arrived.
            IpcProbeResult {
                local_rule_id: target.local_rule_id,
                protocol: target.protocol,
                target_ip: target.target_ip,
                target_port: target.target_port,
                reachable: true,
                rtt_ms: Some(send_elapsed_ms),
                error_msg: None,
            }
        }
    }
}

fn describe_io_error(prefix: &str, err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::ConnectionRefused => {
            format!("{prefix} target unreachable: connection refused")
        }
        ErrorKind::TimedOut => format!("{prefix} target unreachable: timed out"),
        ErrorKind::PermissionDenied => format!("{prefix} permission denied: {err}"),
        ErrorKind::AddrNotAvailable => format!("{prefix} address not available: {err}"),
        _ => format!("{prefix} error: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_validation_rejects_domains_and_zero_port() {
        let domain_target = IpcProbeTarget {
            local_rule_id: "r1".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "localhost".to_owned(),
            target_port: 80,
        };
        assert!(validate_probe_target(&domain_target).is_err());

        let zero_port = IpcProbeTarget {
            local_rule_id: "r2".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: 0,
        };
        assert!(validate_probe_target(&zero_port).is_err());

        let valid_v6 = IpcProbeTarget {
            local_rule_id: "r3".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "::1".to_owned(),
            target_port: 5353,
        };
        assert!(validate_probe_target(&valid_v6).is_ok());
    }
}
