//! Race-free public port pool manager with real host OS socket trial binding,
//! external occupation skipping, sticky port reuse, and cooldown isolation.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;

use parking_lot::{Mutex, MutexGuard};
use portgate_protocol::{ErrorCode, LeaseStatus, MappingProtocol, Paginated, PaginationQuery};
use rand::Rng;

use crate::db::models::{
    PortLeaseFilter, PortLeaseListItem, PortPoolConfig, PortPoolConfigView, PortPoolStats,
};
use crate::db::{repo, Database};
use crate::domain::error::{DomainError, DomainResult};

pub const MIN_COOLDOWN_SEC: u64 = 60;
pub const MAX_COOLDOWN_SEC: u64 = 86_400;

/// Real OS-bound socket held between trial bind and DB transaction commit,
/// eliminating the TOCTOU window where another process or session could steal the port.
#[derive(Debug)]
pub enum BoundSocket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl BoundSocket {
    /// Returns the actual bound port number.
    pub fn port(&self) -> u16 {
        match self {
            Self::Tcp(l) => l.local_addr().map(|a| a.port()).unwrap_or(0),
            Self::Udp(s) => s.local_addr().map(|a| a.port()).unwrap_or(0),
        }
    }

    /// Returns the protocol of this bound socket.
    pub const fn protocol(&self) -> MappingProtocol {
        match self {
            Self::Tcp(_) => MappingProtocol::Tcp,
            Self::Udp(_) => MappingProtocol::Udp,
        }
    }

    /// Converts a TCP `BoundSocket` into a non-blocking `tokio::net::TcpListener`.
    pub fn into_tokio_tcp(self) -> std::io::Result<tokio::net::TcpListener> {
        match self {
            Self::Tcp(listener) => {
                listener.set_nonblocking(true)?;
                tokio::net::TcpListener::from_std(listener)
            }
            Self::Udp(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected TCP bound socket, got UDP",
            )),
        }
    }

    /// Converts a UDP `BoundSocket` into a non-blocking `tokio::net::UdpSocket`.
    pub fn into_tokio_udp(self) -> std::io::Result<tokio::net::UdpSocket> {
        match self {
            Self::Udp(socket) => {
                socket.set_nonblocking(true)?;
                tokio::net::UdpSocket::from_std(socket)
            }
            Self::Tcp(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected UDP bound socket, got TCP",
            )),
        }
    }
}

/// Pair of allocated port number and live OS-bound socket ready to hand off after DB commit.
#[derive(Debug)]
pub struct AllocatedPort {
    pub port: u16,
    pub protocol: MappingProtocol,
    pub socket: BoundSocket,
}

/// Process-wide port pool manager.
///
/// Lock ordering rule: always acquire `PortPool::begin_allocation()` BEFORE opening a
/// `Database::tx(...)` transaction so lock ordering is strictly `PortPool -> Database`.
#[derive(Clone)]
pub struct PortPool {
    db: Database,
    bind_ip: IpAddr,
    alloc_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for PortPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortPool")
            .field("bind_ip", &self.bind_ip)
            .finish_non_exhaustive()
    }
}

/// Guard holding the process-wide allocation mutex while trial-binding sockets and
/// committing leases to SQLite.
pub struct PortAllocationGuard<'a> {
    pool: &'a PortPool,
    _lock: MutexGuard<'a, ()>,
    reserved_in_batch: HashSet<(u16, MappingProtocol)>,
}

impl PortPool {
    /// Creates a `PortPool` binding public listeners on `0.0.0.0` (`Ipv4Addr::UNSPECIFIED`).
    pub fn new(db: Database) -> Self {
        Self::with_bind_ip(db, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    /// Creates a `PortPool` binding on a custom IP (e.g., `127.0.0.1` in unit tests).
    pub fn with_bind_ip(db: Database, bind_ip: IpAddr) -> Self {
        Self {
            db,
            bind_ip,
            alloc_lock: Arc::new(Mutex::new(())),
        }
    }

    pub const fn bind_ip(&self) -> IpAddr {
        self.bind_ip
    }

    /// Acquires the process-wide allocation mutex so trial binds and subsequent DB commit
    /// are completely serialized against concurrent port allocations.
    pub fn begin_allocation(&self) -> PortAllocationGuard<'_> {
        PortAllocationGuard {
            pool: self,
            _lock: self.alloc_lock.lock(),
            reserved_in_batch: HashSet::new(),
        }
    }

    /// Reads the current port pool configuration from `system_settings`.
    pub fn get_config(&self) -> DomainResult<PortPoolConfig> {
        self.db.with_conn(repo::get_port_pool_config)
    }

    /// Reads the configuration together with live capacity statistics.
    pub fn get_config_view(&self, now_ms: i64) -> DomainResult<PortPoolConfigView> {
        self.db.with_conn(|conn| {
            let config = repo::get_port_pool_config(conn)?;
            let stats = compute_stats_with_conn(conn, &config, now_ms)?;
            Ok(PortPoolConfigView {
                ranges: config.ranges,
                reserved_ports: config.reserved_ports,
                cooldown_sec: config.cooldown_sec,
                stats,
            })
        })
    }

    /// Validates and updates the port pool configuration in `system_settings`.
    pub fn update_config(
        &self,
        mut config: PortPoolConfig,
        now_ms: i64,
    ) -> DomainResult<PortPoolConfigView> {
        validate_port_pool_config(&config)?;
        // Deduplicate & sort reserved ports for clean storage.
        let reserved: BTreeSet<u16> = config.reserved_ports.into_iter().collect();
        config.reserved_ports = reserved.into_iter().collect();

        self.db.tx(|tx| {
            repo::set_port_pool_config(tx, &config, now_ms)?;
            let stats = compute_stats_with_conn(tx, &config, now_ms)?;
            Ok(PortPoolConfigView {
                ranges: config.ranges,
                reserved_ports: config.reserved_ports,
                cooldown_sec: config.cooldown_sec,
                stats,
            })
        })
    }

    /// Computes current port pool usage statistics.
    pub fn stats(&self, now_ms: i64) -> DomainResult<PortPoolStats> {
        self.db.with_conn(|conn| {
            let config = repo::get_port_pool_config(conn)?;
            compute_stats_with_conn(conn, &config, now_ms)
        })
    }

    /// Lists paginated port leases (allocated and cooling).
    pub fn list_leases(
        &self,
        filter: &PortLeaseFilter,
        pagination: &PaginationQuery,
    ) -> DomainResult<Paginated<PortLeaseListItem>> {
        self.db
            .with_conn(|conn| repo::list_port_leases(conn, filter, pagination))
    }

    /// Deletes expired cooling leases (`cooldown_until_ms <= now_ms`).
    pub fn cleanup_expired_cooling(&self, now_ms: i64) -> DomainResult<u64> {
        self.db
            .tx(|tx| repo::cleanup_expired_cooling_leases(tx, now_ms))
    }
}

impl<'a> PortAllocationGuard<'a> {
    /// Returns the active cooldown duration configured in `system_settings`.
    pub fn cooldown_sec(&self) -> DomainResult<u64> {
        Ok(self.pool.get_config()?.cooldown_sec)
    }

    /// Trial-binds a specific sticky port (used when resuming a reconnecting session or
    /// unpausing a `paused_by_admin` mapping).
    ///
    /// Returns `Ok(Some(AllocatedPort))` if successfully bound, or `Ok(None)` if the host OS
    /// reports the port is externally occupied (caller may then fall back to `allocate_one`).
    pub fn try_bind_sticky(
        &mut self,
        port: u16,
        protocol: MappingProtocol,
    ) -> DomainResult<Option<AllocatedPort>> {
        if self.reserved_in_batch.contains(&(port, protocol)) {
            return Ok(None);
        }
        match bind_os_socket(self.pool.bind_ip, port, protocol) {
            Ok(socket) => {
                self.reserved_in_batch.insert((port, protocol));
                Ok(Some(AllocatedPort {
                    port,
                    protocol,
                    socket,
                }))
            }
            Err(err) => {
                tracing::warn!(
                    port,
                    protocol = %protocol,
                    error = %err,
                    "sticky port could not be rebound on host"
                );
                Ok(None)
            }
        }
    }

    /// Allocates and real-binds one free non-reserved, non-leased, non-cooling port from the
    /// configured pool starting from a randomized cursor, skipping externally occupied OS ports.
    pub fn allocate_one(
        &mut self,
        protocol: MappingProtocol,
        now_ms: i64,
    ) -> DomainResult<AllocatedPort> {
        let (config, occupied_ports) = self.pool.db.with_conn(|conn| {
            let config = repo::get_port_pool_config(conn)?;
            let leases = repo::list_occupied_leases(conn, protocol, now_ms)?;
            let occupied: HashSet<u16> = leases.into_iter().map(|l| l.port).collect();
            Ok((config, occupied))
        })?;

        let reserved: HashSet<u16> = config.reserved_ports.iter().copied().collect();
        let mut candidates: Vec<u16> = expand_pool_ports(&config)
            .into_iter()
            .filter(|&p| {
                !reserved.contains(&p)
                    && !occupied_ports.contains(&p)
                    && !self.reserved_in_batch.contains(&(p, protocol))
            })
            .collect();

        if candidates.is_empty() {
            return Err(DomainError::from_code(ErrorCode::PortPoolExhausted));
        }

        // Start from a random cursor to avoid predictable sequential scanning.
        let start_idx = rand::thread_rng().gen_range(0..candidates.len());
        candidates.rotate_left(start_idx);

        for port in candidates {
            match bind_os_socket(self.pool.bind_ip, port, protocol) {
                Ok(socket) => {
                    self.reserved_in_batch.insert((port, protocol));
                    return Ok(AllocatedPort {
                        port,
                        protocol,
                        socket,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        port,
                        protocol = %protocol,
                        bind_ip = %self.pool.bind_ip,
                        error = %err,
                        "host port occupied by external process, skipping candidate"
                    );
                }
            }
        }

        Err(DomainError::from_code(ErrorCode::PortPoolExhausted))
    }
}

fn bind_os_socket(
    bind_ip: IpAddr,
    port: u16,
    protocol: MappingProtocol,
) -> std::io::Result<BoundSocket> {
    let addr = SocketAddr::new(bind_ip, port);
    match protocol {
        MappingProtocol::Tcp => TcpListener::bind(addr).map(BoundSocket::Tcp),
        MappingProtocol::Udp => UdpSocket::bind(addr).map(BoundSocket::Udp),
    }
}

/// Expands configured ranges into a sorted, deduplicated list of candidate ports.
pub fn expand_pool_ports(config: &PortPoolConfig) -> Vec<u16> {
    let mut set = BTreeSet::new();
    for range in &config.ranges {
        if range.start >= 1 && range.start <= range.end {
            for p in range.start..=range.end {
                set.insert(p);
            }
        }
    }
    set.into_iter().collect()
}

/// Validates a `PortPoolConfig` against API Spec §3.7 constraints.
pub fn validate_port_pool_config(config: &PortPoolConfig) -> DomainResult<()> {
    if config.ranges.is_empty() {
        return Err(DomainError::validation("ranges", "至少配置一个有效端口区间"));
    }
    for range in &config.ranges {
        if range.start == 0 || range.start > range.end {
            return Err(DomainError::validation(
                "ranges",
                format!("非法端口区间 {}..={}，起始端口须 >= 1 且 <= 结束端口", range.start, range.end),
            ));
        }
    }
    if !(MIN_COOLDOWN_SEC..=MAX_COOLDOWN_SEC).contains(&config.cooldown_sec) {
        return Err(DomainError::validation(
            "cooldown_sec",
            format!("冷却秒数必须在 {MIN_COOLDOWN_SEC} 到 {MAX_COOLDOWN_SEC} 之间"),
        ));
    }

    let reserved: HashSet<u16> = config.reserved_ports.iter().copied().collect();
    let usable = expand_pool_ports(config)
        .into_iter()
        .filter(|p| !reserved.contains(p))
        .count();
    if usable == 0 {
        return Err(DomainError::validation(
            "ranges",
            "扣除保留端口后可用端口数为 0",
        ));
    }
    Ok(())
}

fn compute_stats_with_conn(
    conn: &rusqlite::Connection,
    config: &PortPoolConfig,
    now_ms: i64,
) -> DomainResult<PortPoolStats> {
    let reserved: HashSet<u16> = config.reserved_ports.iter().copied().collect();
    let pool_ports: HashSet<u16> = expand_pool_ports(config)
        .into_iter()
        .filter(|p| !reserved.contains(p))
        .collect();
    let total = pool_ports.len() as u64;

    let leases = repo::list_all_active_or_cooling_leases(conn, now_ms)?;
    let mut allocated = 0u64;
    let mut cooling = 0u64;
    let mut occupied_distinct = HashSet::new();

    for lease in leases {
        match lease.status {
            LeaseStatus::Allocated => allocated += 1,
            LeaseStatus::Cooling => cooling += 1,
        }
        if pool_ports.contains(&lease.port) {
            occupied_distinct.insert(lease.port);
        }
    }

    let available = total.saturating_sub(occupied_distinct.len() as u64);
    Ok(PortPoolStats {
        total,
        allocated,
        cooling,
        available,
    })
}
