# Changelog

All notable changes to **PortGate** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added
- **Tunnel Transport Engine (`portgate-transport`, Wave 1A)**:
  - Implemented pure-Rust `ring` TLS 1.3 ALPN multiplexing (`portgate-tunnel/1`, `h2`, `http/1.1`), self-signed certificate generation, and constant-time DER SHA-256 certificate pinning.
  - Implemented unified `TunnelSession` / `TunnelStream` over Yamux-over-TLS and QUIC (`quinn`), with prioritized Stream #0 `ControlChannel` preventing heartbeat starvation under heavy concurrent traffic.
  - Implemented QUIC server/client endpoints with strict 1.5s automatic fallback to TCP TLS 1.3 + Yamux, TCP bidirectional relay with shared `TokenBucket` rate limiting and atomic `TrafficCounter` / RAII connection guards, and UDP 8-byte compact framing over QUIC Datagram or TLS `0x20` fallback stream with bounded 2048-entry LRU/TTL NAT tables and 1350-byte payload cap.
- **Server Core Domain & Storage Kernel (`portgate-server`, Wave 1B)**:
  - Implemented SQLite WAL data access layer and all 6 atomic transaction boundaries across all 11 business tables.
  - Implemented Argon2id admin authentication with failed-attempt lockout and CSRF protection, HMAC-derived zero-plaintext-storage identity secrets with rotation detection (`IDENTITY_SECRET_ROTATED`), multi-session orchestration (`(identity_id, instance_id)` resume & quota isolation), incremental mapping diff & dual `auto`/`manual` approval matrix, TOCTOU-free pre-bind port pool with stickiness and cooldown isolation, lock-free 3-tier CIDR whitelist (`ArcSwap`), and seconds-precision expiration fuser + 60s restart grace recovery.
  - Implemented lock-free offline GeoIP resolver (embedded valid compressed MaxMindDB country database + hot-swappable city DB + LAN detection), async batched redacted audit logger, in-memory zero-tamper signed ZIP packer, and burn-after-read Linux one-time bootstrap token service.
- **Admin Web Console (`web/`, Wave 1C)**:
  - Built React + TypeScript + Tailwind CSS + shadcn/ui admin platform with setup/login, global singleton SSE real-time event fusion, interactive 100% offline vector topology map (clustering, LAN bucket, detail drawer), approval center with delta diff highlighting, identity management & package downloads, 3-tier session/mapping/CIDR whitelist views, port pool leases, audit logs, and system settings.

## [0.1.0] - 2026-12-29

### Added
- **Repository Governance & Workspace Skeleton (Wave 0)**:
  - Established `AGENTS.md` (Conventional Commits, version bumping, `HISTORY.md` maintenance, test integrity red lines, and Wave directory ownership / `.worktrees/` isolation rules).
  - Initialized root Cargo Workspace (`edition = "2021"`, `resolver = "2"`) with `portgate-protocol`, `portgate-transport`, `portgate-server`, `portgate-client-core`, `portgate-client-cli`, and `portgate-client-ffi` (`rlib` + `staticlib`), locking pure-Rust `ring` TLS/QUIC dependencies via `Cargo.lock`.
- **Shared Protocol & Contract Layer (`portgate-protocol`)**:
  - Implemented all 14 global enum sets, 16 audit event codes, and auxiliary runtime enums with canonical `snake_case` serialization.
  - Implemented all 34 unified error codes (29 spec §6 codes + 5 API refined codes) with HTTP status codes and default messages.
  - Implemented 10-byte big-endian control plane framing (`ALPN = portgate-tunnel/1`, max 1 MiB payload) and compact integer-key CBOR encoding/decoding for all 14 control messages (`0x01 HelloReq` – `0x0E ProtocolError`) with forward-compatible unknown-key skipping and async read/write helpers.
  - Implemented data plane codecs for `TcpOpenHeader` (IPv4/IPv6), `TcpOpenAck`, and 8-byte `UdpDatagramFrame` (1350-byte hard payload cap).
  - Implemented `BootstrapConfig`, `StateSnapshot`, `ClientStateSnapshot`, `LogEvent`, Linux IPC envelopes, REST API envelopes, and strict IP literal / port / CIDR / string-length validators.
- **Database Schema & Migrations (`migrations/0001_initial_schema.sql` & `portgate-server::db::migrations`)**:
  - Added versioned SQLite initial schema covering all 11 business tables (`admin_users`, `admin_sessions`, `identities`, `sessions`, `socket_mappings`, `approval_requests`, `port_leases`, `access_rules`, `audit_logs`, `system_settings`, `client_artifacts`) plus `schema_migrations`.
  - Enforced WAL mode, foreign keys, `busy_timeout = 5000`, CHECK constraints, and all partial unique indexes with idempotent migration execution and unit tests.
