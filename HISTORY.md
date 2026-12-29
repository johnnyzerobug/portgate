# Changelog

All notable changes to **PortGate** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
