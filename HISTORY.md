# Changelog

All notable changes to **PortGate** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-30

### Added
- **GitHub Actions CI/CD Pipeline (`.github/workflows/ci.yml`, `.github/workflows/release-deploy.yml`)**:
  - Added automated CI verification on `main` pushes and pull requests across all four stacks (Web Console typecheck/lint/test/build, Rust workspace check/test, Windows client check/test, macOS FFI + SwiftUI XCTest, and packaging script syntax checks).
  - Added tag-driven (`v*`) and manual (`workflow_dispatch`) release & deploy pipeline building static Linux `x86_64` `portgate-server` (with embedded Web UI), macOS Apple Silicon (`arm64`) `PortGate.app.zip` (with optional Developer ID signing/notarization hooks), and Windows `x86_64` standalone `.exe` (with MSVC static CRT, embedded `asInvoker` manifest, and real-Windows `--smoke-verify` gate).
  - Added atomic systemd server deployment script (`packaging/scripts/deploy-server.sh`) with SHA-256 verification, `/api/v1/auth/status` health probing, automatic rollback on failure, GitHub Release publishing, and automatic client artifact registration on the deployed server.
- **Windows Native MSVC Build & Temporary ZIP Preview Hint (`apps/windows/`, `packaging/scripts/build-windows.sh`)**:
  - Added native MSVC linker manifest embedding (`/MANIFEST:EMBED` + `/MANIFESTINPUT`) and static CRT (`+crt-static`) configuration for zero-DLL-dependency Windows CI builds.
  - Added startup detection and user guidance banner when `portgate.exe` is launched directly inside an unextracted ZIP preview temporary folder.

### Fixed
- **macOS Sibling Bootstrap Auto-Import Under Gatekeeper App Translocation (`apps/macos/`, `crates/client-core/`)**:
  - Resolved Gatekeeper App Translocation paths via `Security.framework` (`SecTranslocateIsTranslocatedURL` / `SecTranslocateCreateOriginalPathForURL`) before locating sibling `portgate-bootstrap.json`, fixing automatic identity import when launching `PortGate.app` directly from browser-downloaded extracted ZIP directories without modifying the signed `.app` bundle.
  - Added graceful degradation in `ConfigStore::load_or_init` when reading a sibling bootstrap hint encounters OS `PermissionDenied` (e.g., macOS TCC Downloads denial), surfacing a warning log and UI banner instead of aborting initialization.
  - Clarified extraction-before-launch guidance in the Web Admin identity download card.

## [1.0.0] - 2026-12-29

### Added
- **Phase 2 Cross-Platform Integration Gate & Release (Wave 6 / Milestone M8)**:
  - Added reproducible Milestone M8 verification script (`packaging/scripts/verify-cross-platform.sh`) validating real single-binary `portgate-server` with real 3-platform artifacts (Linux `amd64`/`arm64` musl static binaries, signed macOS 27 `PortGate.app.zip`, Windows `x86_64` PE32+ GUI `.exe`), concurrent macOS 27 + Linux `FROM scratch` Docker container sessions under the same identity with dual-node offline map visibility and live TCP/UDP forwarding, plus manual approval, IPC renewal, 3-tier source IP whitelist, and admin force-disconnect + port cooldown.
  - Completed full cross-language regression gate across all 4 stacks (Web console 18/18, Rust workspace 95/95, Windows native client 11/11, macOS 27 SwiftUI client 18/18 = 142/142 passing, zero warnings).

### Fixed
- **Delivery Verification Server Version Check (`packaging/scripts/verify-delivery.sh`)**: Automatically verifies existing `portgate-server --version` against the workspace version and rebuilds if stale before running delivery tests.

## [0.6.0] - 2026-12-29

### Added
- **macOS 27 SwiftUI Native Client (`apps/macos/`, Wave 5A)**:
  - Built pure-native Swift 6 / SwiftUI macOS application (`PortGate.xcodeproj`, `macosx27.3` SDK, ~7.8 MB) statically linking `libportgate_client_ffi.a` with zero WebView, OpenSSL, or third-party dynamic library dependencies.
  - Implemented 4-section main window (identity header + drag-and-drop `portgate-bootstrap.json`, unified TTL/renewal bar with 15-minute `UNUserNotificationCenter` expiring-soon alerts, multi-socket editor with inline probing/public-port copy/hot-reload, collapsible redacted diagnostic log drawer), persistent `MenuBarExtra`, read-only sibling bootstrap auto-import into `~/Library/Application Support/PortGate`, graceful `applicationWillTerminate` disconnect, and 18 Swift unit/integration tests.
- **Windows Lightweight Native UI Client (`apps/windows/`, Wave 5B)**:
  - Built standalone pure-Rust Slint (`renderer-software`) Windows desktop client (`portgate-desktop.exe`, ~13.5 MB) directly embedding `portgate-client-core` with zero Electron, Chromium, WebView2, or non-system DLL dependencies and embedded `asInvoker` manifest (no UAC prompts).
  - Implemented 4-section UI matching macOS semantics, native Win32 `Shell_NotifyIconW` system tray residency (close-to-tray preventing accidental tunnel drop + tray context menu + notifications), sibling bootstrap auto-import to `%LOCALAPPDATA%\PortGate\`, headless `--smoke-verify` verification mode, 11 unit/integration tests, and reproducible `x86_64-pc-windows-gnullvm` cross-compilation script.
- **3-Platform Packaging & Delivery Pipeline (`packaging/`, Wave 5C)**:
  - Added automated cross-build scripts (`build-web.sh`, `build-linux.sh` statically linked musl `amd64`/`arm64`, `build-macos.sh` with codesign/notarization hooks, `build-windows.sh` with Authenticode hooks, `build-all.sh`), SHA-256 manifest generator & tamper detector (`generate-manifest.sh`), server artifact registration (`register-artifacts.sh`), and end-to-end delivery & zero-tamper verification (`verify-delivery.sh`).

## [0.5.0] - 2026-12-29

### Added
- **Cross-Language C-ABI Bridge Layer (`portgate-client-ffi`, Wave 4)**:
  - Implemented all 11 standard C-ABI exported functions (`pg_core_create`, `pg_core_destroy`, `pg_core_import_bootstrap`, `pg_core_connect`, `pg_core_sync_mappings`, `pg_core_renew`, `pg_core_probe_targets`, `pg_core_disconnect`, `pg_core_get_snapshot`, `pg_core_export_logs`, `pg_string_free`) with `catch_unwind` FFI boundary safety and uniform `FfiResponse` JSON envelopes.
  - Added dedicated bounded callback dispatcher thread (`portgate-ffi-cb`) isolating host UI callbacks from Tokio network I/O threads with deterministic teardown guarantees (`callbacks_after_destroy == 0`).
  - Added self-contained C99/C11/C++ header (`crates/client-ffi/include/portgate_client_ffi.h`) and Swift Clang modulemap (`module PortGateFFI`).
  - Verified `aarch64-apple-darwin` release static library (`libportgate_client_ffi.a`) symbol exports, C11 AddressSanitizer linking, 10-thread concurrency stress tests, and pure C-ABI end-to-end relay against real `portgate-server`.

## [0.4.0] - 2026-12-29

### Added
- **Phase 1 Cross-Binary E2E Verification Gate (Wave 3)**:
  - Added automated cross-binary E2E regression suite (`crates/server/tests/phase1_full_e2e.rs`) executing compiled `portgate-server` and extracted `portgate` CLI binaries across QUIC and TCP TLS 1.3 + Yamux fallback paths (single-port ALPN + embedded SPA, admin auth/CSRF, zero-tamper ZIP delivery, concurrent multi-instance sessions, SIGKILL reconnect recovery, live TCP/UDP relay, zero-downtime `reload`/`renew`, seconds-precision TTL expiration & cooldown, 3-tier CIDR whitelist, secret rotation kick, redacted log export, offline topology map, and all 6 SSE events).

### Fixed
- **QUIC Control-Stream Close Drain (`portgate-transport`, `portgate-server`)**: Finished and drained Stream #0 (`SendStream::finish()` + bounded `stopped()` confirmation) prior to `quinn::Connection::close()`, eliminating RFC 9000 §10.2 `CONNECTION_CLOSE` races that could drop `SessionTerminatePush`, `HelloResp` rejections, `ProtocolError`, or `GracefulCloseAck` frames (DEF-001).
- **Linux One-Time Bootstrap Interoperability (`portgate-client-core`, `portgate-server`)**: Extended `ConfigStore::load_or_init` to auto-import and track `config_dir/portgate-bootstrap.json` alongside read-only sibling hints, added offline log redaction for pending bootstrap files, and aligned root-user Linux bootstrap scripts to write into `/etc/portgate` (DEF-002).
- **Admin Console Throughput Units (`web/`, `docs/api-and-protocol.md`)**: Aligned frontend `formatBps()` to display server-reported `bits/s` rates (`bps`/`Kbps`/`Mbps`/`Gbps`) without 8× byte-unit distortion and documented explicit `bits/s` units in the protocol spec (DEF-003).
- **Cumulative Traffic Persistence Across Resume/Unpause (`portgate-server`)**: Seeded `MappingRuntimeState` and `collect_traffic_tick` baselines from persisted SQLite byte totals so reconnect recovery and mapping pause/resume preserve monotonic cumulative counts without rate spikes (DEF-004).
- **QUIC Flag Synchronization (`portgate-server`)**: Synchronized `--enable-quic false` into `system_settings` and gated bootstrap `enable_quic` by actual bound QUIC endpoint availability (DEF-005).

## [0.3.0] - 2026-12-29

### Added
- **Single-Binary Server Assembly & REST/SSE API (`portgate-server`, Wave 2A)**:
  - Mounted single-port TCP TLS 1.3 ALPN demuxing (`portgate-tunnel/1` tunnel vs `h2`/`http/1.1` Axum admin web/API) alongside optional UDP QUIC ingress (`enable_quic`).
  - Implemented all 33 `/api/v1` REST and SSE endpoints across all 8 domains with HttpOnly/SameSite session cookies, bound `X-CSRF-Token` / `X-Requested-With` CSRF validation, IP login rate-limiting + account lockout, 6-event SSE real-time stream with 15s keepalive, and embedded React production bundle (`rust-embed` with SPA routing fallback).
  - Connected zero-TOCTOU public TCP/UDP data-plane listeners with lock-free 3-tier CIDR whitelist, token-bucket rate limiting, live traffic bridging, seconds-precision expiration fuser, 60s startup grace recovery, and graceful shutdown (`ServerShutdown` notification + audit flush).
- **Shared Client Core & Linux CLI (`portgate-client-core`, `portgate-client-cli`, Wave 2B)**:
  - Implemented pure-Rust `ClientCore` with read-only sibling `portgate-bootstrap.json` auto-import (`0600` permissions), persistent `instance_id`, QUIC-to-TLS 1.5s automatic fallback, server-clock-anchored authoritative countdown and `expiring_soon` indicator, exponential backoff reconnect with session resume, strict zero-reverse-control TCP/UDP forwarding (`0x02` rejection on undeclared slots, 15s throttled `TargetHealthReport`), concurrent local TCP/UDP reachability probing, and redacted ring-buffer diagnostic ZIP export.
  - Implemented Linux CLI (`portgate`) with declarative `config.toml` parsing (IPv4/IPv6 strict literal validation, human-readable durations), `0600` local Unix-domain NDJSON IPC (`status`, `reload`, `renew`, `probe`, `export_logs`), full command matrix (`run`, `status`, `reload`, `renew`, `probe`, `export-logs`, `service`), and systemd unit generation.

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
