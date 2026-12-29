#!/usr/bin/env bash
# Orchestrate multi-platform PortGate build (Web UI, Linux musl, macOS, Windows)
# and generate/verify SHA256SUMS.txt + manifest.json.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

ONLY_LIST="web,linux,macos,windows"
LINUX_TARGET="all"
LINUX_BACKEND="auto"
WITH_SERVER=0
MACOS_ARCH="arm64"
OUT_DIR=""
SKIP_WEB_INSTALL=0
STRICT=0

usage() {
    cat <<'EOF'
Usage: build-all.sh [OPTIONS]

Orchestrate cross-platform PortGate release artifact builds and generate + verify
SHA256SUMS.txt and manifest.json.

Options:
  --only <csv>             Comma-separated targets from: web,linux,macos,windows
                           (default: web,linux,macos,windows)
  --linux-target <arch>    Linux target passed to build-linux.sh: amd64|arm64|all (default: all)
  --linux-backend <mode>   Linux backend passed to build-linux.sh: auto|native|docker (default: auto)
  --with-server            Also build static Linux portgate-server binaries
  --macos-arch <arch>      macOS arch passed to build-macos.sh: arm64|amd64|universal (default: arm64)
  --out-dir <dir>          Output directory (default: packaging/dist/<version>)
  --skip-web-install       Pass --skip-install to build-web.sh
  --strict                 Fail if apps/macos or apps/windows is missing instead of auto-skipping
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --only)
            [[ $# -ge 2 ]] || die "--only requires a comma-separated list (web,linux,macos,windows)"
            ONLY_LIST="$2"
            shift 2
            ;;
        --linux-target)
            [[ $# -ge 2 ]] || die "--linux-target requires amd64, arm64, or all"
            LINUX_TARGET="$2"
            shift 2
            ;;
        --linux-backend)
            [[ $# -ge 2 ]] || die "--linux-backend requires auto, native, or docker"
            LINUX_BACKEND="$2"
            shift 2
            ;;
        --with-server)
            WITH_SERVER=1
            shift
            ;;
        --macos-arch)
            [[ $# -ge 2 ]] || die "--macos-arch requires arm64, amd64, or universal"
            MACOS_ARCH="$2"
            shift 2
            ;;
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a directory path"
            OUT_DIR="$2"
            shift 2
            ;;
        --skip-web-install)
            SKIP_WEB_INSTALL=1
            shift
            ;;
        --strict)
            STRICT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1 (use --help for usage)"
            ;;
    esac
done

VERSION="$(portgate_version)"
if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="$(default_dist_dir "${VERSION}")"
fi
mkdir -p "${OUT_DIR}"

want_target() {
    local name="$1"
    printf ',%s,' "${ONLY_LIST}" | grep -q ",${name},"
}

# Validate all tokens in --only
IFS=',' read -r -a requested_tokens <<< "${ONLY_LIST}"
for tok in "${requested_tokens[@]}"; do
    case "${tok}" in
        web|linux|macos|windows) ;;
        *) die "Invalid target '${tok}' in --only (allowed: web,linux,macos,windows)" ;;
    esac
done

log_info "Starting PortGate multi-platform release build (version=${VERSION}, only=${ONLY_LIST})"
log_info "Output directory: ${OUT_DIR}"

BUILT_TARGETS=()
SKIPPED_TARGETS=()

# 1. Web Admin UI
if want_target "web"; then
    if [[ -f "${PORTGATE_REPO_ROOT}/web/package.json" ]]; then
        web_args=()
        if [[ "${SKIP_WEB_INSTALL}" -eq 1 ]]; then
            web_args+=("--skip-install")
        fi
        if [[ ${#web_args[@]} -gt 0 ]]; then
            "${SCRIPT_DIR}/build-web.sh" "${web_args[@]}"
        else
            "${SCRIPT_DIR}/build-web.sh"
        fi
        BUILT_TARGETS+=("web")
    else
        [[ "${STRICT}" -eq 0 ]] || die "web/package.json missing in --strict mode"
        log_warn "web/package.json not found; skipping web"
        SKIPPED_TARGETS+=("web(missing)")
    fi
fi

# 2. Linux static musl binaries
if want_target "linux"; then
    linux_args=("--target" "${LINUX_TARGET}" "--backend" "${LINUX_BACKEND}" "--out-dir" "${OUT_DIR}")
    if [[ "${WITH_SERVER}" -eq 1 ]]; then
        linux_args+=("--with-server")
    fi
    "${SCRIPT_DIR}/build-linux.sh" "${linux_args[@]}"
    BUILT_TARGETS+=("linux(${LINUX_TARGET})")
fi

# 3. macOS SwiftUI native client
if want_target "macos"; then
    if [[ "$(host_os)" != "Darwin" ]]; then
        [[ "${STRICT}" -eq 0 ]] || die "macOS target requires a Darwin host in --strict mode"
        log_warn "Host OS is $(host_os), not macOS; skipping macOS build"
        SKIPPED_TARGETS+=("macos(non-darwin-host)")
    elif [[ ! -d "${PORTGATE_REPO_ROOT}/apps/macos" ]]; then
        [[ "${STRICT}" -eq 0 ]] || die "apps/macos/ missing in --strict mode"
        log_warn "apps/macos/ not checked out yet; skipping macOS build"
        SKIPPED_TARGETS+=("macos(apps/macos-absent)")
    else
        "${SCRIPT_DIR}/build-macos.sh" --arch "${MACOS_ARCH}" --out-dir "${OUT_DIR}"
        BUILT_TARGETS+=("macos(${MACOS_ARCH})")
    fi
fi

# 4. Windows lightweight native UI client
if want_target "windows"; then
    if [[ ! -f "${PORTGATE_REPO_ROOT}/apps/windows/Cargo.toml" ]]; then
        [[ "${STRICT}" -eq 0 ]] || die "apps/windows/Cargo.toml missing in --strict mode"
        log_warn "apps/windows/Cargo.toml not checked out yet; skipping Windows build"
        SKIPPED_TARGETS+=("windows(apps/windows-absent)")
    else
        "${SCRIPT_DIR}/build-windows.sh" --out-dir "${OUT_DIR}"
        BUILT_TARGETS+=("windows(amd64)")
    fi
fi

# 5. Generate & verify release manifest when binary artifacts exist
HAS_ARTIFACTS=0
if find "${OUT_DIR}" -maxdepth 1 -type f ! -name "SHA256SUMS.txt" ! -name "manifest.json" ! -name ".*" -print -quit | grep -q .; then
    HAS_ARTIFACTS=1
fi

if [[ "${HAS_ARTIFACTS}" -eq 1 ]]; then
    "${SCRIPT_DIR}/generate-manifest.sh" --dir "${OUT_DIR}" --version "${VERSION}"
    "${SCRIPT_DIR}/generate-manifest.sh" --verify --dir "${OUT_DIR}"
else
    log_warn "No binary release artifacts in ${OUT_DIR}; skipping manifest generation"
fi

log_ok "Build orchestration complete."
if [[ ${#BUILT_TARGETS[@]} -gt 0 ]]; then
    log_info "Built targets   : ${BUILT_TARGETS[*]}"
fi
if [[ ${#SKIPPED_TARGETS[@]} -gt 0 ]]; then
    log_info "Skipped targets : ${SKIPPED_TARGETS[*]}"
fi
