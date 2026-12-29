#!/usr/bin/env bash
# Build PortGate management Web UI production static bundle (web/dist).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

SKIP_INSTALL=0
RUN_CHECKS=0

usage() {
    cat <<'EOF'
Usage: build-web.sh [OPTIONS]

Build the PortGate Web management console static production assets into web/dist/.

Options:
  --skip-install   Skip package installation when web/node_modules already exists
  --check          Run typecheck and unit tests before building production assets
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-install)
            SKIP_INSTALL=1
            shift
            ;;
        --check)
            RUN_CHECKS=1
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

WEB_DIR="${PORTGATE_REPO_ROOT}/web"
[[ -f "${WEB_DIR}/package.json" ]] || die "Web frontend project not found at ${WEB_DIR}/package.json"

PKG_MGR=""
if command -v pnpm >/dev/null 2>&1; then
    PKG_MGR="pnpm"
elif command -v npm >/dev/null 2>&1; then
    PKG_MGR="npm"
else
    die "Neither pnpm nor npm found in PATH."
fi

log_info "Building PortGate Web UI using ${PKG_MGR} in ${WEB_DIR}"
cd "${WEB_DIR}"

if [[ "${SKIP_INSTALL}" -eq 0 || ! -d "${WEB_DIR}/node_modules" ]]; then
    if [[ "${PKG_MGR}" == "pnpm" ]]; then
        if [[ -f "${WEB_DIR}/pnpm-lock.yaml" ]]; then
            pnpm install --frozen-lockfile
        else
            pnpm install
        fi
    else
        if [[ -f "${WEB_DIR}/package-lock.json" ]]; then
            npm ci
        else
            npm install
        fi
    fi
else
    log_info "Skipping dependency install (--skip-install and node_modules exists)"
fi

if [[ "${RUN_CHECKS}" -eq 1 ]]; then
    log_info "Running Web UI typecheck and tests"
    if [[ "${PKG_MGR}" == "pnpm" ]]; then
        pnpm run typecheck
        pnpm run test
    else
        npm run typecheck
        npm run test
    fi
fi

log_info "Running production bundle build"
if [[ "${PKG_MGR}" == "pnpm" ]]; then
    pnpm run build
else
    npm run build
fi

DIST_DIR="${WEB_DIR}/dist"
[[ -f "${DIST_DIR}/index.html" ]] || die "Expected ${DIST_DIR}/index.html after Web UI build"
[[ -d "${DIST_DIR}/assets" ]] || die "Expected ${DIST_DIR}/assets directory after Web UI build"

ASSET_COUNT="$(find "${DIST_DIR}/assets" -type f | wc -l | tr -d ' ')"
[[ "${ASSET_COUNT}" -gt 0 ]] || die "No static asset files generated in ${DIST_DIR}/assets"

TOTAL_SIZE="$(du -sh "${DIST_DIR}" | awk '{print $1}')"
log_ok "Web UI built successfully: ${DIST_DIR} (${ASSET_COUNT} assets, ${TOTAL_SIZE})"
