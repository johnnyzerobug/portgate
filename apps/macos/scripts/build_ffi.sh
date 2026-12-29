#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/../.." && pwd)"

TARGET="${RUST_TARGET:-aarch64-apple-darwin}"
DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
STAGE_DIR="${MACOS_DIR}/build/ffi"

echo "==> Building portgate-client-ffi (release, target=${TARGET}, MACOSX_DEPLOYMENT_TARGET=${DEPLOYMENT_TARGET})..."
(
    cd "${REPO_ROOT}"
    export MACOSX_DEPLOYMENT_TARGET="${DEPLOYMENT_TARGET}"
    cargo build -p portgate-client-ffi --release --target "${TARGET}"
)

LIB_SRC="${REPO_ROOT}/target/${TARGET}/release/libportgate_client_ffi.a"
if [[ ! -f "${LIB_SRC}" ]]; then
    echo "ERROR: expected static library not found at ${LIB_SRC}" >&2
    exit 1
fi

mkdir -p "${STAGE_DIR}"
cp -f "${LIB_SRC}" "${STAGE_DIR}/libportgate_client_ffi.a"

echo "==> Staged libportgate_client_ffi.a ($(du -h "${STAGE_DIR}/libportgate_client_ffi.a" | awk '{print $1}'))"
echo "    Path: ${STAGE_DIR}/libportgate_client_ffi.a"
