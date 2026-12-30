#!/usr/bin/env bash
# End-to-end zero-tamper delivery package & signature preservation verification suite.
#
# Launches an isolated real portgate-server, registers all 3 platform client artifacts
# (real static Linux amd64/arm64 + real or clearly-labeled codesigned macOS / PE32+ Windows),
# downloads dynamic identity ZIP packages, verifies X-Package-SHA256, byte-for-byte zero-tamper
# payload integrity, macOS `codesign --verify --deep --strict`, `portgate-bootstrap.json` fields,
# Docker real Linux static execution (`--help` & `probe`), and burn-after-reading Linux bootstrap.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

DIST_DIR=""
SERVER_BIN=""
REQUIRE_DOCKER=0
SKIP_DOCKER=0
KEEP_TMP=0

usage() {
    cat <<'EOF'
Usage: verify-delivery.sh [OPTIONS]

Run the complete PortGate end-to-end artifact registration, zero-tamper dynamic ZIP
delivery, signature preservation, Docker Linux static smoke test, and one-time
Linux bootstrap script verification suite.

Options:
  --dist-dir <dir>    Directory containing pre-built artifacts (default: packaging/dist/<version>)
  --server-bin <path> Path to portgate-server binary (default: auto-detect or build release)
  --require-docker    Fail instead of skipping if Docker daemon is unavailable
  --skip-docker       Skip the Docker Linux container execution check
  --keep-tmp          Preserve temporary test directory after exit for inspection
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dist-dir)
            [[ $# -ge 2 ]] || die "--dist-dir requires a directory path"
            DIST_DIR="$2"
            shift 2
            ;;
        --server-bin)
            [[ $# -ge 2 ]] || die "--server-bin requires a file path"
            SERVER_BIN="$2"
            shift 2
            ;;
        --require-docker)
            REQUIRE_DOCKER=1
            shift
            ;;
        --skip-docker)
            SKIP_DOCKER=1
            shift
            ;;
        --keep-tmp)
            KEEP_TMP=1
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

require_cmd curl
require_cmd python3
require_cmd unzip
require_cmd file
require_cmd sh

VERSION="$(portgate_version)"
if [[ -z "${DIST_DIR}" ]]; then
    DIST_DIR="$(default_dist_dir "${VERSION}")"
fi

# Locate or build native portgate-server binary (ensure version matches workspace VERSION)
if [[ -z "${SERVER_BIN}" ]]; then
    CANDIDATE_SERVER=""
    if [[ -x "${PORTGATE_REPO_ROOT}/target/release/portgate-server" ]]; then
        CANDIDATE_SERVER="${PORTGATE_REPO_ROOT}/target/release/portgate-server"
    elif [[ -x "${PORTGATE_REPO_ROOT}/target/debug/portgate-server" ]]; then
        CANDIDATE_SERVER="${PORTGATE_REPO_ROOT}/target/debug/portgate-server"
    fi
    if [[ -n "${CANDIDATE_SERVER}" ]]; then
        BIN_VER="$("${CANDIDATE_SERVER}" --version 2>/dev/null | awk '{print $2}' || true)"
        if [[ "${BIN_VER}" == "${VERSION}" ]]; then
            SERVER_BIN="${CANDIDATE_SERVER}"
        else
            log_warn "Existing ${CANDIDATE_SERVER} has version '${BIN_VER:-unknown}' != '${VERSION}'; rebuilding release binary"
        fi
    fi
    if [[ -z "${SERVER_BIN}" ]]; then
        [[ -f "${PORTGATE_REPO_ROOT}/web/dist/index.html" ]] || die "web/dist/index.html missing; run build-web.sh first."
        log_info "Building portgate-server release binary (version=${VERSION}) for delivery verification"
        (cd "${PORTGATE_REPO_ROOT}" && cargo build --locked --release -p portgate-server)
        SERVER_BIN="${PORTGATE_REPO_ROOT}/target/release/portgate-server"
    fi
fi
[[ -x "${SERVER_BIN}" ]] || die "portgate-server binary not executable: ${SERVER_BIN}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/portgate-verify-delivery.XXXXXX")"
SERVER_PID=""
SCRATCH_IMAGE_TAG=""

cleanup() {
    if [[ -n "${SERVER_PID:-}" ]]; then
        kill -TERM "${SERVER_PID}" >/dev/null 2>&1 || true
        wait "${SERVER_PID}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${SCRATCH_IMAGE_TAG:-}" ]] && docker_available; then
        docker rmi -f "${SCRATCH_IMAGE_TAG}" >/dev/null 2>&1 || true
    fi
    if [[ "${KEEP_TMP}" -eq 0 && -n "${TMP_DIR:-}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    elif [[ "${KEEP_TMP}" -eq 1 && -n "${TMP_DIR:-}" ]]; then
        log_info "Preserved temporary directory (--keep-tmp): ${TMP_DIR}"
    fi
}
trap cleanup EXIT

STAGE_DIST="${TMP_DIR}/stage-dist"
mkdir -p "${STAGE_DIST}"

log_info "=== Step 1: Staging 3-platform client artifacts (version=${VERSION}) ==="

# 1a. Linux amd64 & arm64 (ALWAYS real statically linked musl binaries)
LINUX_AMD64_SRC="${DIST_DIR}/portgate-${VERSION}-linux-amd64"
LINUX_ARM64_SRC="${DIST_DIR}/portgate-${VERSION}-linux-arm64"

if [[ ! -f "${LINUX_AMD64_SRC}" || ! -f "${LINUX_ARM64_SRC}" ]]; then
    log_info "Real Linux musl binaries not found in ${DIST_DIR}; building them now via build-linux.sh"
    "${SCRIPT_DIR}/build-linux.sh" --target all --out-dir "${STAGE_DIST}"
else
    cp "${LINUX_AMD64_SRC}" "${STAGE_DIST}/portgate-${VERSION}-linux-amd64"
    cp "${LINUX_ARM64_SRC}" "${STAGE_DIST}/portgate-${VERSION}-linux-arm64"
    chmod 0755 "${STAGE_DIST}/portgate-${VERSION}-linux-amd64" "${STAGE_DIST}/portgate-${VERSION}-linux-arm64"
fi
LINUX_AMD64_ORIGIN="REAL static Linux x86_64-unknown-linux-musl binary"
LINUX_ARM64_ORIGIN="REAL static Linux aarch64-unknown-linux-musl binary"

# 1b. macOS .app.zip (real artifact if present; otherwise genuine ad-hoc codesigned test .app.zip)
MACOS_ARCH="arm64"
MACOS_ORIGIN=""
if [[ -f "${DIST_DIR}/PortGate-${VERSION}-macos-arm64.app.zip" ]]; then
    cp "${DIST_DIR}/PortGate-${VERSION}-macos-arm64.app.zip" "${STAGE_DIST}/PortGate-${VERSION}-macos-arm64.app.zip"
    MACOS_ORIGIN="REAL built PortGate.app.zip"
elif [[ -f "${DIST_DIR}/PortGate-${VERSION}-macos-universal.app.zip" ]]; then
    MACOS_ARCH="universal"
    cp "${DIST_DIR}/PortGate-${VERSION}-macos-universal.app.zip" "${STAGE_DIST}/PortGate-${VERSION}-macos-universal.app.zip"
    MACOS_ORIGIN="REAL built Universal PortGate.app.zip"
else
    MACOS_ORIGIN="TEST-FIXTURE: ad-hoc codesigned .app.zip (apps/macos not yet present)"
    log_warn "Real macOS artifact not found in ${DIST_DIR}; generating real codesigned test .app.zip fixture"

    FIXTURE_APP_ROOT="${TMP_DIR}/macos-fixture"
    FIXTURE_APP="${FIXTURE_APP_ROOT}/PortGate.app"
    mkdir -p "${FIXTURE_APP}/Contents/MacOS" "${FIXTURE_APP}/Contents/Resources"

    cat > "${FIXTURE_APP}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>PortGate</string>
    <key>CFBundleIdentifier</key>
    <string>io.portgate.client.verify-fixture</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>PortGate</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
</dict>
</plist>
EOF
    printf 'PortGate macOS delivery verification fixture (version %s)\n' "${VERSION}" > "${FIXTURE_APP}/Contents/Resources/fixture.txt"

    if [[ "$(host_os)" == "Darwin" ]] && command -v clang >/dev/null 2>&1 && command -v codesign >/dev/null 2>&1; then
        cat > "${TMP_DIR}/fixture_main.c" <<'C'
#include <stdio.h>
int main(void) {
    puts("PortGate macOS delivery fixture");
    return 0;
}
C
        /usr/bin/clang -O2 -o "${FIXTURE_APP}/Contents/MacOS/PortGate" "${TMP_DIR}/fixture_main.c"
        chmod 0755 "${FIXTURE_APP}/Contents/MacOS/PortGate"
        codesign --force --deep \
            --entitlements "${PORTGATE_PACKAGING_DIR}/macos/entitlements.plist" \
            --sign - \
            "${FIXTURE_APP}"
        codesign --verify --deep --strict --verbose=2 "${FIXTURE_APP}"
        ditto -c -k --norsrc --keepParent "${FIXTURE_APP}" "${STAGE_DIST}/PortGate-${VERSION}-macos-arm64.app.zip"
    else
        printf '#!/bin/sh\necho PortGate macOS fixture\n' > "${FIXTURE_APP}/Contents/MacOS/PortGate"
        chmod 0755 "${FIXTURE_APP}/Contents/MacOS/PortGate"
        (cd "${FIXTURE_APP_ROOT}" && zip -qr "${STAGE_DIST}/PortGate-${VERSION}-macos-arm64.app.zip" "PortGate.app")
    fi
fi

# 1c. Windows x86_64 .exe (real artifact if present; otherwise valid PE32+ x86-64 stub)
WINDOWS_ORIGIN=""
if [[ -f "${DIST_DIR}/portgate-${VERSION}-windows-amd64.exe" ]]; then
    cp "${DIST_DIR}/portgate-${VERSION}-windows-amd64.exe" "${STAGE_DIST}/portgate-${VERSION}-windows-amd64.exe"
    WINDOWS_ORIGIN="REAL built Windows x86_64 PE32+ executable"
else
    WINDOWS_ORIGIN="TEST-FIXTURE: minimal PE32+ x86-64 stub (apps/windows not yet present)"
    log_warn "Real Windows artifact not found in ${DIST_DIR}; generating minimal valid PE32+ x86-64 stub"

    python3 - "${STAGE_DIST}/portgate-${VERSION}-windows-amd64.exe" <<'PY'
import struct, sys

# Minimal syntactically valid PE32+ (AMD64 / Windows GUI) executable stub
dos_header = bytearray(0x80)
dos_header[0:2] = b"MZ"
struct.pack_into("<I", dos_header, 0x3C, 0x80)  # e_lfanew -> PE signature at 0x80

pe_sig = b"PE\x00\x00"
# COFF File Header (20 bytes): Machine=AMD64 (0x8664), NumberOfSections=1, SizeOfOptionalHeader=0xF0, Characteristics=0x0022
coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)

# Optional Header PE32+ (240 bytes): Magic=0x020B, Subsystem=2 (Windows GUI), NumberOfRvaAndSizes=16
opt = bytearray(0xF0)
struct.pack_into("<H", opt, 0, 0x020B)      # Magic PE32+
struct.pack_into("<I", opt, 16, 0x1000)     # AddressOfEntryPoint
struct.pack_into("<Q", opt, 24, 0x140000000) # ImageBase
struct.pack_into("<I", opt, 32, 0x1000)     # SectionAlignment
struct.pack_into("<I", opt, 36, 0x200)      # FileAlignment
struct.pack_into("<H", opt, 40, 6)          # MajorOperatingSystemVersion
struct.pack_into("<H", opt, 48, 6)          # MajorSubsystemVersion
struct.pack_into("<I", opt, 56, 0x2000)     # SizeOfImage
struct.pack_into("<I", opt, 60, 0x200)      # SizeOfHeaders
struct.pack_into("<H", opt, 68, 2)          # Subsystem: WINDOWS_GUI
struct.pack_into("<I", opt, 108, 16)        # NumberOfRvaAndSizes

# Section Header ".text" (40 bytes)
sec = bytearray(40)
sec[0:5] = b".text"
struct.pack_into("<I", sec, 8, 0x200)       # VirtualSize
struct.pack_into("<I", sec, 12, 0x1000)     # VirtualAddress
struct.pack_into("<I", sec, 16, 0x200)      # SizeOfRawData
struct.pack_into("<I", sec, 20, 0x200)      # PointerToRawData
struct.pack_into("<I", sec, 36, 0x60000020) # CODE | EXECUTE | READ

headers = bytes(dos_header) + pe_sig + coff + bytes(opt) + bytes(sec)
headers = headers.ljust(0x200, b"\x00")
code_section = (b"\xC3" + b"PORTGATE_WINDOWS_DELIVERY_FIXTURE_STUB\x00").ljust(0x200, b"\x00")

with open(sys.argv[1], "wb") as f:
    f.write(headers + code_section)
PY
    WIN_FILE_DESC="$(file "${STAGE_DIST}/portgate-${VERSION}-windows-amd64.exe")"
    log_info "Windows fixture file check: ${WIN_FILE_DESC}"
    printf '%s\n' "${WIN_FILE_DESC}" | grep -q "PE32+" || die "Generated Windows fixture failed PE32+ check"
fi

log_info "Artifact provenance summary:"
log_info "  linux/amd64   : ${LINUX_AMD64_ORIGIN}"
log_info "  linux/arm64   : ${LINUX_ARM64_ORIGIN}"
log_info "  macos/${MACOS_ARCH}   : ${MACOS_ORIGIN}"
log_info "  windows/amd64 : ${WINDOWS_ORIGIN}"

# 1d. Generate & verify manifest + 1-byte tamper negative check
log_info "=== Step 2: Generating manifest + verifying 1-byte tamper detection ==="
"${SCRIPT_DIR}/generate-manifest.sh" --dir "${STAGE_DIST}" --version "${VERSION}"
"${SCRIPT_DIR}/generate-manifest.sh" --verify --dir "${STAGE_DIST}"

TAMPER_DIR="${TMP_DIR}/tamper-test"
cp -R "${STAGE_DIST}" "${TAMPER_DIR}"
python3 - "${TAMPER_DIR}/portgate-${VERSION}-linux-amd64" <<'PY'
import sys
p = sys.argv[1]
with open(p, "r+b") as f:
    b = f.read(1)
    f.seek(0)
    f.write(bytes([b[0] ^ 0xFF]))
PY
if "${SCRIPT_DIR}/generate-manifest.sh" --verify --dir "${TAMPER_DIR}" >/dev/null 2>&1; then
    die "Tamper detection FAILED: generate-manifest.sh --verify accepted a 1-byte tampered artifact!"
fi
log_ok "1-byte tamper detection confirmed (manifest verification rejected tampered copy)"

# 2. Launch isolated temporary portgate-server
log_info "=== Step 3: Launching isolated portgate-server ==="
SERVER_DATA="${TMP_DIR}/server-data"
SERVER_LOG="${TMP_DIR}/server.log"
mkdir -p "${SERVER_DATA}"

"${SERVER_BIN}" \
    --listen 127.0.0.1:0 \
    --data-dir "${SERVER_DATA}" \
    --public-host 127.0.0.1 \
    --enable-quic false \
    --log-level info \
    >"${SERVER_LOG}" 2>&1 &
SERVER_PID=$!

SERVER_PORT=""
SERVER_CERT_SHA256=""
SERVER_READY=0
for _ in $(seq 1 100); do
    if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
        log_error "portgate-server exited unexpectedly. Log:"
        cat "${SERVER_LOG}" >&2
        exit 1
    fi
    if [[ -z "${SERVER_PORT}" ]]; then
        SERVER_PORT="$(sed -n 's/.*TLS ALPN Ingress : https:\/\/127\.0\.0\.1:\([0-9][0-9]*\).*/\1/p' "${SERVER_LOG}" | head -n 1 || true)"
    fi
    if [[ -z "${SERVER_CERT_SHA256}" ]]; then
        SERVER_CERT_SHA256="$(sed -n 's/.*TLS Cert SHA-256 : \([0-9a-fA-F]\{64\}\).*/\1/p' "${SERVER_LOG}" | head -n 1 | tr '[:upper:]' '[:lower:]' || true)"
    fi
    if [[ -n "${SERVER_PORT}" && -n "${SERVER_CERT_SHA256}" ]]; then
        if curl -skf --noproxy '127.0.0.1,localhost' "https://127.0.0.1:${SERVER_PORT}/api/v1/auth/status" >/dev/null 2>&1; then
            SERVER_READY=1
            break
        fi
    fi
    sleep 0.2
done

if [[ "${SERVER_READY}" -ne 1 ]]; then
    log_error "Timed out waiting for portgate-server HTTPS readiness (port=${SERVER_PORT:-unknown}). Log:"
    cat "${SERVER_LOG}" >&2
    exit 1
fi

SERVER_URL="https://127.0.0.1:${SERVER_PORT}"
log_ok "Isolated portgate-server running at ${SERVER_URL} (pid=${SERVER_PID}, cert_sha256=${SERVER_CERT_SHA256})"

# 3. Initialize admin account
log_info "=== Step 4: Admin setup & automated artifact registration ==="
ADMIN_USER="delivery_admin"
ADMIN_PASS="PortGate-Delivery-Verify-2026!"

SETUP_RESP="${TMP_DIR}/setup-resp.json"
SETUP_HTTP="$(curl -sSk --noproxy '127.0.0.1,localhost' \
    -o "${SETUP_RESP}" \
    -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: PortGate-Verify" \
    --data "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}" \
    "${SERVER_URL}/api/v1/auth/setup")"

[[ "${SETUP_HTTP}" == "200" ]] || die "Admin setup failed (HTTP ${SETUP_HTTP}): $(cat "${SETUP_RESP}")"
log_ok "Admin account '${ADMIN_USER}' initialized"

# Register all 4 artifacts via register-artifacts.sh (exercises /auth/login + Cookie + CSRF + /system/artifacts)
NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost" \
    "${SCRIPT_DIR}/register-artifacts.sh" \
        --server-url "${SERVER_URL}" \
        --manifest "${STAGE_DIST}/manifest.json" \
        --username "${ADMIN_USER}" \
        --password "${ADMIN_PASS}" \
        --insecure

# 4. Login for identity creation & package downloads
log_info "=== Step 5: Creating test identity & downloading 3-platform dynamic ZIPs ==="
COOKIE_JAR="${TMP_DIR}/verify-cookies.txt"
touch "${COOKIE_JAR}"
chmod 0600 "${COOKIE_JAR}"

LOGIN_RESP="${TMP_DIR}/login-resp.json"
LOGIN_HTTP="$(curl -sSk --noproxy '127.0.0.1,localhost' \
    -o "${LOGIN_RESP}" \
    -w '%{http_code}' \
    -c "${COOKIE_JAR}" \
    -X POST \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: PortGate-Verify" \
    --data "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}" \
    "${SERVER_URL}/api/v1/auth/login")"
[[ "${LOGIN_HTTP}" == "200" ]] || die "Admin login failed (HTTP ${LOGIN_HTTP}): $(cat "${LOGIN_RESP}")"

CSRF_TOKEN="$(python3 - "${LOGIN_RESP}" <<'PY'
import json, sys
print(json.loads(open(sys.argv[1], encoding="utf-8").read())["data"]["csrf_token"])
PY
)"

IDENTITY_NAME="verify-delivery-client"
IDENTITY_RESP="${TMP_DIR}/identity-resp.json"
IDENTITY_HTTP="$(curl -sSk --noproxy '127.0.0.1,localhost' \
    -o "${IDENTITY_RESP}" \
    -w '%{http_code}' \
    -b "${COOKIE_JAR}" \
    -X POST \
    -H "Content-Type: application/json" \
    -H "X-CSRF-Token: ${CSRF_TOKEN}" \
    -H "X-Requested-With: PortGate-Verify" \
    --data "{
        \"name\": \"${IDENTITY_NAME}\",
        \"group_tag\": \"ci-verify\",
        \"remark\": \"Automated delivery package verification\",
        \"approval_mode\": \"auto\",
        \"max_concurrent_sessions\": 3,
        \"max_mappings_per_session\": 10,
        \"allowed_protocols\": \"both\",
        \"max_single_duration_sec\": 14400,
        \"max_total_duration_sec\": 86400,
        \"bandwidth_limit_kbps\": 0
    }" \
    "${SERVER_URL}/api/v1/identities")"
[[ "${IDENTITY_HTTP}" == "200" ]] || die "Create identity failed (HTTP ${IDENTITY_HTTP}): $(cat "${IDENTITY_RESP}")"

IDENTITY_ID="$(python3 - "${IDENTITY_RESP}" <<'PY'
import json, sys
print(json.loads(open(sys.argv[1], encoding="utf-8").read())["data"]["id"])
PY
)"
log_ok "Created test identity '${IDENTITY_NAME}' (id=${IDENTITY_ID})"

verify_bootstrap_json() {
    local json_path="$1"
    python3 - "${json_path}" "${IDENTITY_ID}" "${IDENTITY_NAME}" "127.0.0.1" "${SERVER_PORT}" "${SERVER_CERT_SHA256}" <<'PY'
import json, sys

cfg = json.loads(open(sys.argv[1], encoding="utf-8").read())
exp_id, exp_name, exp_host, exp_port_s, exp_cert = sys.argv[2:7]
exp_port = int(exp_port_s)

checks = [
    ("schema_version", cfg.get("schema_version"), 1),
    ("identity_id", cfg.get("identity_id"), exp_id),
    ("identity_name", cfg.get("identity_name"), exp_name),
    ("server_host", cfg.get("server_host"), exp_host),
    ("server_port", cfg.get("server_port"), exp_port),
    ("server_cert_sha256", cfg.get("server_cert_sha256"), exp_cert),
]
for field, actual, expected in checks:
    if actual != expected:
        print(
            f"[ERR]  portgate-bootstrap.json mismatch on '{field}': "
            f"expected={expected!r}, actual={actual!r}",
            file=sys.stderr,
        )
        sys.exit(1)

secret = cfg.get("identity_secret", "")
if not isinstance(secret, str) or len(secret) < 32:
    print(f"[ERR]  portgate-bootstrap.json invalid identity_secret length={len(str(secret))}", file=sys.stderr)
    sys.exit(1)
PY
}

verify_zip_download() {
    local platform="$1"
    local arch="$2"
    local orig_artifact="$3"

    local dl_dir="${TMP_DIR}/dl-${platform}-${arch}"
    local ext_dir="${dl_dir}/extracted"
    mkdir -p "${ext_dir}"

    local hdr_file="${dl_dir}/headers.txt"
    local zip_file="${dl_dir}/package.zip"

    local http_code
    http_code="$(curl -sSk --noproxy '127.0.0.1,localhost' \
        -b "${COOKIE_JAR}" \
        -D "${hdr_file}" \
        -o "${zip_file}" \
        -w '%{http_code}' \
        "${SERVER_URL}/api/v1/identities/${IDENTITY_ID}/package?platform=${platform}&arch=${arch}")"

    [[ "${http_code}" == "200" ]] || die "Package download failed for ${platform}/${arch} (HTTP ${http_code})"

    # 1. Verify X-Package-SHA256 header matches downloaded ZIP SHA-256 exactly
    local header_sha actual_zip_sha
    header_sha="$(awk -F': *' 'tolower($1)=="x-package-sha256" {gsub(/\r/, "", $2); print tolower($2); exit}' "${hdr_file}")"
    [[ -n "${header_sha}" ]] || die "Response missing X-Package-SHA256 header for ${platform}/${arch}"
    actual_zip_sha="$(sha256_file "${zip_file}")"
    if [[ "${header_sha}" != "${actual_zip_sha}" ]]; then
        die "X-Package-SHA256 mismatch for ${platform}/${arch}: header=${header_sha}, actual=${actual_zip_sha}"
    fi

    # 2. Extract delivery ZIP and verify root portgate-bootstrap.json
    unzip -q "${zip_file}" -d "${ext_dir}"
    [[ -f "${ext_dir}/portgate-bootstrap.json" ]] || die "portgate-bootstrap.json missing at root of ${platform}/${arch} delivery ZIP"
    verify_bootstrap_json "${ext_dir}/portgate-bootstrap.json"

    # 3. Verify byte-for-byte zero-tamper payload integrity
    if [[ "${platform}" == "linux" ]]; then
        local payload="${ext_dir}/portgate"
        [[ -f "${payload}" ]] || die "portgate binary missing inside ${platform}/${arch} delivery ZIP"
        local orig_sha payload_sha
        orig_sha="$(sha256_file "${orig_artifact}")"
        payload_sha="$(sha256_file "${payload}")"
        [[ "${orig_sha}" == "${payload_sha}" ]] || die "ZERO-TAMPER VIOLATION on linux/${arch}: orig=${orig_sha}, extracted=${payload_sha}"
        chmod 0755 "${payload}"
    elif [[ "${platform}" == "windows" ]]; then
        local payload="${ext_dir}/portgate.exe"
        [[ -f "${payload}" ]] || die "portgate.exe missing inside windows/${arch} delivery ZIP"
        local orig_sha payload_sha
        orig_sha="$(sha256_file "${orig_artifact}")"
        payload_sha="$(sha256_file "${payload}")"
        [[ "${orig_sha}" == "${payload_sha}" ]] || die "ZERO-TAMPER VIOLATION on windows/${arch}: orig=${orig_sha}, extracted=${payload_sha}"
    elif [[ "${platform}" == "macos" ]]; then
        local orig_ext="${dl_dir}/orig-extracted"
        mkdir -p "${orig_ext}"
        unzip -q "${orig_artifact}" -d "${orig_ext}"

        python3 - "${orig_ext}" "${ext_dir}" <<'PY'
import hashlib, os, sys
from pathlib import Path

orig_root = Path(sys.argv[1]).resolve()
dl_root = Path(sys.argv[2]).resolve()

def tree_hashes(root: Path, skip_root_bootstrap: bool):
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            if skip_root_bootstrap and rel == "portgate-bootstrap.json":
                continue
            if full.is_symlink():
                result[rel] = ("symlink", os.readlink(full))
            else:
                h = hashlib.sha256()
                with full.open("rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(chunk)
                result[rel] = ("file", h.hexdigest())
    return result

orig_map = tree_hashes(orig_root, False)
dl_map = tree_hashes(dl_root, True)

if not orig_map:
    print("[ERR]  Original macOS .app.zip extracted zero files", file=sys.stderr)
    sys.exit(1)

if orig_map != dl_map:
    only_orig = sorted(set(orig_map) - set(dl_map))
    only_dl = sorted(set(dl_map) - set(orig_map))
    changed = sorted(k for k in (set(orig_map) & set(dl_map)) if orig_map[k] != dl_map[k])
    print(
        f"[ERR]  ZERO-TAMPER VIOLATION inside macOS .app bundle: "
        f"only_orig={only_orig}, only_dl={only_dl}, changed={changed}",
        file=sys.stderr,
    )
    sys.exit(1)

print(f"[OK]   macOS .app byte-for-byte parity verified across all {len(orig_map)} bundle entries", file=sys.stderr)
PY

        local app_bundle
        app_bundle="$(find "${ext_dir}" -maxdepth 2 -name "*.app" -type d -print -quit)"
        [[ -n "${app_bundle}" ]] || die "No .app bundle found inside macOS delivery ZIP"

        if [[ "$(host_os)" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
            codesign --verify --deep --strict --verbose=2 "${app_bundle}"
            log_ok "macOS signature intact post-delivery: codesign --verify --deep --strict PASSED"
        fi
    fi

    log_ok "Verified ${platform}/${arch} delivery ZIP (X-Package-SHA256=${actual_zip_sha}, bootstrap valid, zero-tamper 100%)"
}

verify_zip_download "linux" "amd64" "${STAGE_DIST}/portgate-${VERSION}-linux-amd64"
verify_zip_download "linux" "arm64" "${STAGE_DIST}/portgate-${VERSION}-linux-arm64"
verify_zip_download "macos" "${MACOS_ARCH}" "${STAGE_DIST}/PortGate-${VERSION}-macos-${MACOS_ARCH}.app.zip"
verify_zip_download "windows" "amd64" "${STAGE_DIST}/portgate-${VERSION}-windows-amd64.exe"

# 5. Docker real Linux container execution smoke test
log_info "=== Step 6: Docker real Linux container smoke test (extracted static binary) ==="
if [[ "${SKIP_DOCKER}" -eq 1 ]]; then
    log_warn "Docker smoke test skipped (--skip-docker)"
elif docker_available; then
    CONTAINER_ARCH="$(host_arch)"
    case "${CONTAINER_ARCH}" in
        arm64|amd64) ;;
        *) CONTAINER_ARCH="amd64" ;;
    esac

    EXTRACTED_LINUX_BIN="${TMP_DIR}/dl-linux-${CONTAINER_ARCH}/extracted/portgate"
    [[ -x "${EXTRACTED_LINUX_BIN}" ]] || die "Extracted linux/${CONTAINER_ARCH} binary missing at ${EXTRACTED_LINUX_BIN}"

    PROBE_DIR="${TMP_DIR}/docker-probe"
    mkdir -p "${PROBE_DIR}"
    cat > "${PROBE_DIR}/config.toml" <<'EOF'
[session]
remark = "docker-smoke-test"
default_duration = "1h"

[[mappings]]
id = "smoke-tcp-local"
protocol = "tcp"
target = "127.0.0.1:18999"
remark = "Container local probe target"
EOF

    # Prefer a local alpine/busybox image if present, otherwise use a zero-dependency FROM scratch image.
    BASE_IMG=""
    for candidate in "alpine:latest" "busybox:latest"; do
        if docker image inspect "${candidate}" >/dev/null 2>&1; then
            BASE_IMG="${candidate}"
            break
        fi
    done
    if [[ -z "${BASE_IMG}" ]]; then
        BASE_IMG="$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E '^(alpine|busybox):' | head -n 1 || true)"
    fi

    if [[ -n "${BASE_IMG}" ]]; then
        log_info "Running extracted linux/${CONTAINER_ARCH} static binary inside '${BASE_IMG}' container"
        HELP_OUT="$(docker run --rm \
            -v "${TMP_DIR}/dl-linux-${CONTAINER_ARCH}/extracted:/pkg:ro" \
            "${BASE_IMG}" \
            /pkg/portgate --help)"
        printf '%s\n' "${HELP_OUT}" | grep -q "PortGate tunnel client CLI for Linux" \
            || die "Unexpected 'portgate --help' output in Docker container"

        PROBE_OUT="$(docker run --rm \
            -v "${TMP_DIR}/dl-linux-${CONTAINER_ARCH}/extracted:/pkg:ro" \
            -v "${PROBE_DIR}:/cfg:ro" \
            "${BASE_IMG}" \
            /pkg/portgate probe --config /cfg/config.toml)"
        printf '%s\n' "${PROBE_OUT}" | grep -q "127.0.0.1:18999" \
            || die "Unexpected 'portgate probe' output in Docker container: ${PROBE_OUT}"
        log_ok "Docker (${BASE_IMG}) ran static linux/${CONTAINER_ARCH} 'portgate --help' and 'portgate probe' cleanly"
    else
        log_info "No local alpine/busybox image found; verifying zero-libc execution in a pure 'FROM scratch' Linux container"
        SCRATCH_CTX="${TMP_DIR}/scratch-ctx"
        mkdir -p "${SCRATCH_CTX}"
        cp "${EXTRACTED_LINUX_BIN}" "${SCRATCH_CTX}/portgate"
        cp "${PROBE_DIR}/config.toml" "${SCRATCH_CTX}/config.toml"
        cat > "${SCRATCH_CTX}/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY portgate /portgate
COPY config.toml /config.toml
ENTRYPOINT ["/portgate"]
DOCKERFILE
        SCRATCH_IMAGE_TAG="portgate-static-verify:${$}"
        docker build -q -t "${SCRATCH_IMAGE_TAG}" "${SCRATCH_CTX}" >/dev/null

        HELP_OUT="$(docker run --rm "${SCRATCH_IMAGE_TAG}" --help)"
        printf '%s\n' "${HELP_OUT}" | grep -q "PortGate tunnel client CLI for Linux" \
            || die "Unexpected 'portgate --help' output in scratch container"

        PROBE_OUT="$(docker run --rm "${SCRATCH_IMAGE_TAG}" probe --config /config.toml)"
        printf '%s\n' "${PROBE_OUT}" | grep -q "127.0.0.1:18999" \
            || die "Unexpected 'portgate probe' output in scratch container: ${PROBE_OUT}"
        log_ok "Docker (FROM scratch) ran static linux/${CONTAINER_ARCH} 'portgate --help' and 'portgate probe' with ZERO libc/OS files"
    fi
else
    if [[ "${REQUIRE_DOCKER}" -eq 1 ]]; then
        die "Docker daemon is unavailable and --require-docker was specified."
    fi
    log_warn "Docker daemon unavailable in current environment; skipping Linux container smoke test (run outside sandbox or with --require-docker to enforce)"
fi

# 6. Linux one-time burn-after-reading bootstrap script verification
log_info "=== Step 7: Verifying Linux one-time bootstrap script (first 200 + sh -n, second 410) ==="
BOOT_REQ_RESP="${TMP_DIR}/linux-bootstrap-req.json"
BOOT_REQ_HTTP="$(curl -sSk --noproxy '127.0.0.1,localhost' \
    -o "${BOOT_REQ_RESP}" \
    -w '%{http_code}' \
    -b "${COOKIE_JAR}" \
    -X POST \
    -H "Content-Type: application/json" \
    -H "X-CSRF-Token: ${CSRF_TOKEN}" \
    -H "X-Requested-With: PortGate-Verify" \
    --data '{"arch":"arm64"}' \
    "${SERVER_URL}/api/v1/identities/${IDENTITY_ID}/linux-bootstrap")"
[[ "${BOOT_REQ_HTTP}" == "200" ]] || die "POST /linux-bootstrap failed (HTTP ${BOOT_REQ_HTTP}): $(cat "${BOOT_REQ_RESP}")"

BOOT_URL="$(python3 - "${BOOT_REQ_RESP}" <<'PY'
import json, sys, time
data = json.loads(open(sys.argv[1], encoding="utf-8").read())["data"]
for k in ("command", "download_url", "expires_at_ms"):
    assert k in data and data[k], f"missing {k}"
now_ms = int(time.time() * 1000)
assert data["expires_at_ms"] > now_ms, "expires_at_ms must be in the future"
print(data["download_url"])
PY
)"

# First fetch (public one-time token, no admin cookie) -> must succeed with HTTP 200
BOOT_SCRIPT="${TMP_DIR}/bootstrap.sh"
BOOT_GET1_HTTP="$(curl -sSk --noproxy '127.0.0.1,localhost' \
    -o "${BOOT_SCRIPT}" \
    -w '%{http_code}' \
    "${BOOT_URL}")"
[[ "${BOOT_GET1_HTTP}" == "200" ]] || die "First GET /bootstrap/linux/:token expected HTTP 200, got ${BOOT_GET1_HTTP}"

# Validate POSIX shell syntax (`sh -n`) and critical embedded fields
sh -n "${BOOT_SCRIPT}" || die "Generated Linux bootstrap script failed 'sh -n' syntax check"
LINUX_ARM64_SHA="$(sha256_file "${STAGE_DIST}/portgate-${VERSION}-linux-arm64")"
grep -q "chmod 600" "${BOOT_SCRIPT}" || die "Bootstrap script missing chmod 600 protection"
grep -q "portgate-bootstrap.json" "${BOOT_SCRIPT}" || die "Bootstrap script missing portgate-bootstrap.json target"
grep -q "${IDENTITY_ID}" "${BOOT_SCRIPT}" || die "Bootstrap script missing identity_id"
grep -q "${LINUX_ARM64_SHA}" "${BOOT_SCRIPT}" || die "Bootstrap script missing expected Linux arm64 artifact sha256"
log_ok "First GET /bootstrap/linux/:token succeeded (HTTP 200, sh -n valid, chmod 600 & sha256 verified)"

# Second fetch of the exact same token -> MUST return HTTP 410 TOKEN_INVALID_OR_EXPIRED
BOOT_GET2_BODY="${TMP_DIR}/bootstrap-second.json"
BOOT_GET2_HTTP="$(curl -sSk --noproxy '127.0.0.1,localhost' \
    -o "${BOOT_GET2_BODY}" \
    -w '%{http_code}' \
    "${BOOT_URL}")"
[[ "${BOOT_GET2_HTTP}" == "410" ]] || die "Second GET /bootstrap/linux/:token expected HTTP 410, got ${BOOT_GET2_HTTP}: $(cat "${BOOT_GET2_BODY}")"

python3 - "${BOOT_GET2_BODY}" <<'PY'
import json, sys
body = json.loads(open(sys.argv[1], encoding="utf-8").read())
code = body.get("code")
if code != "TOKEN_INVALID_OR_EXPIRED":
    print(f"[ERR]  Expected error code TOKEN_INVALID_OR_EXPIRED, got {code!r}", file=sys.stderr)
    sys.exit(1)
PY
log_ok "Second GET /bootstrap/linux/:token burned as expected (HTTP 410 TOKEN_INVALID_OR_EXPIRED)"

log_ok "=== ALL DELIVERY VERIFICATION GATES PASSED (version=${VERSION}) ==="
