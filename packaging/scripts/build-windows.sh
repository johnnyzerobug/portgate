#!/usr/bin/env bash
# Cross-compile PortGate Windows lightweight native UI client (apps/windows) into
# a standalone x86_64 PE32+ executable with optional Authenticode signing hook.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

RUST_TARGET=""
OUT_DIR=""
ALLOW_MISSING=0
ARCH="amd64"

usage() {
    cat <<'EOF'
Usage: build-windows.sh [OPTIONS]

Cross-compile apps/windows into portgate-<version>-windows-amd64.exe, optionally
apply Authenticode signing, and validate PE32+ x86-64 binary format.

Options:
  --target <triple>   Rust target triple (default: auto-detect x86_64-pc-windows-gnullvm
                      or x86_64-pc-windows-gnu on macOS/Linux, x86_64-pc-windows-msvc on Windows)
  --out-dir <dir>     Output directory (default: packaging/dist/<version>)
  --allow-missing     Exit 0 with warning when apps/windows/ is not present yet
  -h, --help          Show this help message

Environment Variables (Optional Authenticode Signing):
  WINDOWS_SIGN_HOOK       Executable script invoked as: <hook> <path-to-exe>
  WINDOWS_SIGN_CERT       Path to PKCS#12 (.pfx/.p12) signing certificate (uses osslsigncode/signtool)
  WINDOWS_SIGN_PASSWORD   Certificate password for WINDOWS_SIGN_CERT
  WINDOWS_TIMESTAMP_URL   RFC 3161 timestamp server URL (default: http://timestamp.digicert.com)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            [[ $# -ge 2 ]] || die "--target requires a Rust target triple"
            RUST_TARGET="$2"
            shift 2
            ;;
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a directory path"
            OUT_DIR="$2"
            shift 2
            ;;
        --allow-missing)
            ALLOW_MISSING=1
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

WIN_APP_DIR="${PORTGATE_REPO_ROOT}/apps/windows"
if [[ ! -f "${WIN_APP_DIR}/Cargo.toml" ]]; then
    if [[ "${ALLOW_MISSING}" -eq 1 ]]; then
        log_warn "apps/windows/Cargo.toml is not checked out in this worktree yet; skipping Windows build (--allow-missing)."
        exit 0
    fi
    die "apps/windows/Cargo.toml not found at ${WIN_APP_DIR}/Cargo.toml. Ensure Wave 5B is merged before building Windows client."
fi

require_cmd cargo
require_cmd file

if [[ -z "${RUST_TARGET}" ]]; then
    case "$(host_os)" in
        MINGW*|MSYS*|CYGWIN*|Windows_NT)
            RUST_TARGET="x86_64-pc-windows-msvc"
            ;;
        *)
            if rustup_target_installed "x86_64-pc-windows-gnullvm"; then
                RUST_TARGET="x86_64-pc-windows-gnullvm"
            elif rustup_target_installed "x86_64-pc-windows-gnu"; then
                RUST_TARGET="x86_64-pc-windows-gnu"
            else
                die "No Windows Rust target installed. Run: rustup target add x86_64-pc-windows-gnullvm"
            fi
            ;;
    esac
fi

rustup_target_installed "${RUST_TARGET}" || die "Rust target '${RUST_TARGET}' is not installed. Run: rustup target add ${RUST_TARGET}"

VERSION="$(portgate_version)"
if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="$(default_dist_dir "${VERSION}")"
fi
mkdir -p "${OUT_DIR}"

triple_under="$(printf '%s' "${RUST_TARGET}" | tr '-' '_')"
triple_upper="$(to_upper "${triple_under}")"

log_info "Building apps/windows (version=${VERSION}, target=${RUST_TARGET})"

(
    cd "${WIN_APP_DIR}"

    if [[ "${RUST_TARGET}" == "x86_64-pc-windows-gnullvm" ]]; then
        if [[ -z "${CC_x86_64_pc_windows_gnullvm:-}" ]] && clang_bin="$(find_llvm_clang 2>/dev/null)"; then
            export CC_x86_64_pc_windows_gnullvm="${clang_bin}"
            export CFLAGS_x86_64_pc_windows_gnullvm="${CFLAGS_x86_64_pc_windows_gnullvm:---target=x86_64-pc-windows-gnu}"
        fi
        if [[ -z "${AR_x86_64_pc_windows_gnullvm:-}" ]] && ar_bin="$(find_llvm_ar 2>/dev/null)"; then
            export AR_x86_64_pc_windows_gnullvm="${ar_bin}"
        fi
        if [[ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER:-}" ]] && find_rust_lld >/dev/null 2>&1; then
            export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER="rust-lld"
        fi
    elif [[ "${RUST_TARGET}" == "x86_64-pc-windows-gnu" ]]; then
        if [[ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER:-}" ]] && command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
            export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="x86_64-w64-mingw32-gcc"
        fi
    elif [[ "${RUST_TARGET}" == "x86_64-pc-windows-msvc" ]]; then
        # Statically link the MSVC C runtime so the standalone .exe never requires VCRUNTIME140.dll.
        if [[ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS:-}" ]]; then
            export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static"
        fi
    fi

    # Reference variables so shellcheck sees intentional dynamic target naming if extended later.
    : "${triple_under}" "${triple_upper}"

    if [[ -x "${WIN_APP_DIR}/scripts/build_windows.sh" && "${RUST_TARGET}" == "x86_64-pc-windows-gnullvm" ]]; then
        "${WIN_APP_DIR}/scripts/build_windows.sh"
    elif [[ -x "${WIN_APP_DIR}/scripts/build.sh" && "${PORTGATE_WINDOWS_USE_APP_SCRIPT:-0}" == "1" ]]; then
        "${WIN_APP_DIR}/scripts/build.sh" --target "${RUST_TARGET}"
    else
        cargo build --release --manifest-path "${WIN_APP_DIR}/Cargo.toml" --target "${RUST_TARGET}"
    fi
)

RELEASE_DIR="${WIN_APP_DIR}/target/${RUST_TARGET}/release"
if [[ ! -d "${RELEASE_DIR}" && -d "${PORTGATE_REPO_ROOT}/target/${RUST_TARGET}/release" ]]; then
    RELEASE_DIR="${PORTGATE_REPO_ROOT}/target/${RUST_TARGET}/release"
fi

BUILT_EXE=""
for candidate in \
    "${RELEASE_DIR}/portgate-desktop.exe" \
    "${RELEASE_DIR}/portgate.exe" \
    "${RELEASE_DIR}/portgate-windows.exe" \
    "${RELEASE_DIR}/PortGate.exe"; do
    if [[ -f "${candidate}" ]]; then
        BUILT_EXE="${candidate}"
        break
    fi
done
if [[ -z "${BUILT_EXE}" ]]; then
    BUILT_EXE="$(find "${RELEASE_DIR}" -maxdepth 1 -name "*.exe" -type f -print -quit 2>/dev/null || true)"
fi
[[ -n "${BUILT_EXE}" && -f "${BUILT_EXE}" ]] || die "Built Windows .exe not found under ${RELEASE_DIR}"

OUT_EXE="${OUT_DIR}/portgate-${VERSION}-windows-${ARCH}.exe"
cp "${BUILT_EXE}" "${OUT_EXE}"

# Optional Authenticode signing hook
if [[ -n "${WINDOWS_SIGN_HOOK:-}" ]]; then
    [[ -x "${WINDOWS_SIGN_HOOK}" ]] || die "WINDOWS_SIGN_HOOK is not executable: ${WINDOWS_SIGN_HOOK}"
    log_info "Running custom Windows Authenticode signing hook: ${WINDOWS_SIGN_HOOK}"
    "${WINDOWS_SIGN_HOOK}" "${OUT_EXE}"
elif [[ -n "${WINDOWS_SIGN_CERT:-}" ]]; then
    [[ -f "${WINDOWS_SIGN_CERT}" ]] || die "WINDOWS_SIGN_CERT file not found: ${WINDOWS_SIGN_CERT}"
    TS_URL="${WINDOWS_TIMESTAMP_URL:-http://timestamp.digicert.com}"
    if command -v osslsigncode >/dev/null 2>&1; then
        log_info "Signing Windows executable with osslsigncode"
        SIGNED_TMP="${OUT_EXE}.signed.tmp"
        osslsigncode sign \
            -pkcs12 "${WINDOWS_SIGN_CERT}" \
            -pass "${WINDOWS_SIGN_PASSWORD:-}" \
            -h sha256 \
            -ts "${TS_URL}" \
            -in "${OUT_EXE}" \
            -out "${SIGNED_TMP}"
        mv "${SIGNED_TMP}" "${OUT_EXE}"
    elif command -v signtool >/dev/null 2>&1; then
        log_info "Signing Windows executable with signtool"
        signtool sign /f "${WINDOWS_SIGN_CERT}" /p "${WINDOWS_SIGN_PASSWORD:-}" /fd SHA256 /tr "${TS_URL}" /td SHA256 "${OUT_EXE}"
    else
        die "WINDOWS_SIGN_CERT is set, but neither osslsigncode nor signtool is installed."
    fi
else
    log_info "No WINDOWS_SIGN_HOOK or WINDOWS_SIGN_CERT configured; skipping Authenticode signing"
fi

# Verify PE32+ x86-64 format via `file` and embedded asInvoker manifest
FILE_DESC="$(file "${OUT_EXE}")"
log_info "file check: ${FILE_DESC}"
if ! printf '%s\n' "${FILE_DESC}" | grep -q "PE32+"; then
    die "Windows artifact is not a PE32+ executable: ${FILE_DESC}"
fi
if ! printf '%s\n' "${FILE_DESC}" | grep -qiE "x86-64|AMD64"; then
    die "Windows artifact is not x86-64/AMD64 architecture: ${FILE_DESC}"
fi
if ! LC_ALL=C grep -q 'level="asInvoker"' "${OUT_EXE}"; then
    die "Windows artifact is missing embedded asInvoker UAC manifest: ${OUT_EXE}"
fi
log_info "manifest check: embedded asInvoker verified"

SIZE="$(file_size_bytes "${OUT_EXE}")"
SHA="$(sha256_file "${OUT_EXE}")"
log_ok "Windows artifact built and verified: ${OUT_EXE} (${SIZE} bytes, sha256=${SHA})"
