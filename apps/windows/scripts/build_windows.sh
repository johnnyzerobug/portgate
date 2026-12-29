#!/usr/bin/env bash
# Cross-compile PortGate Windows lightweight native UI client (apps/windows) on macOS/Linux
# using Homebrew LLVM 22 (clang, llvm-ar, llvm-windres) + Rust rust-lld + official Rust
# x86_64-pc-windows-gnullvm self-contained sysroot, producing a single standalone x86_64 .exe
# with zero WebView2 / Electron / Chromium / non-system DLL dependencies.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET="x86_64-pc-windows-gnullvm"
PROFILE="release"
OUT_COPY=""
SKIP_VERIFY=0

usage() {
    cat <<'EOF'
Usage: build_windows.sh [OPTIONS]

Cross-compile apps/windows into a standalone x86_64 Windows GUI executable
(portgate-desktop.exe) using LLVM + rust-lld + Rust's self-contained gnullvm sysroot.

Options:
  --release         Build optimized release binary (default; GUI subsystem, stripped)
  --debug           Build unoptimized debug binary
  --out <path>      Copy final .exe to an additional output path
  --skip-verify     Skip post-build PE / DLL import / manifest verification
  -h, --help        Show this help message

Environment Overrides:
  LLVM_BIN                 Directory containing clang, llvm-ar, llvm-windres, llvm-objdump
                           (default: auto-detect /opt/homebrew/opt/llvm/bin or PATH)
  PORTGATE_GNULLVM_LIB_DIR Pre-populated directory containing static gnullvm .a sysroot libs
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            PROFILE="release"
            shift
            ;;
        --debug)
            PROFILE="debug"
            shift
            ;;
        --out)
            [[ $# -ge 2 ]] || { echo "error: --out requires a file path" >&2; exit 1; }
            OUT_COPY="$2"
            shift 2
            ;;
        --skip-verify)
            SKIP_VERIFY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1' (use --help for usage)" >&2
            exit 1
            ;;
    esac
done

die() {
    echo "error: $*" >&2
    exit 1
}

log() {
    echo "[build_windows] $*"
}

command -v rustc >/dev/null 2>&1 || die "rustc not found in PATH"
command -v cargo >/dev/null 2>&1 || die "cargo not found in PATH"

# 1. Verify Rust target & locate rust-lld inside the active toolchain sysroot
SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
TARGET_LIB_DIR="${SYSROOT}/lib/rustlib/${TARGET}/lib"
RUST_LLD="${SYSROOT}/lib/rustlib/${HOST_TRIPLE}/bin/rust-lld"

[[ -d "${TARGET_LIB_DIR}" ]] || die "Rust target '${TARGET}' is not installed. Run: rustup target add ${TARGET}"
[[ -x "${RUST_LLD}" ]] || die "rust-lld not found at ${RUST_LLD}"

# 2. Locate Homebrew LLVM 22 (or user-provided LLVM_BIN)
if [[ -z "${LLVM_BIN:-}" ]]; then
    for candidate in /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin /usr/bin; do
        if [[ -x "${candidate}/clang" && -x "${candidate}/llvm-ar" && -x "${candidate}/llvm-windres" ]]; then
            LLVM_BIN="${candidate}"
            break
        fi
    done
fi
[[ -n "${LLVM_BIN:-}" ]] || die "LLVM toolchain (clang, llvm-ar, llvm-windres) not found; install Homebrew llvm or set LLVM_BIN"

CLANG_BIN="${LLVM_BIN}/clang"
LLVM_AR_BIN="${LLVM_BIN}/llvm-ar"
LLVM_WINDRES_BIN="${LLVM_BIN}/llvm-windres"
LLVM_OBJDUMP_BIN="${LLVM_BIN}/llvm-objdump"

[[ -x "${CLANG_BIN}" ]] || die "clang not found at ${CLANG_BIN}"
[[ -x "${LLVM_AR_BIN}" ]] || die "llvm-ar not found at ${LLVM_AR_BIN}"
[[ -x "${LLVM_WINDRES_BIN}" ]] || die "llvm-windres not found at ${LLVM_WINDRES_BIN}"

# 3. Ensure self-contained gnullvm static import libraries (.a, excluding *.dll.a) are available
GNULLVM_CACHE_ROOT="${APP_DIR}/target/gnullvm-sysroot"
GNULLVM_LIB_DIR="${PORTGATE_GNULLVM_LIB_DIR:-${GNULLVM_CACHE_ROOT}/lib}"

has_required_sysroot_libs() {
    local dir="$1"
    [[ -f "${dir}/libkernel32.a" \
        && -f "${dir}/libmingw32.a" \
        && -f "${dir}/libmingwex.a" \
        && -f "${dir}/libmsvcrt.a" \
        && -f "${dir}/libunwind.a" ]]
}

if ! has_required_sysroot_libs "${GNULLVM_LIB_DIR}"; then
    if has_required_sysroot_libs "${TARGET_LIB_DIR}/self-contained"; then
        mkdir -p "${GNULLVM_LIB_DIR}"
        cp "${TARGET_LIB_DIR}/self-contained"/*.a "${GNULLVM_LIB_DIR}/"
        rm -f "${GNULLVM_LIB_DIR}"/*.dll.a
    else
        MANIFEST="${SYSROOT}/lib/rustlib/multirust-channel-manifest.toml"
        [[ -f "${MANIFEST}" ]] || die "rustup channel manifest not found at ${MANIFEST}"

        MINGW_URL="$(awk -v sec="[pkg.rust-mingw.target.${TARGET}]" '
            $0 == sec { in_sec = 1; next }
            /^\[/ { in_sec = 0 }
            in_sec && /^xz_url[[:space:]]*=/ {
                gsub(/^xz_url[[:space:]]*=[[:space:]]*"|"[[:space:]]*$/, "")
                print
                exit
            }
        ' "${MANIFEST}")"
        MINGW_SHA256="$(awk -v sec="[pkg.rust-mingw.target.${TARGET}]" '
            $0 == sec { in_sec = 1; next }
            /^\[/ { in_sec = 0 }
            in_sec && /^xz_hash[[:space:]]*=/ {
                gsub(/^xz_hash[[:space:]]*=[[:space:]]*"|"[[:space:]]*$/, "")
                print
                exit
            }
        ' "${MANIFEST}")"

        [[ -n "${MINGW_URL}" && -n "${MINGW_SHA256}" ]] || die "failed to locate rust-mingw URL/checksum for ${TARGET} in ${MANIFEST}"

        log "Fetching official Rust self-contained sysroot for ${TARGET}..."
        mkdir -p "${GNULLVM_CACHE_ROOT}" "${GNULLVM_LIB_DIR}"
        ARCHIVE="${GNULLVM_CACHE_ROOT}/rust-mingw.tar.xz"
        curl -fsSL -o "${ARCHIVE}" "${MINGW_URL}"

        if command -v shasum >/dev/null 2>&1; then
            ACTUAL_SHA="$(shasum -a 256 "${ARCHIVE}" | awk '{ print $1 }')"
        elif command -v sha256sum >/dev/null 2>&1; then
            ACTUAL_SHA="$(sha256sum "${ARCHIVE}" | awk '{ print $1 }')"
        else
            die "neither shasum nor sha256sum found to verify rust-mingw archive"
        fi
        [[ "${ACTUAL_SHA}" == "${MINGW_SHA256}" ]] || die "SHA-256 mismatch for rust-mingw archive (expected ${MINGW_SHA256}, got ${ACTUAL_SHA})"

        EXTRACT_DIR="${GNULLVM_CACHE_ROOT}/extracted"
        rm -rf "${EXTRACT_DIR}"
        mkdir -p "${EXTRACT_DIR}"
        tar -xJf "${ARCHIVE}" -C "${EXTRACT_DIR}"

        SELF_CONTAINED_SRC="$(find "${EXTRACT_DIR}" -type d -name "self-contained" -print -quit)"
        [[ -n "${SELF_CONTAINED_SRC}" ]] || die "extracted rust-mingw archive missing self-contained directory"

        # Copy static .a libraries only and exclude *.dll.a so libunwind links statically
        # with zero external libunwind.dll runtime dependency.
        cp "${SELF_CONTAINED_SRC}"/*.a "${GNULLVM_LIB_DIR}/"
        rm -f "${GNULLVM_LIB_DIR}"/*.dll.a
    fi
fi

has_required_sysroot_libs "${GNULLVM_LIB_DIR}" || die "incomplete gnullvm sysroot under ${GNULLVM_LIB_DIR}"

# 3b. Ensure additional Win32 system import library aliases (e.g. bcrypt, advapi32, shell32, gdi32)
#     are available via Cargo's windows_x86_64_gnullvm umbrella import archive (libwindows.*.a).
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
find_windows_umbrella_lib() {
    find "${CARGO_HOME_DIR}/registry/src" -type f -path "*windows_x86_64_gnullvm*" -name "libwindows.*.a" 2>/dev/null \
        | sort \
        | tail -n 1
}

WINDOWS_UMBRELLA_LIB="$(find_windows_umbrella_lib || true)"
if [[ -z "${WINDOWS_UMBRELLA_LIB}" ]]; then
    log "Fetching Cargo target dependencies to locate windows_x86_64_gnullvm import archive..."
    (cd "${APP_DIR}" && cargo fetch --target "${TARGET}")
    WINDOWS_UMBRELLA_LIB="$(find_windows_umbrella_lib || true)"
fi

if [[ -n "${WINDOWS_UMBRELLA_LIB}" && -f "${WINDOWS_UMBRELLA_LIB}" ]]; then
    for win_lib in \
        advapi32 bcrypt comdlg32 crypt32 dwmapi gdi32 imm32 iphlpapi \
        netapi32 ole32 oleaut32 secur32 shell32 shlwapi uxtheme winmm; do
        if [[ ! -f "${GNULLVM_LIB_DIR}/lib${win_lib}.a" ]]; then
            ln -sf "${WINDOWS_UMBRELLA_LIB}" "${GNULLVM_LIB_DIR}/lib${win_lib}.a"
        fi
    done
fi

log "Toolchain configured:"
log "  Target     : ${TARGET} (${PROFILE})"
log "  Clang      : ${CLANG_BIN}"
log "  llvm-ar    : ${LLVM_AR_BIN}"
log "  windres    : ${LLVM_WINDRES_BIN}"
log "  rust-lld   : ${RUST_LLD}"
log "  Sysroot lib: ${GNULLVM_LIB_DIR}"

# 4. Cross-compile portgate-desktop.exe
export CC_x86_64_pc_windows_gnullvm="${CLANG_BIN}"
export AR_x86_64_pc_windows_gnullvm="${LLVM_AR_BIN}"
export CFLAGS_x86_64_pc_windows_gnullvm="-DRING_CORE_NOSTDLIBINC=1"
export WINDRES="${LLVM_WINDRES_BIN}"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER="${RUST_LLD}"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS="-C link-self-contained=yes -C linker-flavor=ld.lld -L native=${GNULLVM_LIB_DIR}"

CARGO_ARGS=(build --target "${TARGET}" --bin portgate-desktop)
if [[ "${PROFILE}" == "release" ]]; then
    CARGO_ARGS+=(--release)
fi

(
    cd "${APP_DIR}"
    cargo "${CARGO_ARGS[@]}"
)

EXE_PATH="${APP_DIR}/target/${TARGET}/${PROFILE}/portgate-desktop.exe"
[[ -f "${EXE_PATH}" ]] || die "expected output binary not found at ${EXE_PATH}"

if [[ -n "${OUT_COPY}" ]]; then
    mkdir -p "$(dirname "${OUT_COPY}")"
    cp "${EXE_PATH}" "${OUT_COPY}"
    log "Copied executable to ${OUT_COPY}"
fi

# 5. Post-build PE format, DLL dependency, and embedded asInvoker manifest verification
if [[ "${SKIP_VERIFY}" -eq 0 ]]; then
    log "Verifying PE32+ executable metadata..."
    FILE_OUT="$(file "${EXE_PATH}")"
    log "  file: ${FILE_OUT}"
    printf '%s\n' "${FILE_OUT}" | grep -q "PE32+" || die "binary is not PE32+: ${FILE_OUT}"
    printf '%s\n' "${FILE_OUT}" | grep -q "x86-64" || die "binary is not x86-64: ${FILE_OUT}"
    if [[ "${PROFILE}" == "release" ]]; then
        printf '%s\n' "${FILE_OUT}" | grep -q "(GUI)" || die "release binary must use Windows GUI subsystem: ${FILE_OUT}"
    fi

    if [[ -x "${LLVM_OBJDUMP_BIN}" ]]; then
        DLL_LIST="$("${LLVM_OBJDUMP_BIN}" -p "${EXE_PATH}" | awk '/DLL Name:/ { print $3 }' | sort -u)"
        log "  Imported DLLs:"
        while IFS= read -r dll; do
            [[ -n "${dll}" ]] || continue
            log "    - ${dll}"
            if printf '%s\n' "${dll}" | grep -qiE 'webview|chromium|electron|libunwind|libgcc|winpthread|libstdc|msvcp|vcruntime|openssl|libssl|libcrypto|skia|qt[0-9]'; then
                die "forbidden non-system DLL dependency detected: ${dll}"
            fi
        done <<< "${DLL_LIST}"
    fi

    if ! LC_ALL=C grep -q 'level="asInvoker"' "${EXE_PATH}"; then
        die "embedded asInvoker UAC manifest not found in ${EXE_PATH}"
    fi
    log "  Manifest   : embedded asInvoker verified (zero UAC elevation prompt)"
fi

SIZE_BYTES="$(wc -c < "${EXE_PATH}" | tr -d ' ')"
SIZE_MIB="$(awk -v b="${SIZE_BYTES}" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"
log "Build succeeded: ${EXE_PATH} (${SIZE_MIB}, ${SIZE_BYTES} bytes)"
