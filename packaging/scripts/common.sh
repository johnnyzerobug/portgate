#!/usr/bin/env bash
# Shared utilities for PortGate packaging, manifest, registration, and delivery verification scripts.
# Strictly compatible with macOS bash 3.2+ and Linux bash 4/5+.

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "common.sh is a library and must be sourced, not executed directly." >&2
    exit 1
fi

PORTGATE_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORTGATE_PACKAGING_DIR="$(cd "${PORTGATE_SCRIPTS_DIR}/.." && pwd)"
PORTGATE_REPO_ROOT="$(cd "${PORTGATE_PACKAGING_DIR}/.." && pwd)"

export PORTGATE_SCRIPTS_DIR
export PORTGATE_PACKAGING_DIR
export PORTGATE_REPO_ROOT

log_info() {
    printf '[INFO] %s\n' "$*" >&2
}

log_ok() {
    printf '[OK]   %s\n' "$*" >&2
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_error() {
    printf '[ERR]  %s\n' "$*" >&2
}

die() {
    log_error "$*"
    exit 1
}

require_cmd() {
    local cmd="$1"
    local hint="${2:-}"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        if [[ -n "${hint}" ]]; then
            die "Required command '${cmd}' not found. ${hint}"
        else
            die "Required command '${cmd}' not found in PATH."
        fi
    fi
}

to_lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

to_upper() {
    printf '%s' "$1" | tr '[:lower:]' '[:upper:]'
}

portgate_version() {
    local cargo_toml="${PORTGATE_REPO_ROOT}/Cargo.toml"
    [[ -f "${cargo_toml}" ]] || die "Workspace Cargo.toml not found at ${cargo_toml}"

    local ver
    ver="$(awk '
        /^\[workspace\.package\]/ { in_section = 1; next }
        /^\[/ { in_section = 0 }
        in_section && /^[[:space:]]*version[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"/, "")
            gsub(/".*/, "")
            print
            exit
        }
    ' "${cargo_toml}")"

    [[ -n "${ver}" ]] || die "Failed to extract [workspace.package].version from ${cargo_toml}"
    printf '%s\n' "${ver}"
}

portgate_git_commit() {
    if command -v git >/dev/null 2>&1 && git -C "${PORTGATE_REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        git -C "${PORTGATE_REPO_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || printf 'unknown\n'
    else
        printf 'unknown\n'
    fi
}

portgate_utc_now() {
    date -u +"%Y-%m-%dT%H:%M:%SZ"
}

default_dist_dir() {
    local ver="${1:-$(portgate_version)}"
    printf '%s/dist/%s\n' "${PORTGATE_PACKAGING_DIR}" "${ver}"
}

sha256_file() {
    local path="$1"
    [[ -f "${path}" ]] || die "Cannot compute SHA-256: file not found: ${path}"

    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${path}" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${path}" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "${path}" | awk '{print tolower($NF)}'
    else
        die "No SHA-256 tool available (need sha256sum, shasum, or openssl)."
    fi
}

file_size_bytes() {
    local path="$1"
    [[ -f "${path}" ]] || die "Cannot read file size: file not found: ${path}"

    if stat -f '%z' "${path}" >/dev/null 2>&1; then
        stat -f '%z' "${path}"
    else
        stat -c '%s' "${path}"
    fi
}

find_llvm_clang() {
    local candidate
    for candidate in \
        "${PORTGATE_LLVM_CLANG:-}" \
        "/opt/homebrew/opt/llvm/bin/clang" \
        "/usr/local/opt/llvm/bin/clang" \
        "$(command -v clang 2>/dev/null || true)"; do
        if [[ -n "${candidate}" && -x "${candidate}" ]]; then
            # Apple Clang does not ship Linux ELF targets; require non-Apple LLVM clang.
            if ! "${candidate}" --version 2>/dev/null | grep -qi "Apple clang"; then
                printf '%s\n' "${candidate}"
                return 0
            fi
        fi
    done
    return 1
}

find_llvm_ar() {
    local candidate
    for candidate in \
        "${PORTGATE_LLVM_AR:-}" \
        "/opt/homebrew/opt/llvm/bin/llvm-ar" \
        "/usr/local/opt/llvm/bin/llvm-ar" \
        "$(command -v llvm-ar 2>/dev/null || true)"; do
        if [[ -n "${candidate}" && -x "${candidate}" ]]; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    return 1
}

find_llvm_readelf() {
    local candidate
    for candidate in \
        "/opt/homebrew/opt/llvm/bin/llvm-readelf" \
        "/usr/local/opt/llvm/bin/llvm-readelf" \
        "$(command -v llvm-readelf 2>/dev/null || true)" \
        "$(command -v readelf 2>/dev/null || true)"; do
        if [[ -n "${candidate}" && -x "${candidate}" ]]; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    return 1
}

find_rust_lld() {
    if command -v rustc >/dev/null 2>&1; then
        local sysroot
        sysroot="$(rustc --print sysroot)"
        local found
        found="$(find "${sysroot}/lib/rustlib" -maxdepth 3 -name "rust-lld" -type f 2>/dev/null | head -n 1 || true)"
        if [[ -n "${found}" && -x "${found}" ]]; then
            printf '%s\n' "${found}"
            return 0
        fi
    fi
    if command -v rust-lld >/dev/null 2>&1; then
        command -v rust-lld
        return 0
    fi
    return 1
}

rustup_target_installed() {
    local target="$1"
    if command -v rustup >/dev/null 2>&1; then
        rustup target list --installed 2>/dev/null | grep -qx "${target}"
        return $?
    fi
    if command -v rustc >/dev/null 2>&1; then
        local sysroot
        sysroot="$(rustc --print sysroot)"
        [[ -d "${sysroot}/lib/rustlib/${target}" ]]
        return $?
    fi
    return 1
}

docker_available() {
    command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}

host_os() {
    uname -s
}

host_arch() {
    case "$(uname -m)" in
        x86_64|amd64) printf 'amd64\n' ;;
        arm64|aarch64) printf 'arm64\n' ;;
        *) uname -m ;;
    esac
}
