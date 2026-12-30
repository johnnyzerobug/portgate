#!/usr/bin/env bash
# Cross-compile fully static Linux musl binaries (amd64 & arm64) for PortGate CLI
# and optionally PortGate Server.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

TARGET_SEL="all"
BACKEND="auto"
WITH_SERVER=0
SERVER_ONLY=0
NO_STRIP=0
OUT_DIR=""
DOCKER_IMAGE="${PORTGATE_LINUX_DOCKER_IMAGE:-rust:1-alpine}"

usage() {
    cat <<'EOF'
Usage: build-linux.sh [OPTIONS]

Build fully statically linked Linux musl binaries for PortGate:
  - portgate-<version>-linux-amd64  (x86_64-unknown-linux-musl)
  - portgate-<version>-linux-arm64  (aarch64-unknown-linux-musl)
  - Optional portgate-server-<version>-linux-<arch> (--with-server / --server-only)

Options:
  --target amd64|arm64|all   Target Linux architecture(s) (default: all)
  --backend auto|native|docker
                             Cross-compilation backend (default: auto)
  --with-server              Also build static Linux portgate-server binaries
  --server-only              Build only static Linux portgate-server binaries
  --out-dir <dir>            Output directory (default: packaging/dist/<version>)
  --no-strip                 Do not strip debug symbols from output binaries
  --docker-image <image>     Docker builder image for docker backend (default: rust:1-alpine)
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            [[ $# -ge 2 ]] || die "--target requires a value (amd64|arm64|all)"
            TARGET_SEL="$2"
            shift 2
            ;;
        --backend)
            [[ $# -ge 2 ]] || die "--backend requires a value (auto|native|docker)"
            BACKEND="$2"
            shift 2
            ;;
        --with-server)
            WITH_SERVER=1
            shift
            ;;
        --server-only)
            WITH_SERVER=1
            SERVER_ONLY=1
            shift
            ;;
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a directory path"
            OUT_DIR="$2"
            shift 2
            ;;
        --no-strip)
            NO_STRIP=1
            shift
            ;;
        --docker-image)
            [[ $# -ge 2 ]] || die "--docker-image requires an image name"
            DOCKER_IMAGE="$2"
            shift 2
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

case "${TARGET_SEL}" in
    amd64|arm64|all) ;;
    *) die "Invalid --target '${TARGET_SEL}': expected amd64, arm64, or all" ;;
esac

case "${BACKEND}" in
    auto|native|docker) ;;
    *) die "Invalid --backend '${BACKEND}': expected auto, native, or docker" ;;
esac

VERSION="$(portgate_version)"
if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="$(default_dist_dir "${VERSION}")"
fi
mkdir -p "${OUT_DIR}"

require_cmd file "Install the 'file' utility to verify ELF architecture and static linkage."

rust_triple_for_arch() {
    case "$1" in
        amd64) printf 'x86_64-unknown-linux-musl\n' ;;
        arm64) printf 'aarch64-unknown-linux-musl\n' ;;
        *) die "Unsupported Linux arch: $1" ;;
    esac
}

musl_gcc_for_arch() {
    case "$1" in
        amd64)
            if command -v x86_64-linux-musl-gcc >/dev/null 2>&1; then
                command -v x86_64-linux-musl-gcc
                return 0
            fi
            if [[ "$(host_os)" == "Linux" && "$(host_arch)" == "amd64" ]]; then
                if command -v musl-gcc >/dev/null 2>&1; then
                    command -v musl-gcc
                    return 0
                fi
                if [[ -f /etc/alpine-release ]] && command -v cc >/dev/null 2>&1; then
                    command -v cc
                    return 0
                fi
            fi
            ;;
        arm64)
            if command -v aarch64-linux-musl-gcc >/dev/null 2>&1; then
                command -v aarch64-linux-musl-gcc
                return 0
            fi
            if [[ "$(host_os)" == "Linux" && "$(host_arch)" == "arm64" ]]; then
                if command -v musl-gcc >/dev/null 2>&1; then
                    command -v musl-gcc
                    return 0
                fi
                if [[ -f /etc/alpine-release ]] && command -v cc >/dev/null 2>&1; then
                    command -v cc
                    return 0
                fi
            fi
            ;;
    esac
    return 1
}

can_build_native_cli() {
    local arch="$1"
    local triple
    triple="$(rust_triple_for_arch "${arch}")"

    command -v cargo >/dev/null 2>&1 || return 1
    rustup_target_installed "${triple}" || return 1

    if musl_gcc_for_arch "${arch}" >/dev/null 2>&1; then
        return 0
    fi
    if find_llvm_clang >/dev/null 2>&1 && find_llvm_ar >/dev/null 2>&1 && find_rust_lld >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

can_build_native_server() {
    local arch="$1"
    local triple
    triple="$(rust_triple_for_arch "${arch}")"

    command -v cargo >/dev/null 2>&1 || return 1
    rustup_target_installed "${triple}" || return 1
    # portgate-server bundles sqlite3.c, which requires full musl libc headers.
    musl_gcc_for_arch "${arch}" >/dev/null 2>&1
}

select_backend() {
    local kind="$1" # cli or server
    local arch="$2"

    if [[ "${BACKEND}" == "native" ]]; then
        if [[ "${kind}" == "cli" ]]; then
            can_build_native_cli "${arch}" || die "Native backend requested for linux/${arch} CLI, but required Rust musl target + LLVM clang/rust-lld or musl-gcc toolchain is unavailable."
        else
            can_build_native_server "${arch}" || die "Native backend requested for linux/${arch} server, but full musl C toolchain (${arch} musl-gcc) is unavailable. Use --backend docker on macOS."
        fi
        printf 'native\n'
        return 0
    fi

    if [[ "${BACKEND}" == "docker" ]]; then
        docker_available || die "Docker backend requested, but Docker daemon is unavailable."
        printf 'docker\n'
        return 0
    fi

    # auto mode
    if [[ "${kind}" == "cli" ]] && can_build_native_cli "${arch}"; then
        printf 'native\n'
        return 0
    fi
    if [[ "${kind}" == "server" ]] && can_build_native_server "${arch}"; then
        printf 'native\n'
        return 0
    fi
    if docker_available; then
        printf 'docker\n'
        return 0
    fi

    if [[ "${kind}" == "server" ]]; then
        die "Cannot build static linux/${arch} portgate-server: neither full musl-gcc toolchain nor Docker daemon is available."
    else
        die "Cannot build static linux/${arch} portgate CLI: neither native LLVM/musl toolchain nor Docker daemon is available."
    fi
}

verify_linux_elf_binary() {
    local bin_path="$1"
    local arch="$2"

    [[ -f "${bin_path}" ]] || die "Expected built binary not found: ${bin_path}"
    chmod 0755 "${bin_path}"

    local file_desc
    file_desc="$(file "${bin_path}")"
    log_info "file check: ${file_desc}"

    if ! printf '%s\n' "${file_desc}" | grep -q "ELF 64-bit"; then
        die "Binary is not a 64-bit ELF executable: ${file_desc}"
    fi

    case "${arch}" in
        amd64)
            if ! printf '%s\n' "${file_desc}" | grep -q "x86-64"; then
                die "Expected x86-64 ELF binary for linux/amd64, got: ${file_desc}"
            fi
            ;;
        arm64)
            if ! printf '%s\n' "${file_desc}" | grep -qiE "ARM aarch64|aarch64"; then
                die "Expected ARM aarch64 ELF binary for linux/arm64, got: ${file_desc}"
            fi
            ;;
    esac

    if printf '%s\n' "${file_desc}" | grep -qiE "dynamically linked|interpreter"; then
        die "Binary is NOT statically linked: ${file_desc}"
    fi
    if ! printf '%s\n' "${file_desc}" | grep -qiE "statically linked|static-pie linked"; then
        die "Could not verify static linkage via 'file': ${file_desc}"
    fi

    local readelf_bin
    if readelf_bin="$(find_llvm_readelf 2>/dev/null)"; then
        if "${readelf_bin}" -l "${bin_path}" 2>/dev/null | grep -q "INTERP"; then
            die "ELF binary contains PT_INTERP dynamic loader segment: ${bin_path}"
        fi
        if "${readelf_bin}" -d "${bin_path}" 2>/dev/null | grep -q "(NEEDED)"; then
            die "ELF binary depends on dynamic shared libraries (DT_NEEDED): ${bin_path}"
        fi
    fi

    local size sha
    size="$(file_size_bytes "${bin_path}")"
    sha="$(sha256_file "${bin_path}")"
    log_ok "Verified static linux/${arch} ELF: $(basename "${bin_path}") (${size} bytes, sha256=${sha})"
}

build_one_native() {
    local pkg="$1"
    local bin_name="$2"
    local arch="$3"
    local out_path="$4"
    local triple
    triple="$(rust_triple_for_arch "${arch}")"

    local triple_under
    triple_under="$(printf '%s' "${triple}" | tr '-' '_')"
    local triple_upper
    triple_upper="$(to_upper "${triple_under}")"

    local rustflags="-C target-feature=+crt-static -C relocation-model=static"
    if [[ "${NO_STRIP}" -eq 0 ]]; then
        rustflags="${rustflags} -C strip=symbols"
    fi
    if [[ -n "${RUSTFLAGS:-}" ]]; then
        rustflags="${RUSTFLAGS} ${rustflags}"
    fi

    local cc_bin=""
    local ar_bin=""
    local cflags=""
    local linker=""

    if cc_bin="$(musl_gcc_for_arch "${arch}" 2>/dev/null)"; then
        linker="${cc_bin}"
        rustflags="${rustflags} -C link-arg=-no-pie"
        if command -v "${triple%-unknown-*}-ar" >/dev/null 2>&1; then
            ar_bin="$(command -v "${triple%-unknown-*}-ar")"
        elif command -v ar >/dev/null 2>&1; then
            ar_bin="$(command -v ar)"
        fi
        log_info "Native musl-gcc build: ${pkg} -> ${triple} (CC=${cc_bin})"
    else
        cc_bin="$(find_llvm_clang)" || die "Homebrew/system LLVM clang not found"
        ar_bin="$(find_llvm_ar)" || die "LLVM llvm-ar not found"
        find_rust_lld >/dev/null 2>&1 || die "rust-lld not found in active Rust toolchain"
        linker="rust-lld"
        # ring supports headerless cross-compilation via RING_CORE_NOSTDLIBINC=1 + -ffreestanding.
        cflags="--target=${triple} -ffreestanding -DRING_CORE_NOSTDLIBINC=1"
        log_info "Native LLVM/rust-lld musl build: ${pkg} -> ${triple} (CC=${cc_bin}, LINKER=${linker})"
    fi

    (
        cd "${PORTGATE_REPO_ROOT}"
        export "CC_${triple_under}=${cc_bin}"
        if [[ -n "${ar_bin}" ]]; then
            export "AR_${triple_under}=${ar_bin}"
        fi
        if [[ -n "${cflags}" ]]; then
            export "CFLAGS_${triple_under}=${cflags}"
        fi
        export "CARGO_TARGET_${triple_upper}_LINKER=${linker}"
        export RUSTFLAGS="${rustflags}"

        cargo build --locked --release -p "${pkg}" --target "${triple}"
    )

    local built_path="${PORTGATE_REPO_ROOT}/target/${triple}/release/${bin_name}"
    [[ -f "${built_path}" ]] || die "Cargo build succeeded but binary missing at ${built_path}"
    cp "${built_path}" "${out_path}"
    verify_linux_elf_binary "${out_path}" "${arch}"
}

build_one_docker() {
    local pkg="$1"
    local bin_name="$2"
    local arch="$3"
    local out_path="$4"
    local triple
    triple="$(rust_triple_for_arch "${arch}")"

    local rustflags="-C target-feature=+crt-static -C relocation-model=static"
    if [[ "${NO_STRIP}" -eq 0 ]]; then
        rustflags="${rustflags} -C strip=symbols"
    fi

    local target_dir_rel="target/docker-musl-${arch}"
    local cargo_home_host="${CARGO_HOME:-${HOME}/.cargo}"
    mkdir -p "${cargo_home_host}/registry" "${cargo_home_host}/git"
    log_info "Docker musl build: ${pkg} -> ${triple} (platform=linux/${arch}, image=${DOCKER_IMAGE})"

    docker run --rm \
        --platform "linux/${arch}" \
        -v "${PORTGATE_REPO_ROOT}:/work" \
        -v "${cargo_home_host}/registry:/usr/local/cargo/registry" \
        -v "${cargo_home_host}/git:/usr/local/cargo/git" \
        -w /work \
        -e "CARGO_TARGET_DIR=/work/${target_dir_rel}" \
        -e "RUSTFLAGS=${rustflags}" \
        "${DOCKER_IMAGE}" \
        sh -eu -c "
            if command -v apk >/dev/null 2>&1; then
                apk add --no-cache musl-dev gcc >/dev/null
            fi
            rustup target add '${triple}' >/dev/null 2>&1 || true
            cargo build --locked --release -p '${pkg}' --target '${triple}'
        "

    local built_path="${PORTGATE_REPO_ROOT}/${target_dir_rel}/${triple}/release/${bin_name}"
    [[ -f "${built_path}" ]] || die "Docker build succeeded but binary missing at ${built_path}"
    cp "${built_path}" "${out_path}"
    verify_linux_elf_binary "${out_path}" "${arch}"
}

build_target_arch() {
    local arch="$1"

    if [[ "${SERVER_ONLY}" -eq 0 ]]; then
        local cli_backend
        cli_backend="$(select_backend cli "${arch}")"
        local cli_out="${OUT_DIR}/portgate-${VERSION}-linux-${arch}"
        if [[ "${cli_backend}" == "native" ]]; then
            build_one_native "portgate-client-cli" "portgate" "${arch}" "${cli_out}"
        else
            build_one_docker "portgate-client-cli" "portgate" "${arch}" "${cli_out}"
        fi
    fi

    if [[ "${WITH_SERVER}" -eq 1 ]]; then
        [[ -f "${PORTGATE_REPO_ROOT}/web/dist/index.html" ]] || die "web/dist/index.html is required to embed Web UI into portgate-server. Run packaging/scripts/build-web.sh first."
        local srv_backend
        srv_backend="$(select_backend server "${arch}")"
        local srv_out="${OUT_DIR}/portgate-server-${VERSION}-linux-${arch}"
        if [[ "${srv_backend}" == "native" ]]; then
            build_one_native "portgate-server" "portgate-server" "${arch}" "${srv_out}"
        else
            build_one_docker "portgate-server" "portgate-server" "${arch}" "${srv_out}"
        fi
    fi
}

log_info "PortGate Linux static musl build (version=${VERSION}, targets=${TARGET_SEL}, backend=${BACKEND})"
log_info "Output directory: ${OUT_DIR}"

case "${TARGET_SEL}" in
    amd64)
        build_target_arch "amd64"
        ;;
    arm64)
        build_target_arch "arm64"
        ;;
    all)
        build_target_arch "amd64"
        build_target_arch "arm64"
        ;;
esac

log_ok "Linux build complete in ${OUT_DIR}"
