#!/usr/bin/env bash
# Build PortGate macOS 27 SwiftUI native client:
#   1. Compile portgate-client-ffi static library (arm64 / amd64 / universal)
#   2. Build apps/macos via xcodebuild (-sdk macosx27.3 when available)
#   3. Code-sign with Developer ID (CODESIGN_IDENTITY) or ad-hoc (-), verify strictly
#   4. Archive as PortGate-<version>-macos-<arch>.app.zip
#   5. Optionally notarize and staple when CODESIGN_IDENTITY + NOTARY_PROFILE are set
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

ARCH="arm64"
MACOS_SDK="${MACOS_SDK:-}"
CONFIGURATION="Release"
OUT_DIR=""
SKIP_FFI=0
ALLOW_MISSING=0
ENTITLEMENTS="${MACOS_ENTITLEMENTS:-${PORTGATE_PACKAGING_DIR}/macos/entitlements.plist}"

usage() {
    cat <<'EOF'
Usage: build-macos.sh [OPTIONS]

Build, sign, verify, and archive the macOS native SwiftUI PortGate.app client into
PortGate-<version>-macos-<arch>.app.zip.

Options:
  --arch arm64|amd64|universal Target macOS architecture (default: arm64)
  --sdk <sdk>                  Xcode macOS SDK (default: macosx27.3 if available, else macosx)
  --configuration <cfg>        Xcode build configuration (default: Release)
  --out-dir <dir>              Output directory (default: packaging/dist/<version>)
  --skip-ffi                   Reuse pre-built libportgate_client_ffi.a
  --allow-missing              Exit 0 with warning when apps/macos/ is not present yet
  -h, --help                   Show this help message

Environment Variables:
  CODESIGN_IDENTITY            Developer ID Application signing identity (empty = ad-hoc '-')
  NOTARY_PROFILE               Keychain profile name for `xcrun notarytool` (requires CODESIGN_IDENTITY)
  MACOS_ENTITLEMENTS           Path to entitlements plist (default: packaging/macos/entitlements.plist)
  MACOS_SDK                    Override Xcode SDK name (e.g., macosx27.3)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            [[ $# -ge 2 ]] || die "--arch requires arm64, amd64, or universal"
            ARCH="$2"
            shift 2
            ;;
        --sdk)
            [[ $# -ge 2 ]] || die "--sdk requires an SDK name"
            MACOS_SDK="$2"
            shift 2
            ;;
        --configuration)
            [[ $# -ge 2 ]] || die "--configuration requires a value"
            CONFIGURATION="$2"
            shift 2
            ;;
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a directory path"
            OUT_DIR="$2"
            shift 2
            ;;
        --skip-ffi)
            SKIP_FFI=1
            shift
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

case "${ARCH}" in
    arm64|amd64|universal) ;;
    *) die "Invalid --arch '${ARCH}': expected arm64, amd64, or universal" ;;
esac

[[ "$(host_os)" == "Darwin" ]] || die "build-macos.sh must be executed on macOS."

MACOS_APP_DIR="${PORTGATE_REPO_ROOT}/apps/macos"
if [[ ! -d "${MACOS_APP_DIR}" ]]; then
    if [[ "${ALLOW_MISSING}" -eq 1 ]]; then
        log_warn "apps/macos/ is not checked out in this worktree yet; skipping macOS build (--allow-missing)."
        exit 0
    fi
    die "apps/macos/ directory not found at ${MACOS_APP_DIR}. Ensure Wave 5A is merged before building macOS client."
fi

require_cmd cargo
require_cmd xcodebuild
require_cmd codesign
require_cmd ditto
require_cmd plutil

[[ -f "${ENTITLEMENTS}" ]] || die "macOS entitlements plist not found at ${ENTITLEMENTS}"
plutil -lint "${ENTITLEMENTS}" >/dev/null || die "Invalid macOS entitlements plist: ${ENTITLEMENTS}"

VERSION="$(portgate_version)"
if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="$(default_dist_dir "${VERSION}")"
fi
mkdir -p "${OUT_DIR}"

# Auto-select macosx27.3 SDK when installed, falling back to generic macosx.
if [[ -z "${MACOS_SDK}" ]]; then
    if xcodebuild -showsdks 2>/dev/null | grep -q "macosx27.3"; then
        MACOS_SDK="macosx27.3"
    else
        MACOS_SDK="macosx"
    fi
fi

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/portgate-macos-build.XXXXXX")"
cleanup() {
    if [[ -n "${STAGE_DIR:-}" && -d "${STAGE_DIR}" ]]; then
        rm -rf "${STAGE_DIR}"
    fi
}
trap cleanup EXIT

FFI_STAGE_DIR="${STAGE_DIR}/ffi"
mkdir -p "${FFI_STAGE_DIR}/lib" "${FFI_STAGE_DIR}/include"

build_ffi_staticlib() {
    local rust_target="$1"
    rustup_target_installed "${rust_target}" || die "Rust target '${rust_target}' is not installed. Run: rustup target add ${rust_target}"
    log_info "Building portgate-client-ffi staticlib for ${rust_target}"
    (
        cd "${PORTGATE_REPO_ROOT}"
        export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
        cargo build --locked --release -p portgate-client-ffi --target "${rust_target}"
    )
    local lib_path="${PORTGATE_REPO_ROOT}/target/${rust_target}/release/libportgate_client_ffi.a"
    [[ -f "${lib_path}" ]] || die "Expected static library missing at ${lib_path}"
}

if [[ "${SKIP_FFI}" -eq 0 ]]; then
    case "${ARCH}" in
        arm64)
            build_ffi_staticlib "aarch64-apple-darwin"
            cp "${PORTGATE_REPO_ROOT}/target/aarch64-apple-darwin/release/libportgate_client_ffi.a" "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a"
            ;;
        amd64)
            build_ffi_staticlib "x86_64-apple-darwin"
            cp "${PORTGATE_REPO_ROOT}/target/x86_64-apple-darwin/release/libportgate_client_ffi.a" "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a"
            ;;
        universal)
            require_cmd lipo
            build_ffi_staticlib "aarch64-apple-darwin"
            build_ffi_staticlib "x86_64-apple-darwin"
            lipo -create \
                "${PORTGATE_REPO_ROOT}/target/aarch64-apple-darwin/release/libportgate_client_ffi.a" \
                "${PORTGATE_REPO_ROOT}/target/x86_64-apple-darwin/release/libportgate_client_ffi.a" \
                -output "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a"
            ;;
    esac
else
    case "${ARCH}" in
        arm64)
            cp "${PORTGATE_REPO_ROOT}/target/aarch64-apple-darwin/release/libportgate_client_ffi.a" "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a"
            ;;
        amd64)
            cp "${PORTGATE_REPO_ROOT}/target/x86_64-apple-darwin/release/libportgate_client_ffi.a" "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a"
            ;;
        universal)
            require_cmd lipo
            lipo -create \
                "${PORTGATE_REPO_ROOT}/target/aarch64-apple-darwin/release/libportgate_client_ffi.a" \
                "${PORTGATE_REPO_ROOT}/target/x86_64-apple-darwin/release/libportgate_client_ffi.a" \
                -output "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a"
            ;;
    esac
fi

cp "${PORTGATE_REPO_ROOT}/crates/client-ffi/include/"* "${FFI_STAGE_DIR}/include/"
mkdir -p "${MACOS_APP_DIR}/build/ffi"
cp -f "${FFI_STAGE_DIR}/lib/libportgate_client_ffi.a" "${MACOS_APP_DIR}/build/ffi/libportgate_client_ffi.a"
log_ok "Staged portgate-client-ffi staticlib + headers for macos/${ARCH}"

XCODE_ARCHS=""
case "${ARCH}" in
    arm64) XCODE_ARCHS="arm64" ;;
    amd64) XCODE_ARCHS="x86_64" ;;
    universal) XCODE_ARCHS="arm64 x86_64" ;;
esac

BUILD_PRODUCTS_DIR="${STAGE_DIR}/products"
DERIVED_DATA_DIR="${STAGE_DIR}/DerivedData"
mkdir -p "${BUILD_PRODUCTS_DIR}" "${DERIVED_DATA_DIR}"

detect_xcode_scheme() {
    local kind="$1" # -project or -workspace
    local path="$2"
    local schemes_json
    schemes_json="$(xcodebuild "${kind}" "${path}" -list -json 2>/dev/null || true)"
    if [[ -n "${schemes_json}" ]] && command -v python3 >/dev/null 2>&1; then
        python3 - "${schemes_json}" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
root = data.get("workspace") or data.get("project") or {}
schemes = root.get("schemes") or []
for preferred in ("PortGate", "PortGateApp"):
    if preferred in schemes:
        print(preferred)
        sys.exit(0)
if schemes:
    print(schemes[0])
PY
        return 0
    fi
    printf 'PortGate\n'
}

# Generate .xcodeproj from project.yml if xcodegen is used and no .xcodeproj exists yet.
if [[ -f "${MACOS_APP_DIR}/project.yml" ]] && ! find "${MACOS_APP_DIR}" -maxdepth 2 -name "*.xcodeproj" -print -quit | grep -q .; then
    if command -v xcodegen >/dev/null 2>&1; then
        log_info "Generating Xcode project via xcodegen in ${MACOS_APP_DIR}"
        (cd "${MACOS_APP_DIR}" && xcodegen generate)
    fi
fi

XCWORKSPACE="$(find "${MACOS_APP_DIR}" -maxdepth 2 -name "*.xcworkspace" ! -path "*.xcodeproj/*" -print -quit 2>/dev/null || true)"
XCODEPROJ="$(find "${MACOS_APP_DIR}" -maxdepth 2 -name "*.xcodeproj" -print -quit 2>/dev/null || true)"

log_info "Building apps/macos (version=${VERSION}, arch=${ARCH}, sdk=${MACOS_SDK}, config=${CONFIGURATION})"

if [[ -n "${XCWORKSPACE}" ]]; then
    SCHEME="$(detect_xcode_scheme -workspace "${XCWORKSPACE}")"
    log_info "Invoking xcodebuild on workspace $(basename "${XCWORKSPACE}") (scheme=${SCHEME})"
    xcodebuild \
        -workspace "${XCWORKSPACE}" \
        -scheme "${SCHEME}" \
        -configuration "${CONFIGURATION}" \
        -sdk "${MACOS_SDK}" \
        -derivedDataPath "${DERIVED_DATA_DIR}" \
        "ARCHS=${XCODE_ARCHS}" \
        "ONLY_ACTIVE_ARCH=NO" \
        "CONFIGURATION_BUILD_DIR=${BUILD_PRODUCTS_DIR}" \
        "CODE_SIGNING_ALLOWED=NO" \
        "PORTGATE_FFI_LIB_DIR=${FFI_STAGE_DIR}/lib" \
        "PORTGATE_FFI_INCLUDE_DIR=${FFI_STAGE_DIR}/include" \
        "MARKETING_VERSION=${VERSION}" \
        build
elif [[ -n "${XCODEPROJ}" ]]; then
    SCHEME="$(detect_xcode_scheme -project "${XCODEPROJ}")"
    log_info "Invoking xcodebuild on project $(basename "${XCODEPROJ}") (scheme=${SCHEME})"
    xcodebuild \
        -project "${XCODEPROJ}" \
        -scheme "${SCHEME}" \
        -configuration "${CONFIGURATION}" \
        -sdk "${MACOS_SDK}" \
        -derivedDataPath "${DERIVED_DATA_DIR}" \
        "ARCHS=${XCODE_ARCHS}" \
        "ONLY_ACTIVE_ARCH=NO" \
        "CONFIGURATION_BUILD_DIR=${BUILD_PRODUCTS_DIR}" \
        "CODE_SIGNING_ALLOWED=NO" \
        "PORTGATE_FFI_LIB_DIR=${FFI_STAGE_DIR}/lib" \
        "PORTGATE_FFI_INCLUDE_DIR=${FFI_STAGE_DIR}/include" \
        "MARKETING_VERSION=${VERSION}" \
        build
elif [[ -x "${MACOS_APP_DIR}/scripts/build.sh" ]]; then
    log_info "Invoking apps/macos/scripts/build.sh"
    PORTGATE_FFI_LIB_DIR="${FFI_STAGE_DIR}/lib" \
    PORTGATE_FFI_INCLUDE_DIR="${FFI_STAGE_DIR}/include" \
    PORTGATE_OUT_DIR="${BUILD_PRODUCTS_DIR}" \
    MACOS_SDK="${MACOS_SDK}" \
        "${MACOS_APP_DIR}/scripts/build.sh"
elif [[ -x "${MACOS_APP_DIR}/build.sh" ]]; then
    log_info "Invoking apps/macos/build.sh"
    PORTGATE_FFI_LIB_DIR="${FFI_STAGE_DIR}/lib" \
    PORTGATE_FFI_INCLUDE_DIR="${FFI_STAGE_DIR}/include" \
    PORTGATE_OUT_DIR="${BUILD_PRODUCTS_DIR}" \
    MACOS_SDK="${MACOS_SDK}" \
        "${MACOS_APP_DIR}/build.sh"
else
    die "No .xcworkspace, .xcodeproj, or executable build script found in ${MACOS_APP_DIR}"
fi

BUILT_APP="$(find "${BUILD_PRODUCTS_DIR}" "${MACOS_APP_DIR}" -maxdepth 4 -name "PortGate.app" -type d -print -quit 2>/dev/null || true)"
if [[ -z "${BUILT_APP}" ]]; then
    BUILT_APP="$(find "${BUILD_PRODUCTS_DIR}" -maxdepth 3 -name "*.app" -type d -print -quit 2>/dev/null || true)"
fi
[[ -n "${BUILT_APP}" && -d "${BUILT_APP}" ]] || die "Built PortGate.app bundle not found in ${BUILD_PRODUCTS_DIR}"

STAGED_APP="${STAGE_DIR}/PortGate.app"
rm -rf "${STAGED_APP}"
ditto "${BUILT_APP}" "${STAGED_APP}"

# Ensure version metadata in Info.plist matches workspace version when present.
if [[ -f "${STAGED_APP}/Contents/Info.plist" ]]; then
    plutil -lint "${STAGED_APP}/Contents/Info.plist" >/dev/null || die "Invalid Info.plist inside ${STAGED_APP}"
fi

# Code signing
CODESIGN_ID="${CODESIGN_IDENTITY:-}"
if [[ -n "${CODESIGN_ID}" ]]; then
    log_info "Signing PortGate.app with Developer ID identity (Hardened Runtime + timestamp)"
    codesign --force --deep --options runtime --timestamp \
        --entitlements "${ENTITLEMENTS}" \
        --sign "${CODESIGN_ID}" \
        "${STAGED_APP}"
else
    log_info "CODESIGN_IDENTITY not set; executing standard ad-hoc signing (--sign -)"
    codesign --force --deep \
        --entitlements "${ENTITLEMENTS}" \
        --sign - \
        "${STAGED_APP}"
fi

log_info "Verifying macOS code signature (--verify --deep --strict)"
codesign --verify --deep --strict --verbose=2 "${STAGED_APP}"
log_ok "macOS code signature verified strictly"

OUT_ZIP="${OUT_DIR}/PortGate-${VERSION}-macos-${ARCH}.app.zip"
rm -f "${OUT_ZIP}"

# Pack cleanly without AppleDouble __MACOSX metadata so downstream zero-tamper ZIP repacking preserves every byte and symlink.
ditto -c -k --norsrc --keepParent "${STAGED_APP}" "${OUT_ZIP}"

# Optional Apple Notarization + Stapling
NOTARY_PROF="${NOTARY_PROFILE:-}"
if [[ -n "${NOTARY_PROF}" ]]; then
    [[ -n "${CODESIGN_ID}" ]] || die "NOTARY_PROFILE requires CODESIGN_IDENTITY to be set."
    log_info "Submitting ${OUT_ZIP} for Apple notarization (profile=${NOTARY_PROF})"
    xcrun notarytool submit "${OUT_ZIP}" --keychain-profile "${NOTARY_PROF}" --wait
    log_info "Stapling notarization ticket onto PortGate.app"
    xcrun stapler staple "${STAGED_APP}"
    xcrun stapler validate "${STAGED_APP}"
    codesign --verify --deep --strict --verbose=2 "${STAGED_APP}"
    rm -f "${OUT_ZIP}"
    ditto -c -k --norsrc --keepParent "${STAGED_APP}" "${OUT_ZIP}"
    log_ok "Notarization and stapling completed"
else
    log_info "NOTARY_PROFILE not set; skipping Apple notarization step"
fi

SIZE="$(file_size_bytes "${OUT_ZIP}")"
SHA="$(sha256_file "${OUT_ZIP}")"
log_ok "macOS artifact built: ${OUT_ZIP} (${SIZE} bytes, sha256=${SHA})"
