#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

SDK="${MACOS_SDK:-macosx27.3}"
CONFIG="${BUILD_CONFIG:-Release}"
DERIVED_DATA="${MACOS_DIR}/build/DerivedData"
SIGN_IDENTITY="${CODE_SIGN_IDENTITY:--}"
DEVELOPMENT_TEAM_ARG="${DEVELOPMENT_TEAM:-}"

"${SCRIPT_DIR}/build_ffi.sh"

echo "==> Building PortGate.app (scheme=PortGate, sdk=${SDK}, config=${CONFIG})..."
XCODE_ARGS=(
    -project "${MACOS_DIR}/PortGate.xcodeproj"
    -scheme PortGate
    -sdk "${SDK}"
    -configuration "${CONFIG}"
    -derivedDataPath "${DERIVED_DATA}"
    "CODE_SIGN_IDENTITY=${SIGN_IDENTITY}"
)
if [[ -n "${DEVELOPMENT_TEAM_ARG}" ]]; then
    XCODE_ARGS+=("DEVELOPMENT_TEAM=${DEVELOPMENT_TEAM_ARG}")
fi

xcodebuild "${XCODE_ARGS[@]}" build

APP_SRC="${DERIVED_DATA}/Build/Products/${CONFIG}/PortGate.app"
APP_OUT="${MACOS_DIR}/build/${CONFIG}/PortGate.app"

if [[ ! -d "${APP_SRC}" ]]; then
    echo "ERROR: built PortGate.app not found at ${APP_SRC}" >&2
    exit 1
fi

mkdir -p "$(dirname "${APP_OUT}")"
rm -rf "${APP_OUT}"
ditto "${APP_SRC}" "${APP_OUT}"

echo "==> Signing PortGate.app (identity=${SIGN_IDENTITY})..."
SIGN_OPTS=(--force --deep --sign "${SIGN_IDENTITY}" --entitlements "${MACOS_DIR}/PortGate/PortGate.entitlements")
if [[ "${SIGN_IDENTITY}" != "-" ]]; then
    SIGN_OPTS+=(--options runtime --timestamp)
fi
codesign "${SIGN_OPTS[@]}" "${APP_OUT}"
codesign --verify --deep --strict "${APP_OUT}"

EXEC_BIN="${APP_OUT}/Contents/MacOS/PortGate"
echo "==> Verifying dynamic library links (must contain only Apple system frameworks/libs)..."
OTOOL_OUT="$(otool -L "${EXEC_BIN}")"
echo "${OTOOL_OUT}"

if echo "${OTOOL_OUT}" | grep -Eqi '(WebKit|Electron|Chromium|libssl|libcrypto|OpenSSL|homebrew|/opt/|/usr/local/)'; then
    echo "ERROR: forbidden third-party or WebView/OpenSSL dependency detected in PortGate binary!" >&2
    exit 1
fi

BUNDLE_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${APP_OUT}/Contents/Info.plist")"
APP_SIZE="$(du -sh "${APP_OUT}" | awk '{print $1}')"

echo "==> Built PortGate.app successfully"
echo "    App Path : ${APP_OUT}"
echo "    Version  : ${BUNDLE_VER}"
echo "    Size     : ${APP_SIZE}"
