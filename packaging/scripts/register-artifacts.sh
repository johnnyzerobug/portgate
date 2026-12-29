#!/usr/bin/env bash
# Automatically log into a running portgate-server (Admin Cookie + X-CSRF-Token + X-Requested-With),
# upload every presigned client artifact listed in manifest.json via POST /api/v1/system/artifacts,
# and verify byte-for-byte SHA-256 and file_size parity against server responses.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

SERVER_URL="${PORTGATE_SERVER_URL:-}"
MANIFEST_PATH=""
ADMIN_USER="${PORTGATE_ADMIN_USER:-admin}"
ADMIN_PASS="${PORTGATE_ADMIN_PASSWORD:-}"
INSECURE=0
CACERT=""
VERIFY_MANIFEST=1

usage() {
    cat <<'EOF'
Usage: register-artifacts.sh [OPTIONS]

Authenticate as a PortGate administrator and register all presigned client artifacts
from manifest.json into a running portgate-server.

Options:
  --server-url <url>     Server base URL, e.g. https://127.0.0.1:443 (env: PORTGATE_SERVER_URL)
  --manifest <path>      Path to manifest.json (default: packaging/dist/<version>/manifest.json)
  --username <user>      Admin username (env: PORTGATE_ADMIN_USER, default: admin)
  --password <pass>      Admin password (env: PORTGATE_ADMIN_PASSWORD)
  --insecure, -k         Skip TLS certificate verification (for self-signed local servers)
  --cacert <path>        CA certificate PEM file for TLS verification
  --no-verify-manifest   Skip local SHA-256 manifest verification before uploading
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server-url)
            [[ $# -ge 2 ]] || die "--server-url requires a URL"
            SERVER_URL="$2"
            shift 2
            ;;
        --manifest)
            [[ $# -ge 2 ]] || die "--manifest requires a file path"
            MANIFEST_PATH="$2"
            shift 2
            ;;
        --username)
            [[ $# -ge 2 ]] || die "--username requires a username"
            ADMIN_USER="$2"
            shift 2
            ;;
        --password)
            [[ $# -ge 2 ]] || die "--password requires a password"
            ADMIN_PASS="$2"
            shift 2
            ;;
        --insecure|-k)
            INSECURE=1
            shift
            ;;
        --cacert)
            [[ $# -ge 2 ]] || die "--cacert requires a PEM file path"
            CACERT="$2"
            shift 2
            ;;
        --no-verify-manifest)
            VERIFY_MANIFEST=0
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

[[ -n "${SERVER_URL}" ]] || die "Missing --server-url (or PORTGATE_SERVER_URL)"
[[ -n "${ADMIN_PASS}" ]] || die "Missing --password (or PORTGATE_ADMIN_PASSWORD)"

SERVER_URL="${SERVER_URL%/}"

if [[ -z "${MANIFEST_PATH}" ]]; then
    VERSION="$(portgate_version)"
    MANIFEST_PATH="$(default_dist_dir "${VERSION}")/manifest.json"
fi
[[ -f "${MANIFEST_PATH}" ]] || die "manifest.json not found at ${MANIFEST_PATH}"

DIST_DIR="$(cd "$(dirname "${MANIFEST_PATH}")" && pwd)"

if [[ "${VERIFY_MANIFEST}" -eq 1 ]]; then
    log_info "Verifying local manifest integrity before upload"
    "${SCRIPT_DIR}/generate-manifest.sh" --verify --dir "${DIST_DIR}"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/portgate-register.XXXXXX")"
COOKIE_JAR="${WORK_DIR}/cookies.txt"
touch "${COOKIE_JAR}"
chmod 0600 "${COOKIE_JAR}"

CURL_TLS_ARGS=()
if [[ "${INSECURE}" -eq 1 ]]; then
    CURL_TLS_ARGS+=("-k")
fi
if [[ -n "${CACERT}" ]]; then
    CURL_TLS_ARGS+=("--cacert" "${CACERT}")
fi

CSRF_TOKEN=""

curl_req() {
    if [[ ${#CURL_TLS_ARGS[@]} -gt 0 ]]; then
        curl -sS "${CURL_TLS_ARGS[@]}" "$@"
    else
        curl -sS "$@"
    fi
}

cleanup() {
    if [[ -n "${CSRF_TOKEN:-}" && -f "${COOKIE_JAR:-}" ]]; then
        curl_req -X POST \
            -b "${COOKIE_JAR}" \
            -H "X-CSRF-Token: ${CSRF_TOKEN}" \
            -H "X-Requested-With: PortGate-Register" \
            "${SERVER_URL}/api/v1/auth/logout" >/dev/null 2>&1 || true
    fi
    if [[ -n "${WORK_DIR:-}" && -d "${WORK_DIR}" ]]; then
        rm -rf "${WORK_DIR}"
    fi
}
trap cleanup EXIT

# 1. Authenticate administrator via POST /api/v1/auth/login
log_info "Authenticating admin '${ADMIN_USER}' against ${SERVER_URL}"

LOGIN_PAYLOAD="$(python3 - "${ADMIN_USER}" "${ADMIN_PASS}" <<'PY'
import json, sys
print(json.dumps({"username": sys.argv[1], "password": sys.argv[2]}))
PY
)"

LOGIN_BODY="${WORK_DIR}/login-resp.json"
LOGIN_HTTP="$(curl_req \
    -o "${LOGIN_BODY}" \
    -w '%{http_code}' \
    -c "${COOKIE_JAR}" \
    -X POST \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: PortGate-Register" \
    --data "${LOGIN_PAYLOAD}" \
    "${SERVER_URL}/api/v1/auth/login")"

if [[ "${LOGIN_HTTP}" != "200" ]]; then
    log_error "Admin login failed (HTTP ${LOGIN_HTTP}): $(cat "${LOGIN_BODY}")"
    exit 1
fi

CSRF_TOKEN="$(python3 - "${LOGIN_BODY}" <<'PY'
import json, sys
body = json.loads(open(sys.argv[1], encoding="utf-8").read())
tok = body.get("data", {}).get("csrf_token", "")
if not tok:
    sys.exit(1)
print(tok)
PY
)" || die "Login succeeded but response did not include data.csrf_token"

grep -q "pg_admin_session" "${COOKIE_JAR}" || die "Login succeeded but Set-Cookie did not persist pg_admin_session"
log_ok "Admin authenticated (session cookie + CSRF token acquired)"

# 2. Enumerate client artifacts from manifest.json
ARTIFACT_LIST_FILE="${WORK_DIR}/artifacts.tsv"
MANIFEST_VERSION="$(python3 - "${MANIFEST_PATH}" "${ARTIFACT_LIST_FILE}" <<'PY'
import json, sys
manifest = json.loads(open(sys.argv[1], encoding="utf-8").read())
version = manifest.get("version", "")
if not version:
    print("manifest.json missing version", file=sys.stderr)
    sys.exit(1)

rows = []
for art in manifest.get("artifacts", []):
    role = art.get("role", "client")
    if role != "client":
        continue
    rows.append("\t".join([
        str(art["platform"]),
        str(art["arch"]),
        str(art["filename"]),
        str(art["relative_path"]),
        str(art["file_size"]),
        str(art["sha256"]),
    ]))

if not rows:
    print("manifest.json contains no client artifacts to register", file=sys.stderr)
    sys.exit(1)

with open(sys.argv[2], "w", encoding="utf-8") as f:
    for r in rows:
        f.write(r + "\n")

print(version)
PY
)"

UPLOAD_COUNT=0
while IFS=$'\t' read -r platform arch filename rel_path exp_size exp_sha; do
    artifact_file="${DIST_DIR}/${rel_path}"
    [[ -f "${artifact_file}" ]] || die "Artifact file missing: ${artifact_file}"

    log_info "Uploading client artifact: platform=${platform} arch=${arch} version=${MANIFEST_VERSION} file=${filename} (${exp_size} bytes)"

    RESP_FILE="${WORK_DIR}/upload-${platform}-${arch}.json"
    HTTP_CODE="$(curl_req \
        -o "${RESP_FILE}" \
        -w '%{http_code}' \
        -b "${COOKIE_JAR}" \
        -X POST \
        -H "X-CSRF-Token: ${CSRF_TOKEN}" \
        -H "X-Requested-With: PortGate-Register" \
        -F "platform=${platform}" \
        -F "arch=${arch}" \
        -F "version=${MANIFEST_VERSION}" \
        -F "file=@${artifact_file};filename=${filename}" \
        "${SERVER_URL}/api/v1/system/artifacts")"

    if [[ "${HTTP_CODE}" != "200" ]]; then
        log_error "Artifact upload failed for ${platform}/${arch} (HTTP ${HTTP_CODE}): $(cat "${RESP_FILE}")"
        exit 1
    fi

    python3 - "${RESP_FILE}" "${platform}" "${arch}" "${MANIFEST_VERSION}" "${exp_size}" "${exp_sha}" <<'PY'
import json, sys

resp = json.loads(open(sys.argv[1], encoding="utf-8").read())
data = resp.get("data") or {}
exp_platform, exp_arch, exp_ver, exp_size_s, exp_sha = sys.argv[2:7]
exp_size = int(exp_size_s)

checks = [
    ("platform", data.get("platform"), exp_platform),
    ("arch", data.get("arch"), exp_arch),
    ("version", data.get("version"), exp_ver),
    ("file_size", data.get("file_size"), exp_size),
    ("sha256", data.get("sha256"), exp_sha),
    ("is_active", data.get("is_active"), True),
]
for name, actual, expected in checks:
    if actual != expected:
        print(
            f"[ERR]  Server artifact response mismatch on '{name}': "
            f"expected={expected!r}, actual={actual!r}",
            file=sys.stderr,
        )
        sys.exit(1)
PY

    log_ok "Registered & verified ${platform}/${arch}: sha256=${exp_sha} (${exp_size} bytes)"
    UPLOAD_COUNT=$((UPLOAD_COUNT + 1))
done < "${ARTIFACT_LIST_FILE}"

# 3. Cross-check active artifact listing via GET /api/v1/system/artifacts
LIST_FILE="${WORK_DIR}/list-artifacts.json"
LIST_HTTP="$(curl_req \
    -o "${LIST_FILE}" \
    -w '%{http_code}' \
    -b "${COOKIE_JAR}" \
    "${SERVER_URL}/api/v1/system/artifacts")"

[[ "${LIST_HTTP}" == "200" ]] || die "GET /api/v1/system/artifacts failed (HTTP ${LIST_HTTP}): $(cat "${LIST_FILE}")"

python3 - "${LIST_FILE}" "${ARTIFACT_LIST_FILE}" "${MANIFEST_VERSION}" <<'PY'
import json, sys

resp = json.loads(open(sys.argv[1], encoding="utf-8").read())
items = resp.get("data") or []
exp_ver = sys.argv[3]

active = {
    (item["platform"], item["arch"]): item
    for item in items
    if item.get("is_active") is True
}

with open(sys.argv[2], encoding="utf-8") as f:
    for line in f:
        platform, arch, filename, _rel, exp_size_s, exp_sha = line.rstrip("\n").split("\t")
        key = (platform, arch)
        if key not in active:
            print(f"[ERR]  Active artifact missing from GET /api/v1/system/artifacts: {platform}/{arch}", file=sys.stderr)
            sys.exit(1)
        got = active[key]
        if got["sha256"] != exp_sha or got["file_size"] != int(exp_size_s) or got["version"] != exp_ver:
            print(
                f"[ERR]  Active listing mismatch for {platform}/{arch}: "
                f"expected=({exp_ver}, {exp_size_s}, {exp_sha}), "
                f"got=({got['version']}, {got['file_size']}, {got['sha256']})",
                file=sys.stderr,
            )
            sys.exit(1)
PY

log_ok "All ${UPLOAD_COUNT} client artifacts registered and confirmed active on ${SERVER_URL}"
