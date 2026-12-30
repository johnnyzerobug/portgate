#!/usr/bin/env bash
# Atomically deploy a verified static Linux portgate-server binary to a remote systemd host
# with SHA-256 verification, health probing, and automatic rollback on failure.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

BINARY_PATH=""
DEPLOY_HOST="${DEPLOY_HOST:-}"
DEPLOY_PORT="${DEPLOY_PORT:-22}"
DEPLOY_USER="${DEPLOY_USER:-root}"
SSH_KEY_PATH=""
KNOWN_HOSTS_PATH=""
SERVICE_NAME="portgate-server"
REMOTE_BIN="/usr/local/bin/portgate-server"
ENV_FILE="/etc/portgate/server.env"
HEALTH_URL=""
HEALTH_TIMEOUT=25

usage() {
    cat <<'EOF'
Usage: deploy-server.sh [OPTIONS]

Atomically deploy a static Linux portgate-server binary over SSH to a systemd server
with SHA-256 verification, /api/v1/auth/status health check, and automatic rollback.

Options:
  --binary <path>         Path to built Linux portgate-server binary (required)
  --host <host>           Target SSH host / IP (env: DEPLOY_HOST)
  --port <port>           Target SSH port (env: DEPLOY_PORT, default: 22)
  --user <user>           Target SSH user (env: DEPLOY_USER, default: root)
  --ssh-key <path>        Path to SSH private key file (optional)
  --known-hosts <path>    Path to SSH known_hosts file (optional)
  --service-name <name>   systemd unit name (default: portgate-server)
  --remote-bin <path>     Remote binary install path (default: /usr/local/bin/portgate-server)
  --env-file <path>       Remote server.env path used to auto-detect listen port (default: /etc/portgate/server.env)
  --health-url <url>      Override remote loopback health URL (default: auto from PORTGATE_LISTEN)
  --health-timeout <sec>  Max seconds to wait for healthy service (default: 25)
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            [[ $# -ge 2 ]] || die "--binary requires a file path"
            BINARY_PATH="$2"
            shift 2
            ;;
        --host)
            [[ $# -ge 2 ]] || die "--host requires a hostname or IP"
            DEPLOY_HOST="$2"
            shift 2
            ;;
        --port)
            [[ $# -ge 2 ]] || die "--port requires a port number"
            DEPLOY_PORT="$2"
            shift 2
            ;;
        --user)
            [[ $# -ge 2 ]] || die "--user requires a username"
            DEPLOY_USER="$2"
            shift 2
            ;;
        --ssh-key)
            [[ $# -ge 2 ]] || die "--ssh-key requires a file path"
            SSH_KEY_PATH="$2"
            shift 2
            ;;
        --known-hosts)
            [[ $# -ge 2 ]] || die "--known-hosts requires a file path"
            KNOWN_HOSTS_PATH="$2"
            shift 2
            ;;
        --service-name)
            [[ $# -ge 2 ]] || die "--service-name requires a value"
            SERVICE_NAME="$2"
            shift 2
            ;;
        --remote-bin)
            [[ $# -ge 2 ]] || die "--remote-bin requires a path"
            REMOTE_BIN="$2"
            shift 2
            ;;
        --env-file)
            [[ $# -ge 2 ]] || die "--env-file requires a path"
            ENV_FILE="$2"
            shift 2
            ;;
        --health-url)
            [[ $# -ge 2 ]] || die "--health-url requires a URL"
            HEALTH_URL="$2"
            shift 2
            ;;
        --health-timeout)
            [[ $# -ge 2 ]] || die "--health-timeout requires seconds"
            HEALTH_TIMEOUT="$2"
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

require_cmd ssh
require_cmd scp

[[ -n "${BINARY_PATH}" && -f "${BINARY_PATH}" ]] || die "Missing or nonexistent --binary: ${BINARY_PATH}"
[[ -n "${DEPLOY_HOST}" ]] || die "Missing --host (or DEPLOY_HOST)"

LOCAL_SHA="$(sha256_file "${BINARY_PATH}")"
LOCAL_SIZE="$(file_size_bytes "${BINARY_PATH}")"
log_info "Deploying $(basename "${BINARY_PATH}") (${LOCAL_SIZE} bytes, sha256=${LOCAL_SHA}) to ${DEPLOY_USER}@${DEPLOY_HOST}:${DEPLOY_PORT}"

SSH_OPTS=(
    -o BatchMode=yes
    -o ConnectTimeout=15
    -o ServerAliveInterval=10
    -o ServerAliveCountMax=3
)
if [[ -n "${SSH_KEY_PATH}" ]]; then
    SSH_OPTS+=(-i "${SSH_KEY_PATH}" -o IdentitiesOnly=yes)
fi
if [[ -n "${KNOWN_HOSTS_PATH}" ]]; then
    SSH_OPTS+=(-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=${KNOWN_HOSTS_PATH}")
else
    SSH_OPTS+=(-o StrictHostKeyChecking=accept-new)
fi

TARGET="${DEPLOY_USER}@${DEPLOY_HOST}"
REMOTE_STAGING="${REMOTE_BIN}.new.$$"

log_info "Uploading binary to ${REMOTE_STAGING}"
scp "${SSH_OPTS[@]}" -P "${DEPLOY_PORT}" "${BINARY_PATH}" "${TARGET}:${REMOTE_STAGING}"

log_info "Swapping binary atomically and verifying ${SERVICE_NAME}.service health"
ssh "${SSH_OPTS[@]}" -p "${DEPLOY_PORT}" "${TARGET}" bash -s -- \
    "${REMOTE_STAGING}" \
    "${REMOTE_BIN}" \
    "${LOCAL_SHA}" \
    "${SERVICE_NAME}" \
    "${ENV_FILE}" \
    "${HEALTH_URL}" \
    "${HEALTH_TIMEOUT}" <<'REMOTE_EOF'
set -euo pipefail

STAGING="$1"
DEST="$2"
EXPECTED_SHA="$3"
SERVICE_NAME="$4"
ENV_FILE="$5"
HEALTH_URL="$6"
HEALTH_TIMEOUT="$7"
BACKUP="${DEST}.bak"

cleanup_staging() {
    rm -f "${STAGING}"
}
trap cleanup_staging EXIT

ACTUAL_SHA="$(sha256sum "${STAGING}" | awk '{print tolower($1)}')"
if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
    echo "[ERR]  Remote SHA-256 mismatch: expected=${EXPECTED_SHA}, actual=${ACTUAL_SHA}" >&2
    exit 1
fi

chmod 0755 "${STAGING}"
chown root:root "${STAGING}" 2>/dev/null || true

NEW_VERSION="$("${STAGING}" --version)"
echo "[INFO] Verified staged binary: ${NEW_VERSION}"

if [[ -z "${HEALTH_URL}" ]]; then
    LISTEN_VAL=""
    if [[ -r "${ENV_FILE}" ]]; then
        LISTEN_VAL="$(awk -F= '/^[[:space:]]*PORTGATE_LISTEN[[:space:]]*=/{print $2; exit}' "${ENV_FILE}" | tr -d '[:space:]"'\''')"
    fi
    LISTEN_PORT="${LISTEN_VAL##*:}"
    if [[ -z "${LISTEN_PORT}" || ! "${LISTEN_PORT}" =~ ^[0-9]+$ ]]; then
        LISTEN_PORT="443"
    fi
    HEALTH_URL="https://127.0.0.1:${LISTEN_PORT}/api/v1/auth/status"
fi

HAS_BACKUP=0
if [[ -f "${DEST}" ]]; then
    cp -a "${DEST}" "${BACKUP}"
    HAS_BACKUP=1
fi

rollback() {
    echo "[ERR]  Deployment verification failed; inspecting recent service logs:" >&2
    journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2 || true
    if [[ "${HAS_BACKUP}" -eq 1 && -f "${BACKUP}" ]]; then
        echo "[WARN] Rolling back ${DEST} from ${BACKUP} and restarting ${SERVICE_NAME}" >&2
        mv -f "${BACKUP}" "${DEST}"
        systemctl restart "${SERVICE_NAME}" || true
    fi
    exit 1
}

mv -f "${STAGING}" "${DEST}"
trap - EXIT

if ! systemctl restart "${SERVICE_NAME}"; then
    rollback
fi

DEADLINE=$(( $(date +%s) + HEALTH_TIMEOUT ))
HEALTHY=0
while (( $(date +%s) <= DEADLINE )); do
    if systemctl is-active --quiet "${SERVICE_NAME}"; then
        BODY="$(curl -ksS --max-time 3 "${HEALTH_URL}" 2>/dev/null || true)"
        if printf '%s' "${BODY}" | grep -q '"initialized"'; then
            HEALTHY=1
            break
        fi
    fi
    sleep 1
done

if [[ "${HEALTHY}" -ne 1 ]]; then
    echo "[ERR]  Health check timed out after ${HEALTH_TIMEOUT}s at ${HEALTH_URL}" >&2
    rollback
fi

echo "[OK]   ${SERVICE_NAME} is active and healthy (${NEW_VERSION}) at ${HEALTH_URL}"
REMOTE_EOF

log_ok "Server deployment completed cleanly on ${DEPLOY_HOST}"
