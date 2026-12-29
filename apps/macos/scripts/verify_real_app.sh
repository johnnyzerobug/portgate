#!/usr/bin/env bash
set -euo pipefail

# Real-machine end-to-end verification of compiled `PortGate.app`:
# 1. Starts a real local `portgate-server` instance.
# 2. Initializes admin + provisions an auto-approval identity via REST API.
# 3. Places `portgate-bootstrap.json` directly beside a read-only copy of `PortGate.app`.
# 4. Starts a real local TCP echo service.
# 5. Invokes the compiled `PortGate.app/Contents/MacOS/PortGate --smoke-verify --verify-echo`
#    to confirm auto-import from sibling dir, real QUIC/TLS connection, public port echo,
#    and graceful disconnect releasing server ports.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/../.." && pwd)"

APP_PATH="${1:-${MACOS_DIR}/build/Release/PortGate.app}"
if [[ ! -x "${APP_PATH}/Contents/MacOS/PortGate" ]]; then
    echo "ERROR: PortGate.app not found at ${APP_PATH}; run scripts/build_app.sh first" >&2
    exit 1
fi

SERVER_BIN="${PORTGATE_SERVER_BIN:-}"
if [[ -z "${SERVER_BIN}" ]]; then
    for candidate in \
        "${REPO_ROOT}/target/debug/portgate-server" \
        "${REPO_ROOT}/target/release/portgate-server" \
        "${REPO_ROOT}/../../target/debug/portgate-server" \
        "${REPO_ROOT}/../../target/release/portgate-server"
    do
        if [[ -x "${candidate}" ]]; then
            SERVER_BIN="${candidate}"
            break
        fi
    done
fi
if [[ -z "${SERVER_BIN}" || ! -x "${SERVER_BIN}" ]]; then
    echo "==> Building portgate-server..."
    (cd "${REPO_ROOT}" && cargo build -p portgate-server --bin portgate-server)
    SERVER_BIN="${REPO_ROOT}/target/debug/portgate-server"
fi

WORK_DIR="$(mktemp -d -t portgate-macos-real-verify)"
SERVER_PID=""
ECHO_PID=""

cleanup() {
    if [[ -n "${ECHO_PID}" ]]; then kill "${ECHO_PID}" 2>/dev/null || true; wait "${ECHO_PID}" 2>/dev/null || true; fi
    if [[ -n "${SERVER_PID}" ]]; then kill "${SERVER_PID}" 2>/dev/null || true; wait "${SERVER_PID}" 2>/dev/null || true; fi
    chmod -R u+w "${WORK_DIR}" 2>/dev/null || true
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

SRV_DATA="${WORK_DIR}/server-data"
DIST_DIR="${WORK_DIR}/dist-readonly"
CFG_DIR="${WORK_DIR}/user-config"
mkdir -p "${SRV_DATA}" "${DIST_DIR}" "${CFG_DIR}"

echo "==> Starting real local portgate-server..."
SRV_LOG="${WORK_DIR}/server.log"
"${SERVER_BIN}" \
    --listen 127.0.0.1:0 \
    --plain-http-listen 127.0.0.1:0 \
    --public-host 127.0.0.1 \
    --enable-quic true \
    --log-level info \
    --data-dir "${SRV_DATA}" >"${SRV_LOG}" 2>&1 &
SERVER_PID=$!

HTTP_PORT=""
for _ in $(seq 1 100); do
    if grep -q "TLS Cert SHA-256 :" "${SRV_LOG}" 2>/dev/null; then
        HTTP_PORT="$(grep -Eo 'http://127\.0\.0\.1:[0-9]+' "${SRV_LOG}" | head -n1 | awk -F: '{print $3}')"
        if [[ -n "${HTTP_PORT}" ]]; then
            break
        fi
    fi
    sleep 0.15
done

if [[ -z "${HTTP_PORT}" ]]; then
    echo "ERROR: portgate-server did not become ready. Log:" >&2
    cat "${SRV_LOG}" >&2
    exit 1
fi
echo "    portgate-server ready (plain HTTP admin port=${HTTP_PORT})"

echo "==> Staging PortGate.app + sibling portgate-bootstrap.json + local TCP echo target..."
ditto "${APP_PATH}" "${DIST_DIR}/PortGate.app"

python3 - "${HTTP_PORT}" "${DIST_DIR}/portgate-bootstrap.json" "${WORK_DIR}/auth.json" <<'PY'
import json, sys, urllib.request

http_port = int(sys.argv[1])
bootstrap_out = sys.argv[2]
auth_out = sys.argv[3]
base = f"http://127.0.0.1:{http_port}"

def req(method, path, data=None, headers=None):
    headers = dict(headers or {})
    body = data if isinstance(data, (bytes, bytearray)) else (json.dumps(data).encode() if data is not None else None)
    if data is not None and not isinstance(data, (bytes, bytearray)):
        headers.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(base + path, data=body, headers=headers, method=method)
    with urllib.request.urlopen(r, timeout=10) as resp:
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status, hdrs, resp.read()

_, h1, b1 = req("POST", "/api/v1/auth/setup", {"username": "realadmin", "password": "PortGateRealPassword123!"})
cookie = h1.get("set-cookie", "").split(";")[0]
csrf = json.loads(b1)["data"]["csrf_token"]
auth = {"Cookie": cookie, "X-Requested-With": "RealVerify", "X-CSRF-Token": csrf}

boundary = "----PortGateRealBoundary123"
mp = (
    f"--{boundary}\r\nContent-Disposition: form-data; name=\"platform\"\r\n\r\nlinux\r\n"
    f"--{boundary}\r\nContent-Disposition: form-data; name=\"arch\"\r\n\r\namd64\r\n"
    f"--{boundary}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n0.6.0\r\n"
    f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"portgate\"\r\n"
    f"Content-Type: application/octet-stream\r\n\r\n#!/bin/sh\necho ok\n\r\n--{boundary}--\r\n"
).encode()
req("POST", "/api/v1/system/artifacts", mp, {**auth, "Content-Type": f"multipart/form-data; boundary={boundary}"})

_, _, id_raw = req("POST", "/api/v1/identities", {
    "name": "macOS-RealApp-Verify",
    "group_tag": "wave5a-real",
    "remark": "Real PortGate.app smoke verification",
    "approval_mode": "auto",
    "max_concurrent_sessions": 4,
    "max_mappings_per_session": 10,
    "allowed_protocols": "both",
    "max_single_duration_sec": 14400,
    "max_total_duration_sec": 28800,
    "bandwidth_limit_kbps": 0,
}, auth)
id_data = json.loads(id_raw)["data"]
identity_id = id_data.get("id") or id_data["identity"]["id"]

_, _, tok_raw = req("POST", f"/api/v1/identities/{identity_id}/linux-bootstrap", {"arch": "amd64"}, auth)
download_url = json.loads(tok_raw)["data"]["download_url"]
token = download_url.split("/api/v1/bootstrap/linux/")[1]
_, _, script_bytes = req("GET", f"/api/v1/bootstrap/linux/{token}")
script_text = script_bytes.decode()
start_marker = "cat <<'PORTGATE_BOOTSTRAP_EOF' > \"$BOOTSTRAP_FILE\"\n"
end_marker = "\nPORTGATE_BOOTSTRAP_EOF"
bootstrap_json = script_text.split(start_marker, 1)[1].split(end_marker, 1)[0]

with open(bootstrap_out, "w", encoding="utf-8") as f:
    f.write(bootstrap_json)
with open(auth_out, "w", encoding="utf-8") as f:
    json.dump({"cookie": cookie, "csrf": csrf}, f)
PY

# Make sibling bootstrap and dist directory read-only to prove zero mutation of signed bundle area
chmod 0444 "${DIST_DIR}/portgate-bootstrap.json"
chmod 0555 "${DIST_DIR}"

ECHO_PORT_FILE="${WORK_DIR}/echo.port"
python3 - "${ECHO_PORT_FILE}" <<'PY' &
import socket, sys, threading
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", 0))
sock.listen(16)
with open(sys.argv[1], "w") as f:
    f.write(str(sock.getsockname()[1]))
def handle(c):
    with c:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
while True:
    conn, _ = sock.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY
ECHO_PID=$!

for _ in $(seq 1 50); do
    [[ -s "${ECHO_PORT_FILE}" ]] && break
    sleep 0.05
done
ECHO_PORT="$(cat "${ECHO_PORT_FILE}")"
echo "    Local TCP echo listening on 127.0.0.1:${ECHO_PORT}"

echo "==> Running compiled PortGate.app binary (--smoke-verify --verify-echo)..."
SMOKE_OUT="$(
    PORTGATE_CONFIG_DIR="${CFG_DIR}" \
    "${DIST_DIR}/PortGate.app/Contents/MacOS/PortGate" \
        --smoke-verify \
        --verify-echo \
        --target-port "${ECHO_PORT}" \
        --duration-sec 1800
)"
echo "    Smoke JSON report: ${SMOKE_OUT}"

echo "==> Verifying server released session & ports after PortGate.app graceful exit..."
python3 - "${HTTP_PORT}" "${WORK_DIR}/auth.json" "${SMOKE_OUT}" <<'PY'
import json, sys, time, urllib.request

http_port = int(sys.argv[1])
auth_info = json.load(open(sys.argv[2]))
report = json.loads(sys.argv[3])
assert report["ok"] is True
assert report["bundle_version"] == "0.6.0", f"unexpected version: {report['bundle_version']}"
assert report["bundle_id"] == "io.portgate.client", f"unexpected bundle_id: {report['bundle_id']}"
assert report["echo_verified"] is True, "echo_verified must be true"
session_id = report["session_id"]
assert session_id, "missing session_id"

headers = {
    "Cookie": auth_info["cookie"],
    "X-Requested-With": "RealVerify",
    "X-CSRF-Token": auth_info["csrf"],
}
status = None
for _ in range(30):
    r = urllib.request.Request(f"http://127.0.0.1:{http_port}/api/v1/sessions/{session_id}", headers=headers)
    with urllib.request.urlopen(r, timeout=10) as resp:
        data = json.loads(resp.read())["data"]
        status = data.get("status") or (data.get("session") or {}).get("status")
        if status == "closed":
            break
    time.sleep(0.1)

assert status == "closed", f"expected session status 'closed' after graceful exit, got '{status}'"
print(f"    Verified server session {session_id} status == 'closed' (ports released)")
PY

echo "==> Real PortGate.app end-to-end verification PASSED!"
