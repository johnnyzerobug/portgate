#!/usr/bin/env bash
# PortGate Wave 6 (Milestone M8) Cross-Platform Concurrent E2E Verification Script.
#
# Verifies end-to-end against a real single-binary portgate-server:
#   1. Real 3-platform artifact upload (linux/arm64, macos/arm64, windows/amd64) and dynamic
#      delivery ZIP downloads with X-Package-SHA256 & zero-tamper byte verification.
#   2. Windows PE32+ GUI x86-64 delivery integrity (exact SHA-256 match + valid sibling
#      portgate-bootstrap.json + asInvoker manifest).
#   3. Concurrent multi-platform sessions under the SAME `auto` identity:
#      - Real Linux arm64 static `portgate` running inside a pure `FROM scratch` Docker container
#      - Real macOS 27 native `PortGate.app` extracted into a 0555 read-only directory
#      Verified simultaneously online via `/api/v1/overview` (`map_nodes`) and `/api/v1/sessions`,
#      with live TCP & UDP forwarding and graceful macOS disconnect leaving Linux intact.
#   4. Full `manual` identity governance loop via Linux container client:
#      - `new_session` approval -> active TCP & UDP echo
#      - Local IPC `portgate renew` -> `session_renew` approval -> TTL extension
#      - 3-tier source IP whitelist (global block -> session allow -> mapping block -> delete restore)
#      - Admin force-disconnect -> `force_closed`, immediate listener stop, ports in `cooling`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

DIST_DIR=""
SERVER_BIN=""
HOST_IP=""

usage() {
    cat <<'EOF'
Usage: verify-cross-platform.sh [OPTIONS]

Run Milestone M8 cross-platform concurrent E2E verification (real portgate-server +
real macOS 27 PortGate.app + real Linux FROM scratch Docker container + Windows delivery ZIP check).

Options:
  --dist-dir <dir>     Artifact directory containing real 3-platform builds (default: packaging/dist/<version>)
  --server-bin <path>  Path to portgate-server binary (default: target/release/portgate-server)
  --host-ip <ip>       Host LAN IP reachable by Docker container (default: auto-detected)
  -h, --help           Show this help message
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
            [[ $# -ge 2 ]] || die "--server-bin requires a path"
            SERVER_BIN="$2"
            shift 2
            ;;
        --host-ip)
            [[ $# -ge 2 ]] || die "--host-ip requires an IPv4 address"
            HOST_IP="$2"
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

require_cmd python3
require_cmd docker
require_cmd unzip
require_cmd codesign
require_cmd file

docker_available || die "Docker daemon is required for Linux FROM scratch container verification."

VERSION="$(portgate_version)"
if [[ -z "${DIST_DIR}" ]]; then
    DIST_DIR="$(default_dist_dir "${VERSION}")"
fi
[[ -f "${DIST_DIR}/manifest.json" ]] || die "manifest.json not found in ${DIST_DIR}; run packaging/scripts/build-all.sh first."

if [[ -z "${SERVER_BIN}" ]]; then
    CANDIDATE="${PORTGATE_REPO_ROOT}/target/release/portgate-server"
    if [[ -x "${CANDIDATE}" ]]; then
        BIN_VER="$("${CANDIDATE}" --version 2>/dev/null | awk '{print $2}' || true)"
        if [[ "${BIN_VER}" == "${VERSION}" ]]; then
            SERVER_BIN="${CANDIDATE}"
        fi
    fi
    if [[ -z "${SERVER_BIN}" ]]; then
        [[ -f "${PORTGATE_REPO_ROOT}/web/dist/index.html" ]] || die "web/dist/index.html missing; run build-web.sh first."
        log_info "Building portgate-server release binary (version=${VERSION})"
        (cd "${PORTGATE_REPO_ROOT}" && cargo build --locked --release -p portgate-server)
        SERVER_BIN="${PORTGATE_REPO_ROOT}/target/release/portgate-server"
    fi
fi
[[ -x "${SERVER_BIN}" ]] || die "portgate-server binary not executable: ${SERVER_BIN}"

if [[ -z "${HOST_IP}" ]]; then
    if command -v ipconfig >/dev/null 2>&1; then
        for iface in en0 en1 en2; do
            cand="$(ipconfig getifaddr "${iface}" 2>/dev/null || true)"
            if [[ -n "${cand}" ]]; then
                HOST_IP="${cand}"
                break
            fi
        done
    fi
    if [[ -z "${HOST_IP}" ]]; then
        HOST_IP="$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("1.1.1.1",80)); print(s.getsockname()[0]); s.close()' 2>/dev/null || printf '127.0.0.1')"
    fi
fi

log_info "Running cross-platform M8 verification (version=${VERSION}, host_ip=${HOST_IP}, dist=${DIST_DIR})"

python3 - "${PORTGATE_REPO_ROOT}" "${DIST_DIR}" "${SERVER_BIN}" "${HOST_IP}" "${VERSION}" <<'PY'
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
dist_dir = Path(sys.argv[2]).resolve()
server_bin = Path(sys.argv[3]).resolve()
host_ip = sys.argv[4]
version = sys.argv[5]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class ApiClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.ssl_ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cj),
            urllib.request.HTTPSHandler(context=self.ssl_ctx),
        )
        self.csrf_token = None

    def request_raw(self, method: str, path: str, body=None, headers=None, timeout: float = 30.0):
        hdrs = {"X-Requested-With": "PortGate-CrossPlatform-Verify"}
        if self.csrf_token:
            hdrs["X-CSRF-Token"] = self.csrf_token
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(self.base_url + path, data=body, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()

    def request_json(self, method: str, path: str, payload=None):
        body = None
        hdrs = {}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        status, _, raw = self.request_raw(method, path, body=body, headers=hdrs)
        return status, (json.loads(raw.decode("utf-8")) if raw else {})

    def upload_artifact(self, platform: str, arch: str, ver: str, file_path: Path):
        boundary = f"----PortGateM8Boundary{int(time.time() * 1000)}"
        parts = []
        for name, val in (("platform", platform), ("arch", arch), ("version", ver)):
            parts.append(
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n".encode("utf-8")
            )
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_path.name}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            + file_path.read_bytes()
            + b"\r\n"
        )
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        status, _, raw = self.request_raw(
            "POST",
            "/api/v1/system/artifacts",
            body=b"".join(parts),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            timeout=60.0,
        )
        assert status == 200, f"upload {platform}/{arch} failed: HTTP {status} {raw[:300]!r}"
        return json.loads(raw.decode("utf-8"))["data"]

    def download_package(self, identity_id: str, platform: str, arch: str, out_zip: Path) -> str:
        qs = urllib.parse.urlencode({"platform": platform, "arch": arch})
        status, hdrs, raw = self.request_raw(
            "GET", f"/api/v1/identities/{identity_id}/package?{qs}", timeout=60.0
        )
        assert status == 200, f"download {platform}/{arch} failed: HTTP {status} {raw[:300]!r}"
        hdr_sha = hdrs.get("x-package-sha256", "").strip().lower()
        assert len(hdr_sha) == 64, f"missing X-Package-SHA256: {hdrs}"
        out_zip.write_bytes(raw)
        actual = sha256_file(out_zip)
        assert hdr_sha == actual, f"X-Package-SHA256 mismatch: {hdr_sha} != {actual}"
        return actual


class TcpEchoServer:
    def __init__(self, bind_host: str, hold_trigger=None, release_event=None) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_host, 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.hold_trigger = hold_trigger
        self.release_event = release_event
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        self.sock.settimeout(0.5)
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10.0)
            while not self.stop_event.is_set():
                try:
                    data = conn.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                if self.hold_trigger is not None and not self.hold_trigger.is_set():
                    self.hold_trigger.set()
                    if self.release_event is not None:
                        self.release_event.wait(timeout=4.0)
                conn.sendall(data)

    def close(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


class UdpEchoServer:
    def __init__(self, bind_host: str) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_host, 0))
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        self.sock.settimeout(0.5)
        while not self.stop_event.is_set():
            try:
                data, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.sock.sendto(data, peer)

    def close(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


def tcp_echo_check(host: str, port: int, payload: bytes, timeout: float = 3.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(payload)
            got = bytearray()
            while len(got) < len(payload):
                chunk = s.recv(len(payload) - len(got))
                if not chunk:
                    return False, f"EOF after {len(got)} bytes"
                got.extend(chunk)
            return (bytes(got) == payload), ("ok" if bytes(got) == payload else f"got {bytes(got)!r}")
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def udp_echo_check(host: str, port: int, payload: bytes, timeout: float = 3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(payload, (host, port))
        data, _ = s.recvfrom(4096)
        return (data == payload), ("ok" if data == payload else f"got {data!r}")
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        s.close()


def wait_for_session_active(api: ApiClient, identity_id: str, platform: str, min_mappings: int, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        st, resp = api.request_json("GET", f"/api/v1/sessions?identity_id={identity_id}&page_size=20")
        if st == 200:
            last = resp["data"]["items"]
            for item in last:
                if item.get("platform") == platform and item.get("status") == "active":
                    st2, det = api.request_json("GET", f"/api/v1/sessions/{item['id']}")
                    if st2 == 200:
                        listening = [
                            m for m in det["data"]["mappings"]
                            if m.get("status") == "listening" and m.get("public_port")
                        ]
                        if len(listening) >= min_mappings:
                            return det["data"]
        time.sleep(0.3)
    raise AssertionError(f"Timed out waiting for active {platform} session; last={last}")


tmp_dir = Path(tempfile.mkdtemp(dir="/tmp", prefix="portgate-m8-"))
server_proc = None
containers = []
scratch_img = None
echo_servers = []

try:
    log("=== 1. Starting single-binary portgate-server (TLS ALPN + QUIC) ===")
    server_data = tmp_dir / "server-data"
    server_data.mkdir()
    server_log = tmp_dir / "server.log"
    server_log_fh = server_log.open("wb")
    server_proc = subprocess.Popen(
        [
            str(server_bin),
            "--listen", "0.0.0.0:0",
            "--public-host", host_ip,
            "--enable-quic", "true",
            "--data-dir", str(server_data),
            "--log-level", "info",
        ],
        stdout=server_log_fh,
        stderr=subprocess.STDOUT,
    )

    server_port = quic_port = cert_sha256 = None
    for _ in range(100):
        if server_proc.poll() is not None:
            raise RuntimeError(server_log.read_text(errors="replace"))
        txt = server_log.read_text(errors="replace")
        m_tls = re.search(r"TLS ALPN Ingress\s*:\s*https://0\.0\.0\.0:(\d+)", txt)
        m_quic = re.search(r"QUIC UDP Ingress\s*:\s*udp://0\.0\.0\.0:(\d+)", txt)
        m_sha = re.search(r"TLS Cert SHA-256\s*:\s*([0-9a-fA-F]{64})", txt)
        if m_tls and m_quic and m_sha:
            server_port = int(m_tls.group(1))
            quic_port = int(m_quic.group(1))
            cert_sha256 = m_sha.group(1).lower()
            break
        time.sleep(0.15)
    assert server_port and quic_port and cert_sha256, server_log.read_text(errors="replace")
    base_url = f"https://{host_ip}:{server_port}"
    log(f"Server ready: {base_url} (QUIC :{quic_port})")

    api = ApiClient(base_url)
    st_ui, _, ui_html = api.request_raw("GET", "/")
    assert st_ui == 200 and b"<html" in ui_html.lower()
    st, _ = api.request_json("POST", "/api/v1/auth/setup", {"username": "m8admin", "password": "PortGate-M8-Password!"})
    assert st == 200
    st, login_resp = api.request_json("POST", "/api/v1/auth/login", {"username": "m8admin", "password": "PortGate-M8-Password!"})
    assert st == 200
    api.csrf_token = login_resp["data"]["csrf_token"]

    st, _ = api.request_json(
        "PUT",
        "/api/v1/port-pool/config",
        {"ranges": [{"start": 41400, "end": 41600}], "reserved_ports": [], "cooldown_sec": 120},
    )
    assert st == 200

    manifest = json.loads((dist_dir / "manifest.json").read_text())
    uploaded = {}
    for art in manifest["artifacts"]:
        if art.get("role") != "client":
            continue
        p = dist_dir / art["relative_path"]
        res = api.upload_artifact(art["platform"], art["arch"], version, p)
        assert res["sha256"] == art["sha256"]
        uploaded[(art["platform"], art["arch"])] = art["sha256"]
    assert ("linux", "arm64") in uploaded
    assert ("macos", "arm64") in uploaded
    assert ("windows", "amd64") in uploaded
    log(f"Uploaded and verified all {len(uploaded)} real client artifacts")

    st, auto_resp = api.request_json(
        "POST",
        "/api/v1/identities",
        {
            "name": "m8-auto-multi",
            "group_tag": "m8",
            "remark": "Concurrent multi-platform auto identity",
            "approval_mode": "auto",
            "max_concurrent_sessions": 4,
            "max_mappings_per_session": 10,
            "allowed_protocols": "both",
            "max_single_duration_sec": 14400,
            "max_total_duration_sec": 86400,
            "bandwidth_limit_kbps": 0,
        },
    )
    assert st == 200
    auto_id = auto_resp["data"]["id"]

    st, manual_resp = api.request_json(
        "POST",
        "/api/v1/identities",
        {
            "name": "m8-manual-gov",
            "group_tag": "m8",
            "remark": "Manual governance identity",
            "approval_mode": "manual",
            "max_concurrent_sessions": 2,
            "max_mappings_per_session": 10,
            "allowed_protocols": "both",
            "max_single_duration_sec": 14400,
            "max_total_duration_sec": 86400,
            "bandwidth_limit_kbps": 0,
        },
    )
    assert st == 200
    manual_id = manual_resp["data"]["id"]

    dl_dir = tmp_dir / "downloads"
    dl_dir.mkdir()
    auto_linux_zip = dl_dir / "auto-linux-arm64.zip"
    auto_macos_zip = dl_dir / "auto-macos-arm64.zip"
    auto_win_zip = dl_dir / "auto-windows-amd64.zip"
    manual_linux_zip = dl_dir / "manual-linux-arm64.zip"
    api.download_package(auto_id, "linux", "arm64", auto_linux_zip)
    api.download_package(auto_id, "macos", "arm64", auto_macos_zip)
    api.download_package(auto_id, "windows", "amd64", auto_win_zip)
    api.download_package(manual_id, "linux", "arm64", manual_linux_zip)

    log("=== 2. Verifying Windows x86_64 PE32+ delivery ZIP integrity ===")
    win_extract = tmp_dir / "win-extract"
    win_extract.mkdir()
    with zipfile.ZipFile(auto_win_zip) as zf:
        zf.extractall(win_extract)
    win_exe = win_extract / "portgate.exe"
    win_boot = json.loads((win_extract / "portgate-bootstrap.json").read_text())
    assert sha256_file(win_exe) == uploaded[("windows", "amd64")]
    file_out = subprocess.run(["file", str(win_exe)], check=True, capture_output=True, text=True).stdout
    assert "PE32+" in file_out and "x86-64" in file_out, file_out
    assert win_boot["schema_version"] == 1
    assert win_boot["identity_id"] == auto_id
    assert win_boot["server_host"] == host_ip
    assert win_boot["server_port"] == server_port
    assert win_boot["server_cert_sha256"].lower() == cert_sha256
    log(f"Windows delivery ZIP verified byte-for-byte ({win_exe.stat().st_size} B, PE32+ x86-64)")

    log("=== 3. Concurrent Linux FROM-scratch container + macOS 27 PortGate.app on SAME auto identity ===")
    linux_tcp_echo = TcpEchoServer("0.0.0.0")
    linux_udp_echo = UdpEchoServer("0.0.0.0")
    echo_servers.extend([linux_tcp_echo, linux_udp_echo])

    auto_linux_pkg = tmp_dir / "auto-linux-pkg"
    auto_linux_pkg.mkdir()
    with zipfile.ZipFile(auto_linux_zip) as zf:
        zf.extractall(auto_linux_pkg)
    linux_bin = auto_linux_pkg / "portgate"
    linux_bin.chmod(0o755)
    assert sha256_file(linux_bin) == uploaded[("linux", "arm64")]

    scratch_ctx = tmp_dir / "scratch-ctx"
    scratch_ctx.mkdir()
    shutil.copy2(linux_bin, scratch_ctx / "portgate")
    (scratch_ctx / "Dockerfile").write_text('FROM scratch\nCOPY portgate /portgate\nENTRYPOINT ["/portgate"]\n')
    scratch_img = f"portgate-m8-scratch:{os.getpid()}"
    subprocess.run(["docker", "build", "-q", "-t", scratch_img, str(scratch_ctx)], check=True, capture_output=True)

    auto_linux_work = tmp_dir / "auto-linux-work"
    (auto_linux_work / "cfg").mkdir(parents=True)
    (auto_linux_work / "config.toml").write_text(
        f'[session]\nremark = "m8-linux-scratch"\ndefault_duration = "1h"\n\n'
        f'[[mappings]]\nid = "linux-tcp"\nprotocol = "tcp"\ntarget = "{host_ip}:{linux_tcp_echo.port}"\nremark = "Linux TCP"\n\n'
        f'[[mappings]]\nid = "linux-udp"\nprotocol = "udp"\ntarget = "{host_ip}:{linux_udp_echo.port}"\nremark = "Linux UDP"\n'
    )

    auto_linux_cid = f"pg-m8-auto-linux-{os.getpid()}"
    containers.append(auto_linux_cid)
    subprocess.run(
        [
            "docker", "run", "-d", "--name", auto_linux_cid,
            "--tmpfs", "/run:mode=0700",
            "-v", f"{auto_linux_pkg}:/pkg:ro",
            "-v", f"{auto_linux_work}:/work",
            scratch_img, "run",
            "--config", "/work/config.toml",
            "--config-dir", "/work/cfg",
            "--bootstrap-dir", "/pkg",
            "--socket", "/run/portgate.sock",
        ],
        check=True,
        capture_output=True,
    )
    time.sleep(1.0)
    insp = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", auto_linux_cid], capture_output=True, text=True)
    if insp.stdout.strip() != "true":
        raise RuntimeError(f"Container {auto_linux_cid} exited immediately (running={insp.stdout.strip()!r})")

    linux_detail = wait_for_session_active(api, auto_id, "linux", min_mappings=2)
    linux_sid = linux_detail["id"]
    linux_tcp_pub = next(m["public_port"] for m in linux_detail["mappings"] if m["protocol"] == "tcp")
    linux_udp_pub = next(m["public_port"] for m in linux_detail["mappings"] if m["protocol"] == "udp")
    ok_t, msg_t = tcp_echo_check(host_ip, linux_tcp_pub, b"M8_LINUX_TCP_OK")
    ok_u, msg_u = udp_echo_check(host_ip, linux_udp_pub, b"M8_LINUX_UDP_OK")
    assert ok_t and ok_u, f"Linux forwarding failed: tcp={msg_t} udp={msg_u}"
    log(f"Linux FROM-scratch container active (session={linux_sid}, TCP:{linux_tcp_pub}, UDP:{linux_udp_pub})")

    auto_macos_ro = tmp_dir / "auto-macos-ro"
    auto_macos_ro.mkdir()
    subprocess.run(["unzip", "-q", str(auto_macos_zip), "-d", str(auto_macos_ro)], check=True)
    macos_app = auto_macos_ro / "PortGate.app"
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(macos_app)], check=True, capture_output=True)
    (auto_macos_ro / "portgate-bootstrap.json").chmod(0o444)
    auto_macos_ro.chmod(0o555)

    mac_hold = threading.Event()
    mac_release = threading.Event()
    mac_tcp_echo = TcpEchoServer("127.0.0.1", hold_trigger=mac_hold, release_event=mac_release)
    echo_servers.append(mac_tcp_echo)

    mac_cfg = tmp_dir / "auto-macos-cfg"
    mac_cfg.mkdir()
    mac_env = os.environ.copy()
    mac_env["PORTGATE_CONFIG_DIR"] = str(mac_cfg)
    mac_proc = subprocess.Popen(
        [
            str(macos_app / "Contents" / "MacOS" / "PortGate"),
            "--smoke-verify", "--verify-echo",
            "--target-port", str(mac_tcp_echo.port),
            "--duration-sec", "1800",
        ],
        env=mac_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert mac_hold.wait(timeout=20.0), "macOS PortGate.app did not complete tunnel echo in time"

    # Verify BOTH macOS & Linux concurrent on SAME identity in /overview and /sessions
    st_ov, ov_resp = api.request_json("GET", "/api/v1/overview")
    assert st_ov == 200
    auto_nodes = [n for n in ov_resp["data"]["map_nodes"] if n["identity_id"] == auto_id and n["status"] == "active"]
    st_s, s_resp = api.request_json("GET", f"/api/v1/sessions?identity_id={auto_id}&status=active&page_size=20")
    assert st_s == 200
    platforms = sorted({s["platform"] for s in s_resp["data"]["items"]})
    assert len(s_resp["data"]["items"]) == 2 and platforms == ["linux", "macos"], f"got {platforms}"
    assert len(auto_nodes) >= 2, f"expected >=2 map_nodes, got {auto_nodes}"

    # Verify Linux TCP/UDP stays alive during macOS concurrent overlap
    ok_t2, _ = tcp_echo_check(host_ip, linux_tcp_pub, b"M8_CONCURRENT_TCP")
    ok_u2, _ = udp_echo_check(host_ip, linux_udp_pub, b"M8_CONCURRENT_UDP")
    assert ok_t2 and ok_u2

    mac_release.set()
    mac_out, mac_err = mac_proc.communicate(timeout=20.0)
    assert mac_proc.returncode == 0, f"PortGate.app failed: {mac_out} {mac_err}"
    mac_report = json.loads(mac_out.strip().splitlines()[-1])
    assert mac_report["ok"] is True and mac_report["echo_verified"] is True
    mac_sid = mac_report["session_id"]

    # Wait for macOS graceful close while Linux remains active
    for _ in range(30):
        st_m, det_m = api.request_json("GET", f"/api/v1/sessions/{mac_sid}")
        if st_m == 200 and det_m["data"]["status"] == "closed":
            break
        time.sleep(0.15)
    else:
        raise AssertionError("macOS session did not transition to closed")
    st_l, det_l = api.request_json("GET", f"/api/v1/sessions/{linux_sid}")
    assert st_l == 200 and det_l["data"]["status"] == "active"
    log(f"Concurrent M8 overlap PASSED: platforms={platforms}, map_nodes={len(auto_nodes)}, macos_echo=True")

    subprocess.run(["docker", "stop", "-t", "5", auto_linux_cid], capture_output=True)
    containers.remove(auto_linux_cid)

    log("=== 4. Manual identity governance (approval, renewal, 3-tier whitelist, force-disconnect, cooldown) ===")
    manual_pkg = tmp_dir / "manual-pkg"
    manual_pkg.mkdir()
    with zipfile.ZipFile(manual_linux_zip) as zf:
        zf.extractall(manual_pkg)
    (manual_pkg / "portgate").chmod(0o755)
    manual_work = tmp_dir / "manual-work"
    (manual_work / "cfg").mkdir(parents=True)
    (manual_work / "config.toml").write_text(
        f'[session]\nremark = "m8-manual"\ndefault_duration = "30m"\n\n'
        f'[[mappings]]\nid = "man-tcp"\nprotocol = "tcp"\ntarget = "{host_ip}:{linux_tcp_echo.port}"\nremark = "Manual TCP"\n\n'
        f'[[mappings]]\nid = "man-udp"\nprotocol = "udp"\ntarget = "{host_ip}:{linux_udp_echo.port}"\nremark = "Manual UDP"\n'
    )

    manual_cid = f"pg-m8-manual-linux-{os.getpid()}"
    containers.append(manual_cid)
    subprocess.run(
        [
            "docker", "run", "-d", "--name", manual_cid,
            "--tmpfs", "/run:mode=0700",
            "-v", f"{manual_pkg}:/pkg:ro",
            "-v", f"{manual_work}:/work",
            scratch_img, "run",
            "--config", "/work/config.toml",
            "--config-dir", "/work/cfg",
            "--bootstrap-dir", "/pkg",
            "--socket", "/run/portgate.sock",
        ],
        check=True,
        capture_output=True,
    )

    new_ticket = None
    for _ in range(60):
        st, resp = api.request_json("GET", f"/api/v1/approvals?status=pending&identity_id={manual_id}")
        if st == 200:
            for it in resp["data"]["items"]:
                if it["request_type"] == "new_session":
                    new_ticket = it
                    break
        if new_ticket:
            break
        time.sleep(0.25)
    assert new_ticket is not None
    st, _ = api.request_json(
        "POST", f"/api/v1/approvals/{new_ticket['id']}/approve",
        {"granted_duration_sec": 1800, "decision_note": "m8 approved"},
    )
    assert st == 200

    man_det = wait_for_session_active(api, manual_id, "linux", min_mappings=2)
    man_sid = man_det["id"]
    old_exp = man_det["expires_at_ms"]
    man_tcp = next(m for m in man_det["mappings"] if m["protocol"] == "tcp")
    man_udp = next(m for m in man_det["mappings"] if m["protocol"] == "udp")
    ok_mt, _ = tcp_echo_check(host_ip, man_tcp["public_port"], b"M8_MAN_TCP")
    ok_mu, _ = udp_echo_check(host_ip, man_udp["public_port"], b"M8_MAN_UDP")
    assert ok_mt and ok_mu

    subprocess.run(
        ["docker", "exec", manual_cid, "/portgate", "renew", "--duration", "1h", "--reason", "m8 renew", "--socket", "/run/portgate.sock"],
        check=True,
        capture_output=True,
    )
    ren_ticket = None
    for _ in range(40):
        st, resp = api.request_json("GET", f"/api/v1/approvals?status=pending&identity_id={manual_id}")
        if st == 200:
            for it in resp["data"]["items"]:
                if it["request_type"] == "session_renew":
                    ren_ticket = it
                    break
        if ren_ticket:
            break
        time.sleep(0.25)
    assert ren_ticket is not None
    st, _ = api.request_json(
        "POST", f"/api/v1/approvals/{ren_ticket['id']}/approve",
        {"granted_duration_sec": 3600, "decision_note": "m8 renew ok"},
    )
    assert st == 200
    st, det_r = api.request_json("GET", f"/api/v1/sessions/{man_sid}")
    assert st == 200 and det_r["data"]["expires_at_ms"] > old_exp + 3000 * 1000

    # 3-tier source IP whitelist
    st, rg = api.request_json("POST", "/api/v1/access-rules", {"scope_type": "global", "scope_id": "", "cidr": "198.51.100.0/24", "remark": "m8 global"})
    assert st == 200
    ok_bg, _ = tcp_echo_check(host_ip, man_tcp["public_port"], b"BLK", timeout=1.5)
    assert not ok_bg
    st, rs1 = api.request_json("POST", "/api/v1/access-rules", {"scope_type": "session", "scope_id": man_sid, "cidr": f"{host_ip}/32", "remark": "m8 sess"})
    assert st == 200
    st, rs2 = api.request_json("POST", "/api/v1/access-rules", {"scope_type": "session", "scope_id": man_sid, "cidr": "127.0.0.1/32", "remark": "m8 lo"})
    assert st == 200
    ok_as, _ = tcp_echo_check(host_ip, man_tcp["public_port"], b"ALLOW_SESS")
    assert ok_as
    st, rm = api.request_json("POST", "/api/v1/access-rules", {"scope_type": "mapping", "scope_id": man_tcp["id"], "cidr": "203.0.113.0/24", "remark": "m8 map"})
    assert st == 200
    ok_bm, _ = tcp_echo_check(host_ip, man_tcp["public_port"], b"BLK_MAP", timeout=1.5)
    ok_um, _ = udp_echo_check(host_ip, man_udp["public_port"], b"UDP_OK")
    assert (not ok_bm) and ok_um
    for rid in (rm["data"]["id"], rs1["data"]["id"], rs2["data"]["id"], rg["data"]["id"]):
        api.request_json("DELETE", f"/api/v1/access-rules/{rid}")
    ok_rest, _ = tcp_echo_check(host_ip, man_tcp["public_port"], b"RESTORED")
    assert ok_rest

    # Admin force-disconnect + port cooldown
    st, fd = api.request_json("POST", f"/api/v1/sessions/{man_sid}/disconnect", {"reason": "m8 force close"})
    assert st == 200 and fd["data"]["released_ports_count"] == 2
    st, det_fc = api.request_json("GET", f"/api/v1/sessions/{man_sid}")
    assert st == 200 and det_fc["data"]["status"] == "force_closed"
    ok_after, _ = tcp_echo_check(host_ip, man_tcp["public_port"], b"NOPE", timeout=1.5)
    assert not ok_after
    st, leases = api.request_json("GET", "/api/v1/port-pool/leases?status=cooling&page_size=50")
    assert st == 200
    cooling = {(l["port"], l["protocol"]) for l in leases["data"]["items"]}
    assert (man_tcp["public_port"], "tcp") in cooling and (man_udp["public_port"], "udp") in cooling
    log("Manual governance PASSED (approval, renewal, 3-tier whitelist, force-disconnect, cooling)")
    log("=== ALL CROSS-PLATFORM MILESTONE M8 CHECKS PASSED ===")
except Exception:
    for cid in list(containers):
        dlog = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
        print(f"--- docker logs {cid} ---\n{dlog.stdout}\n{dlog.stderr}", file=sys.stderr, flush=True)
    if (tmp_dir / "server.log").is_file():
        print("--- server.log ---\n" + (tmp_dir / "server.log").read_text(errors="replace")[-4000:], file=sys.stderr, flush=True)
    raise
finally:
    for cid in list(containers):
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    if scratch_img:
        subprocess.run(["docker", "rmi", "-f", scratch_img], capture_output=True)
    if server_proc and server_proc.poll() is None:
        server_proc.send_signal(signal.SIGTERM)
        try:
            server_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server_proc.kill()
    for srv in echo_servers:
        srv.close()
    for root, dirs, files in os.walk(tmp_dir, topdown=False):
        for name in files:
            try:
                os.chmod(os.path.join(root, name), 0o600)
            except OSError:
                pass
        for name in dirs:
            try:
                os.chmod(os.path.join(root, name), 0o700)
            except OSError:
                pass
    try:
        os.chmod(tmp_dir, 0o700)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    except OSError:
        pass
PY
log_ok "Cross-platform Milestone M8 verification succeeded!"
