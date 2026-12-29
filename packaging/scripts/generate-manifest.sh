#!/usr/bin/env bash
# Generate and verify SHA256SUMS.txt and structured manifest.json for PortGate release artifacts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

MODE="generate"
DIST_DIR=""
VERSION=""

usage() {
    cat <<'EOF'
Usage: generate-manifest.sh [OPTIONS]

Generate or verify release checksums (SHA256SUMS.txt) and structured manifest.json.

Options:
  --dir <dir>       Artifact directory (default: packaging/dist/<version>)
  --version <ver>   Override version recorded in manifest.json (default: workspace Cargo.toml)
  --verify          Verify mode: validate SHA256SUMS.txt and manifest.json against files on disk
                    (exits non-zero on any missing file, size mismatch, or 1-byte hash tamper)
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)
            [[ $# -ge 2 ]] || die "--dir requires a directory path"
            DIST_DIR="$2"
            shift 2
            ;;
        --version)
            [[ $# -ge 2 ]] || die "--version requires a version string"
            VERSION="$2"
            shift 2
            ;;
        --verify)
            MODE="verify"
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

require_cmd python3 "python3 is required to generate and verify manifest.json."
require_cmd file "file is required to inspect binary formats."

if [[ -z "${VERSION}" ]]; then
    VERSION="$(portgate_version)"
fi

if [[ -z "${DIST_DIR}" ]]; then
    DIST_DIR="$(default_dist_dir "${VERSION}")"
fi

[[ -d "${DIST_DIR}" ]] || die "Artifact directory does not exist: ${DIST_DIR}"

if [[ "${MODE}" == "generate" ]]; then
    GIT_COMMIT="$(portgate_git_commit)"
    GENERATED_AT="$(portgate_utc_now)"

    log_info "Generating SHA256SUMS.txt and manifest.json in ${DIST_DIR} (version=${VERSION}, commit=${GIT_COMMIT})"

    python3 - "${DIST_DIR}" "${VERSION}" "${GIT_COMMIT}" "${GENERATED_AT}" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

dist_dir = Path(sys.argv[1]).resolve()
version = sys.argv[2]
git_commit = sys.argv[3]
generated_at = sys.argv[4]

IGNORE_NAMES = {"SHA256SUMS.txt", "manifest.json", ".DS_Store"}

PATTERNS = [
    # Optional server static Linux binary
    (
        re.compile(r"^portgate-server-(?P<ver>.+)-linux-(?P<arch>amd64|arm64)$"),
        "server",
        "linux",
    ),
    # Linux static CLI client
    (
        re.compile(r"^portgate-(?P<ver>.+)-linux-(?P<arch>amd64|arm64)$"),
        "client",
        "linux",
    ),
    # macOS signed .app.zip bundle
    (
        re.compile(r"^[Pp]ort[Gg]ate-(?P<ver>.+)-macos-(?P<arch>arm64|amd64|universal)\.app\.zip$"),
        "client",
        "macos",
    ),
    # Windows standalone PE32+ executable
    (
        re.compile(r"^[Pp]ort[Gg]ate-(?P<ver>.+)-windows-(?P<arch>amd64|arm64)\.exe$"),
        "client",
        "windows",
    ),
]


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_binary_format(path: Path) -> str:
    proc = subprocess.run(
        ["file", "-b", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def classify_artifact(filename: str):
    for regex, role, platform in PATTERNS:
        m = regex.match(filename)
        if m:
            return role, platform, m.group("arch")
    return None


artifacts = []
seen_keys = set()

for root, dirs, files in os.walk(dist_dir):
    dirs[:] = sorted(d for d in dirs if not d.startswith("."))
    for fname in sorted(files):
        if fname in IGNORE_NAMES or fname.startswith("."):
            continue
        full_path = Path(root) / fname
        if not full_path.is_file():
            continue

        rel_path = full_path.relative_to(dist_dir).as_posix()
        classified = classify_artifact(fname)
        if classified is None:
            print(f"[WARN] Skipping unrecognized file in artifact dir: {rel_path}", file=sys.stderr)
            continue

        role, platform, arch = classified
        key = (role, platform, arch)
        if key in seen_keys:
            print(
                f"[ERR]  Duplicate artifact for role={role} platform={platform} arch={arch}: {rel_path}",
                file=sys.stderr,
            )
            sys.exit(1)
        seen_keys.add(key)

        file_size = full_path.stat().st_size
        if file_size <= 0:
            print(f"[ERR]  Artifact file is empty: {rel_path}", file=sys.stderr)
            sys.exit(1)

        digest = sha256_path(full_path)
        binary_format = detect_binary_format(full_path)

        artifacts.append(
            {
                "role": role,
                "platform": platform,
                "arch": arch,
                "filename": fname,
                "relative_path": rel_path,
                "file_size": file_size,
                "sha256": digest,
                "binary_format": binary_format,
            }
        )

if not artifacts:
    print(f"[ERR]  No recognizable PortGate release artifacts found in {dist_dir}", file=sys.stderr)
    sys.exit(1)

artifacts.sort(key=lambda item: (item["role"], item["platform"], item["arch"], item["relative_path"]))

sums_path = dist_dir / "SHA256SUMS.txt"
sums_lines = [f"{a['sha256']}  {a['relative_path']}\n" for a in sorted(artifacts, key=lambda x: x["relative_path"])]
sums_path.write_text("".join(sums_lines), encoding="utf-8")

manifest = {
    "schema_version": 1,
    "project": "portgate",
    "version": version,
    "generated_at": generated_at,
    "git_commit": git_commit,
    "artifacts": artifacts,
}
manifest_path = dist_dir / "manifest.json"
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

print(f"[OK]   Wrote {sums_path} ({len(artifacts)} entries)", file=sys.stderr)
print(f"[OK]   Wrote {manifest_path} ({len(artifacts)} artifacts)", file=sys.stderr)
PY

    log_ok "Manifest generation complete"
else
    log_info "Verifying SHA256SUMS.txt and manifest.json in ${DIST_DIR}"

    python3 - "${DIST_DIR}" <<'PY'
import hashlib
import json
import re
import sys
from pathlib import Path

dist_dir = Path(sys.argv[1]).resolve()
manifest_path = dist_dir / "manifest.json"
sums_path = dist_dir / "SHA256SUMS.txt"

errors = []

if not manifest_path.is_file():
    errors.append(f"Missing manifest.json at {manifest_path}")
if not sums_path.is_file():
    errors.append(f"Missing SHA256SUMS.txt at {sums_path}")

if errors:
    for err in errors:
        print(f"[ERR]  {err}", file=sys.stderr)
    sys.exit(1)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_PLATFORMS = {"linux", "macos", "windows"}
VALID_ARCHES = {"amd64", "arm64", "universal"}


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_resolve(rel_path: str) -> Path:
    if not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise ValueError(f"Unsafe relative_path: {rel_path!r}")
    candidate = (dist_dir / rel_path).resolve()
    try:
        candidate.relative_to(dist_dir)
    except ValueError as exc:
        raise ValueError(f"Path escapes dist dir: {rel_path!r}") from exc
    return candidate


# 1. Parse and validate manifest.json
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as exc:
    print(f"[ERR]  Failed to parse manifest.json: {exc}", file=sys.stderr)
    sys.exit(1)

for req_top in ("version", "generated_at", "git_commit", "artifacts"):
    if req_top not in manifest:
        errors.append(f"manifest.json missing required top-level field '{req_top}'")

artifacts = manifest.get("artifacts")
if not isinstance(artifacts, list) or len(artifacts) == 0:
    errors.append("manifest.json 'artifacts' must be a non-empty array")
    artifacts = []

manifest_map = {}
for idx, art in enumerate(artifacts):
    if not isinstance(art, dict):
        errors.append(f"artifacts[{idx}] is not an object")
        continue
    for field in ("platform", "arch", "filename", "relative_path", "file_size", "sha256", "binary_format"):
        if field not in art:
            errors.append(f"artifacts[{idx}] missing field '{field}'")

    platform = art.get("platform")
    arch = art.get("arch")
    rel_path = art.get("relative_path", "")
    exp_size = art.get("file_size")
    exp_sha = art.get("sha256", "")

    if platform not in VALID_PLATFORMS:
        errors.append(f"artifacts[{idx}] invalid platform '{platform}'")
    if arch not in VALID_ARCHES or (arch == "universal" and platform != "macos"):
        errors.append(f"artifacts[{idx}] invalid arch '{arch}' for platform '{platform}'")
    if not isinstance(exp_size, int) or exp_size <= 0:
        errors.append(f"artifacts[{idx}] invalid file_size '{exp_size}'")
    if not isinstance(exp_sha, str) or not HEX64_RE.match(exp_sha):
        errors.append(f"artifacts[{idx}] invalid sha256 '{exp_sha}'")

    try:
        full_path = safe_resolve(rel_path)
    except ValueError as exc:
        errors.append(str(exc))
        continue

    if not full_path.is_file():
        errors.append(f"Artifact file missing on disk: {rel_path}")
        continue

    actual_size = full_path.stat().st_size
    actual_sha = sha256_path(full_path)

    if actual_size != exp_size:
        errors.append(f"Size mismatch for {rel_path}: expected={exp_size}, actual={actual_size}")
    if actual_sha != exp_sha:
        errors.append(f"SHA-256 mismatch for {rel_path}: expected={exp_sha}, actual={actual_sha}")

    if rel_path in manifest_map:
        errors.append(f"Duplicate relative_path in manifest.json: {rel_path}")
    manifest_map[rel_path] = exp_sha

# 2. Parse and cross-check SHA256SUMS.txt
sums_map = {}
for lineno, raw_line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
    line = raw_line.strip()
    if not line:
        continue
    m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
    if not m:
        errors.append(f"SHA256SUMS.txt line {lineno} malformed: {raw_line!r}")
        continue
    digest = m.group(1).lower()
    rel_path = m.group(2)
    if rel_path in sums_map:
        errors.append(f"SHA256SUMS.txt duplicate entry for {rel_path}")
    sums_map[rel_path] = digest

    try:
        full_path = safe_resolve(rel_path)
    except ValueError as exc:
        errors.append(str(exc))
        continue
    if not full_path.is_file():
        errors.append(f"SHA256SUMS.txt references missing file: {rel_path}")
        continue
    actual_sha = sha256_path(full_path)
    if actual_sha != digest:
        errors.append(f"SHA256SUMS.txt hash mismatch for {rel_path}: expected={digest}, actual={actual_sha}")

# 3. Cross-verify SHA256SUMS.txt <-> manifest.json parity
if set(manifest_map.keys()) != set(sums_map.keys()):
    only_manifest = sorted(set(manifest_map.keys()) - set(sums_map.keys()))
    only_sums = sorted(set(sums_map.keys()) - set(manifest_map.keys()))
    errors.append(
        f"File list mismatch between manifest.json and SHA256SUMS.txt "
        f"(only_in_manifest={only_manifest}, only_in_sums={only_sums})"
    )
else:
    for rel_path, m_sha in manifest_map.items():
        if sums_map[rel_path] != m_sha:
            errors.append(
                f"Digest discrepancy between manifest.json and SHA256SUMS.txt for {rel_path}"
            )

if errors:
    for err in errors:
        print(f"[ERR]  {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"[OK]   Verified {len(manifest_map)} artifacts in {dist_dir}: "
    f"all sizes, SHA-256 digests, manifest.json, and SHA256SUMS.txt match 100%",
    file=sys.stderr,
)
PY
fi
