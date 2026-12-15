"""Shared source configuration/locked helpers and compatibility live-fetch CLI."""
from dataclasses import dataclass
from hashlib import file_digest
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile
import sys
from threading import Lock

MAX_SOURCE_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    output: Path
    tier: int


def sources():
    pairs = [
        ("runetfreedom", "GEOSITE_URL", "INPUT_FILE", 1),
        ("hydra", "HYDRA_GEOSITE_URL", "HYDRA_INPUT_FILE", 1),
        ("grimbird", "GRIMBIRD_GEOSITE_URL", "GRIMBIRD_INPUT_FILE", 2),
        ("mvrvntn", "MVR_GEOSITE_URL", "MVR_INPUT_FILE", 2),
        ("yularzhi", "YULARZHI_GEOSITE_URL", "YULARZHI_INPUT_FILE", 2),
        ("kirill", "KIRILL_GEOSITE_URL", "KIRILL_INPUT_FILE", 2),
        ("davoyan", "DAVOYAN_LEGACY_URL", "DAVOYAN_LEGACY_INPUT_FILE", 2),
        ("w1zardz", "W1ZARDZ_RU_DIRECT_URL", "W1ZARDZ_RU_DIRECT_INPUT_FILE", 2),
        ("kyoresuas", "KYORESUAS_RU_STANDARD_URL", "KYORESUAS_RU_STANDARD_INPUT_FILE", 2),
    ]
    return [Source(name, os.environ[url], Path(os.environ[output]), tier)
            for name, url, output, tier in pairs]


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


class SnapshotMissing(FileNotFoundError):
    """Only the absent store or absent exact-lock manifest is a cache miss."""


class SnapshotIntegrityError(ValueError):
    """Bind a validation failure to its reviewed source, not the entire tree."""
    def __init__(self, row, reason, message):
        self.row = row
        self.reason = reason
        super().__init__(message)


class TransferError(subprocess.SubprocessError):
    def __init__(self, exit_code, status):
        self.exit_code = exit_code
        self.status = status
        super().__init__(f"curl exit={exit_code} HTTP={status}")


def public_http_status(path):
    """Observe public GitHub metadata without credentials; never expose responses."""
    try:
        probe = subprocess.run(["curl", "-q", "-sS", "--proto", "=https",
            "--connect-timeout", "5", "--max-time", "10", "-o", os.devnull,
            "-w", "%{http_code}", "--", "https://api.github.com/" + path],
            capture_output=True, text=True, check=False, timeout=12)
        if probe.returncode == 0 and re.fullmatch(r"[0-9]{3}", probe.stdout):
            return int(probe.stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    return 0


def transfer_reason(error, row=None):
    if isinstance(error, TransferError):
        if error.status == 404:
            # A missing asset is not proof that the whole upstream vanished.
            # Only a separate public repo metadata observation can establish
            # that the repository itself is no longer publicly accessible.
            repo = (row or {}).get("repository")
            if repo and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
                if public_http_status("repos/" + repo) == 404:
                    return "upstream_unavailable"
            return "http_404"
        return "network_failure" if error.status == 0 else "http_failure"
    message = str(error).lower()
    if "mismatch" in message and ("sha" in message or "bytes" in message or "size" in message or "fingerprint" in message):
        return "checksum_mismatch"
    if "missing" in message or isinstance(error, FileNotFoundError):
        return "snapshot_missing"
    if isinstance(error, (OSError, subprocess.SubprocessError)):
        return "network_failure"
    return "archive_invalid"


_DIAGNOSTIC_LOCK = Lock()


def diagnostic(row, method, reason, *, mode):
    # No URLs, exception text, environment values or raw payloads in evidence.
    # Only known validated identities are copied from the reviewed lock.
    record = dict(schema=1, mode=mode, source=row["name"],
                  revision=row.get("revision"), expected_digest=row.get("sha256"),
                  fetch_method=method, failure_reason=reason)
    line = json.dumps(record, sort_keys=True)
    with _DIAGNOSTIC_LOCK:
        print("GEOSITE_INPUT_DIAGNOSTIC " + line, flush=True)
        if path := os.getenv("GEOSITE_INPUT_DIAGNOSTICS"):
            with Path(path).open("a") as stream:
                stream.write(line + "\n")


def curl(url, output, *, max_size=MAX_SOURCE_BYTES):
    result = subprocess.run([
        "curl", "-q", "-fsSL", "--connect-timeout", "15", "--max-time", "120",
        "--retry", "2", "--retry-delay", "2", "--retry-max-time", "160",
        "--retry-all-errors", "--max-filesize", str(max_size), "-o", str(output),
        "--proto", "=https", "--proto-redir", "=https", "-w", "%{http_code}", "--", url,
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        status = result.stdout.decode("ascii", errors="replace")[-3:]
        raise TransferError(result.returncode, int(status) if status.isdecimal() else 0)
    if not output.stat().st_size:
        raise ValueError("empty response")


def main(binary=None):
    # Keep the single configured source inventory and existing lock validation
    # until the locked-input consumers move to Go. Go owns live/LKG decisions.
    for key in ("LOCAL_RU_INPUT_FILE", "LOCAL_BLOCK_INPUT_FILE"):
        if not Path(os.environ[key]).is_file():
            raise SystemExit(f"required local list missing: {os.environ[key]}")
    inputs = sources()
    if len({s.output for s in inputs}) != len(inputs):
        raise SystemExit("source output paths are not unique")
    from locked_geosite_inputs import read_lock
    locked_rows = {r["name"]: r for r in read_lock()["sources"]}
    config = dict(Sources=[dict(Name=s.name, URL=s.url, Output=str(s.output), Tier=s.tier,
                                Repository=locked_rows[s.name]["repository"],
                                Revision=locked_rows[s.name]["revision"],
                                SHA256=locked_rows[s.name]["sha256"]) for s in inputs],
                  RunetSHAURL=os.environ["GEOSITE_SHA_URL"])
    with tempfile.TemporaryDirectory(prefix="geosite-live-cli-") as tmp:
        if binary is None:
            binary = Path(tmp) / "geosite-delta"
            root = Path(__file__).resolve().parents[1]
            subprocess.run(["go", "-C", root, "build", "-o", binary, "./tools/geosite-delta"], check=True)
        result = subprocess.run([Path(binary).resolve(), "source-fetch"], input=json.dumps(config), text=True)
        if result.returncode:
            raise SystemExit(result.returncode)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("usage: fetch_geosite_sources.py [geosite-delta]")
    main(sys.argv[1] if len(sys.argv) == 2 else None)
