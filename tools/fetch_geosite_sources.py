"""Fetch GeoSite inputs and reuse only recent verified Tier-2 snapshots."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import file_digest
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from threading import Lock

CACHE_TTL = 21 * 86400
REPORT = Path("geosite_RU_source_fetch.tsv")
CACHE = Path(".geosite-source-cache")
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


def snapshot(source, cache, now, dest):
    path = cache / source.name
    blob = path / "payload"
    info = json.loads((path / "metadata.json").read_text())
    fetched = info["fetched_at"]
    if (info["url"] != source.url or type(fetched) is not int
            or not 0 <= now - fetched <= CACHE_TTL
            or not 0 < blob.stat().st_size <= MAX_SOURCE_BYTES or digest(blob) != info["sha256"]):
        raise ValueError("cached URL, age or SHA-256 mismatch")
    shutil.copyfile(blob, dest)
    return info["sha256"], fetched


def save_snapshot(source, cache, now, blob, checksum):
    path = cache / source.name
    path.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(blob, path / "payload.new")
    (path / "metadata.new").write_text(json.dumps(
        {"url": source.url, "sha256": checksum, "fetched_at": now}) + "\n")
    (path / "payload.new").replace(path / "payload")
    (path / "metadata.new").replace(path / "metadata.json")


def fetch(source, cache, now, download=curl, runet_sha_url=None, provenance=None):
    # Temporary paths prevent an interrupted transfer from masquerading as an input.
    output = source.output
    output.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        dest = Path(directory) / "payload"
        try:
            if source.name == "runetfreedom":
                for attempt in range(3):
                    checksum_path = Path(directory) / "upstream.sha"
                    download(source.url, dest)
                    download(runet_sha_url, checksum_path)
                    fields = checksum_path.read_text().split()
                    expected = fields[0].lower() if fields else ""
                    if re.fullmatch(r"[a-f0-9]{64}", expected) and digest(dest) == expected:
                        break
                    if attempt < 2:
                        time.sleep(3)
                else:
                    raise ValueError("upstream DAT/SHA-256 mismatch")
            else:
                download(source.url, dest)
            if not 0 < dest.stat().st_size <= MAX_SOURCE_BYTES:
                raise ValueError("empty or oversized response")
            checksum = digest(dest)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            if provenance is not None:
                diagnostic(provenance, "live_upstream", transfer_reason(error, provenance), mode="live")
            if source.tier == 1:
                return "failed", "-", None, str(error)
            try:
                checksum, fetched = snapshot(source, cache, now, dest)
            except (OSError, ValueError, KeyError, TypeError) as cache_error:
                return "failed", "-", None, f"{error}; no usable snapshot: {cache_error}"
            dest.replace(output)
            return "fallback", checksum, fetched, str(error)
        dest.replace(output)
        if source.tier == 2:
            try:
                save_snapshot(source, cache, now, output, checksum)
            except OSError as error:
                return "fresh", checksum, now, f"could not stage snapshot: {error}"
        return "fresh", checksum, now, ""


def main():
    for key in ("LOCAL_RU_INPUT_FILE", "LOCAL_BLOCK_INPUT_FILE"):
        if not Path(os.environ[key]).is_file():
            raise SystemExit(f"required local list missing: {os.environ[key]}")
    inputs = sources()
    if len({s.output for s in inputs}) != len(inputs):
        raise SystemExit("source output paths are not unique")
    now = int(time.time())
    # Lock pins provide expected provenance only, never live freshness.
    from locked_geosite_inputs import read_lock
    locked_rows = {r["name"]: r for r in read_lock()["sources"]}

    def retrieve(source):
        return fetch(source, CACHE, now, runet_sha_url=os.environ["GEOSITE_SHA_URL"], provenance=locked_rows[source.name])

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(retrieve, inputs))
    with REPORT.open("w") as report:
        report.write("source\ttier\tstatus\tsha256\tfetched_at_unix\n")
        for source, (status, checksum, fetched, error) in zip(inputs, results):
            report.write(f"{source.name}\t{source.tier}\t{status}\t{checksum}\t{fetched or '-'}\n")
            print(f"{source.name}: tier={source.tier} status={status} sha256={checksum}")
            if error:
                print(f"{source.name}: {error}")
            diagnostic(locked_rows[source.name], "live_lkg" if status == "fallback" else "live_upstream",
                       "lkg_allowed" if status == "fallback" else "verified" if status == "fresh" and not error else "live_source_failure",
                       mode="live")
    all_fresh = all(result[0] == "fresh" and not result[3] for result in results)
    if not all_fresh:
        diagnostic(dict(name="live-set"), "live_upstream", "live_freshness_blocked", mode="live")
    if output := os.getenv("GITHUB_OUTPUT"):
        with Path(output).open("a") as file:
            print(f"all_tier2_fresh={str(all_fresh).lower()}", file=file)
    if any(result[0] == "failed" for result in results):
        raise SystemExit("required source unavailable; refusing to build reduced coverage")


if __name__ == "__main__":
    main()
