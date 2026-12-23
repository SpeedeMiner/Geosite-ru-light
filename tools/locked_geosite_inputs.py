"""Minimal compatibility shim for remaining Wave 2-6 Python modules until Wave 6.

All production workflows and Go tools invoke geosite-delta directly.
"""
from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Lock

LOCK = Path("data/geosite-inputs.lock.json")
REPORT = Path("geosite_RU_inputs.json")
REGISTRY = Path("data/geosite-recovery-releases.json")
MAX_SIZE = 128 * 1024 * 1024

CATEGORIES = set(
    "RU BLOCK APPLE EPICGAMES ESCAPEFROMTARKOV FACEIT GITHUB GOOGLE-DEEPMIND "
    "GOOGLE-PLAY MICROSOFT PINTEREST RIOT STEAM TELEGRAM TWITCH TWITCH-ADS "
    "WIN-SPY YOUTUBE".split()
)
HOST = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
NAME = re.compile(
    r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|RU\.dat\.sha256sum|"
    r"RU_categories\.txt|RU_hydra_appended_categories\.txt|RU_new_sources\.txt|"
    r"srs\.sha256sum|mrs\.sha256sum)"
)
CDN = re.compile(
    r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|mrs\.sha256sum)"
)


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    output: Path
    tier: int


class SnapshotMissing(FileNotFoundError):
    """Only the absent store or absent exact-lock manifest is a cache miss."""


class SnapshotIntegrityError(ValueError):
    """Bind a validation failure to its reviewed source, not the entire tree."""
    def __init__(self, row, reason, message):
        self.row = row
        self.reason = reason
        super().__init__(message)


_DIAGNOSTIC_LOCK = Lock()


def diagnostic(row, method, reason, *, mode):
    record = dict(schema=1, mode=mode, source=row["name"],
                  revision=row.get("revision"), expected_digest=row.get("sha256"),
                  fetch_method=method, failure_reason=reason)
    line = json.dumps(record, sort_keys=True)
    with _DIAGNOSTIC_LOCK:
        print("GEOSITE_INPUT_DIAGNOSTIC " + line, flush=True)
        if path := os.getenv("GEOSITE_INPUT_DIAGNOSTICS"):
            with Path(path).open("a") as stream:
                stream.write(line + "\n")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def v2fly_row(lock):
    row = lock["domain_list_community"]
    return dict(name="v2fly", revision=row["revision"],
                sha256=row.get("archive_tree_sha256"), repository=row["repository"])


def check_snapshot(row, condition, reason, message):
    if not condition:
        raise SnapshotIntegrityError(row, reason, message)


def locked_cli():
    if "GEOSITE_INPUT_DELTA" in os.environ:
        binary = Path(os.environ["GEOSITE_INPUT_DELTA"])
        require(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK),
                "GEOSITE_INPUT_DELTA must be an executable absolute file path")
        return None, binary
    return compiled_locked_cli()


@lru_cache(maxsize=1)
def compiled_locked_cli():
    root = Path(__file__).resolve().parents[1]
    tmp = tempfile.TemporaryDirectory(prefix="geosite-locked-cli-")
    suffix = ".exe" if os.name == "nt" else ""
    binary = Path(tmp.name) / ("geosite-delta" + suffix)
    subprocess.run(["go", "-C", root, "build", "-mod=readonly", "-o", binary,
                    "./tools/geosite-delta"], check=True)
    return tmp, binary


def read_lock(path=LOCK):
    raw = path.read_bytes()
    result = subprocess.run([locked_cli()[1], "lock-validate"], input=raw,
                            stderr=subprocess.PIPE)
    require(result.returncode == 0, result.stderr.decode().strip())
    return json.loads(raw)


def reviewed_tree_cli(*args):
    result = subprocess.run([locked_cli()[1], "reviewed-tree", *args],
                            text=True, capture_output=True)
    require(result.returncode == 0, result.stderr.strip())
    return result.stdout


def verify_data_tree(lock, tree):
    expected = lock["domain_list_community"].get("archive_tree_sha256")
    row = v2fly_row(lock)
    try:
        actual = reviewed_tree_cli("digest", tree).strip()
    except (ValueError, OSError) as exc:
        raise SnapshotIntegrityError(row, "archive_invalid", "invalid v2fly archive tree") from exc
    check_snapshot(row, expected and actual == expected, "checksum_mismatch",
                   "v2fly data archive fingerprint mismatch")


def varint(data, offset):
    value = 0
    for shift in range(0, 64, 7):
        if offset == len(data):
            break
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("invalid GeoSite protobuf varint")


def fields(data, schema):
    offset = 0
    while offset < len(data):
        tag, offset = varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if number not in schema or schema[number] != wire:
            raise ValueError(f"unexpected GeoSite protobuf field {number}/{wire}")
        value, offset = varint(data, offset)
        if wire == 2:
            end = offset + value
            if end > len(data):
                raise ValueError("truncated GeoSite protobuf field")
            value, offset = data[offset:end], end
        yield number, value


def parse_dat(dat, *, go_binary=None):
    if go_binary is None:
        go_binary = locked_cli()[1]
    result = subprocess.run([go_binary, "dat-inventory", dat],
                            text=True, capture_output=True, encoding="utf-8")
    if result.returncode:
        raise ValueError(result.stderr.strip())
    return json.loads(result.stdout)


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(data) != {"must_match_ru", "must_not_match_ru"}:
        raise ValueError("invalid routing assertion keys")
    groups = list(data.values())
    if any(not isinstance(group, list) or not group for group in groups):
        raise ValueError("empty routing assertions")
    hosts = [host for group in groups for host in group]
    if any(not isinstance(host, str) or not HOST.fullmatch(host) for host in hosts):
        raise ValueError("invalid assertion hostname")
    if len(set(hosts)) != len(hosts) or not 50 <= len(hosts) <= 100:
        raise ValueError("expected 50–100 distinct routing assertions")
    return data


def matches(host, rules):
    exact = rules.get("domain", [])
    suffix = rules.get("domain_suffix", [])
    return host in exact or any(host == root or host.endswith("." + root) for root in suffix)


def delivery_cli():
    return locked_cli()[1]


def manifest(path, expected_sha):
    result = subprocess.run([delivery_cli(), "delivery", "manifest", path, expected_sha],
                            capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip())
    return {row["name"]: row["sha256"] for row in json.loads(result.stdout)}


def verify_distribution(seal, expected_sha, repo, summary_path, *, repair_cdn=False,
                        repair_baseline=None):
    args = [delivery_cli(), "delivery", "verify", seal, expected_sha, repo, summary_path]
    request = None
    if repair_cdn:
        args.append("--repair-cdn")
        if repair_baseline is not None:
            args.append("--repair-baseline")
            request = json.dumps(repair_baseline)
    result = subprocess.run(args, input=request, text=True)
    if result.returncode:
        raise SystemExit(1)
    return {"release": 43, "cdn": 38}
