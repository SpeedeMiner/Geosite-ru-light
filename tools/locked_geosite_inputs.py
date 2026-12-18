"""Validate and materialize reviewed GeoSite inputs from pinned URLs or local bytes."""
import json
from functools import lru_cache
import os
from pathlib import Path
import re
import sys
import subprocess
import tempfile

from fetch_geosite_sources import (Source, sources,
                                   SnapshotMissing, SnapshotIntegrityError)

LOCK = Path("data/geosite-inputs.lock.json")
REPORT = Path("geosite_RU_inputs.json")
MAX_SIZE = 128 * 1024 * 1024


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
    # Only a trusted caller with an exact checkout may supply this binary.
    # An explicit invalid path never falls back to compilation.
    if "GEOSITE_INPUT_DELTA" in os.environ:
        binary = Path(os.environ["GEOSITE_INPUT_DELTA"])
        require(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK),
                "GEOSITE_INPUT_DELTA must be an executable absolute file path")
        return None, binary
    return compiled_locked_cli()


@lru_cache(maxsize=1)
def compiled_locked_cli():
    # Reuse one compiled binary within each Python compatibility process.
    root = Path(__file__).resolve().parents[1]
    tmp = tempfile.TemporaryDirectory(prefix="geosite-locked-cli-")
    binary = Path(tmp.name) / "geosite-delta"
    subprocess.run(["go", "-C", root, "build", "-mod=readonly", "-o", binary,
                    "./tools/geosite-delta"], check=True)
    return tmp, binary


def read_lock(path=LOCK):
    raw = path.read_bytes()
    result = subprocess.run([locked_cli()[1], "lock-validate"], input=raw,
                            stderr=subprocess.PIPE)
    require(result.returncode == 0, result.stderr.decode().strip())
    # Keep the original field order and Python value types for existing
    # provenance and CAS consumers until their migration.
    return json.loads(raw)


def reviewed_tree_cli(*args):
    result = subprocess.run([locked_cli()[1], "reviewed-tree", *args],
                            text=True, capture_output=True)
    require(result.returncode == 0, result.stderr.strip())
    return result.stdout


def verify_tree(lock, tree=Path("domain-list-community")):
    """Require checked-out source data to be exactly the tracked tree."""
    reviewed_tree_cli("checkout", tree, lock["domain_list_community"]["revision"])


def verify_data_tree(lock, tree):
    """Verify the pinned v2fly data inventory without a Python archive facade."""
    expected = lock["domain_list_community"].get("archive_tree_sha256")
    row = v2fly_row(lock)
    try:
        actual = reviewed_tree_cli("digest", tree).strip()
    except (ValueError, OSError) as exc:
        raise SnapshotIntegrityError(row, "archive_invalid", "invalid v2fly archive tree") from exc
    check_snapshot(row, expected and actual == expected, "checksum_mismatch",
                   "v2fly data archive fingerprint mismatch")


def materialize(lock, inputs, snapshot=None, report=REPORT, *, method=None):
    require({(s.name, s.output.as_posix()) for s in inputs} ==
            {(r["name"], r["output"]) for r in lock["sources"]} and
            len(inputs) == len(lock["sources"]), "lock does not match configured build inputs")
    config = dict(Sources=[dict(Name=r["name"], Output=r["output"], URL=r["url"],
                                Repository=r["repository"], Revision=r["revision"],
                                SHA256=r["sha256"], Size=r["size"]) for r in lock["sources"]],
                  Snapshot=str(snapshot) if snapshot is not None else "", Method=method or "",
                  Report=str(report), ReportJSON=json.dumps(lock, indent=2) + "\n")
    result = subprocess.run([locked_cli()[1], "locked-materialize"], input=json.dumps(config),
                            text=True, stderr=subprocess.PIPE)
    require(result.returncode == 0, result.stderr.strip())


def reviewed_tree_revision(mode, tree=Path("domain-list-community")):
    """Report actual Git HEAD or an independently verified archived locked tree."""
    if mode == "locked" and not (tree / ".git").exists():
        lock = read_lock()
        verify_data_tree(lock, tree)
        return lock["domain_list_community"]["revision"]
    return subprocess.check_output(["git", "-C", str(tree), "rev-parse", "HEAD"],
                                   text=True).strip()


def prepare_reviewed(lock, inputs, *, snapshot=None, store=None, release=False, require_durable=False):
    """Resolve exact reviewed inputs via the Go backend; keep the legacy CLI."""
    require({(s.name, s.output.as_posix()) for s in inputs} ==
            {(r["name"], r["output"]) for r in lock["sources"]} and
            len(inputs) == len(lock["sources"]), "lock does not match configured build inputs")
    config = dict(Lock=LOCK.read_bytes().decode("utf-8"),
                  Snapshot=str(snapshot) if snapshot is not None else "",
                  Store=str(store) if store is not None else "", Release=release,
                  RequireDurable=require_durable, ReportJSON=json.dumps(lock, indent=2) + "\n")
    result = subprocess.run([locked_cli()[1], "reviewed-tree", "resolve"],
                            input=json.dumps(config), text=True, capture_output=True)
    failure = None
    for line in result.stdout.splitlines():
        if line.startswith("GEOSITE_REVIEWED_FAILURE "):
            failure = json.loads(line.removeprefix("GEOSITE_REVIEWED_FAILURE "))
        else:
            print(line, flush=True)
    if result.returncode and failure:
        if failure["Reason"] == "snapshot_missing":
            raise SnapshotMissing(failure["Message"])
        row = (v2fly_row(lock) if not failure["Source"] else
               next(r for r in lock["sources"] if r["name"] == failure["Source"]))
        raise SnapshotIntegrityError(row, failure["Reason"], failure["Message"])
    require(result.returncode == 0, result.stderr.strip().removeprefix("ERROR: "))


def offline_sources(lock):
    return [Source(row["name"], row["url"], Path(row["output"]), 0) for row in lock["sources"]]


if __name__ == "__main__":
    try:
        mode, *args = sys.argv[1:]
        if mode == "discovery-report" and len(args) == 1 and re.fullmatch(r"[a-f0-9]{40}", args[0]):
            subprocess.run([locked_cli()[1], "source-fetch", "discovery-report", args[0]], check=True)
            sys.exit(0)
        lock = read_lock()
        if mode == "ref" and not args:
            print(lock["domain_list_community"]["revision"])
        elif mode == "prepare-reviewed" and args in ([], ["--require-durable"]):
            snapshot = os.getenv("GEOSITE_LOCKED_SNAPSHOT_DIR")
            store = os.getenv("GEOSITE_DURABLE_INPUT_DIR")
            prepare_reviewed(lock, sources(), snapshot=Path(snapshot) if snapshot else None,
                             store=Path(store) if store else None,
                             release=os.getenv("GEOSITE_RELEASE_CAS") == "true",
                             require_durable=bool(args))
        elif mode == "materialize" and len(args) <= 1:
            verify_tree(lock)
            if "archive_tree_sha256" in lock["domain_list_community"]:
                verify_data_tree(lock, Path("domain-list-community"))
            materialize(lock, sources() if not args else offline_sources(lock),
                        Path(args[0]) if args else None)
        elif mode == "materialize-archive" and len(args) == 1:
            snapshot = Path(args[0])
            require((snapshot / LOCK.name).read_bytes() == LOCK.read_bytes(),
                    "restored snapshot uses a different input lock")
            # The compiler consumes the local tree, not the one in the snapshot directory.
            verify_data_tree(lock, Path("domain-list-community"))
            materialize(lock, offline_sources(lock), snapshot / "inputs")
        else:
            raise ValueError("use ref, prepare-reviewed [--require-durable], materialize [payloads-dir], materialize-archive RESTORED_DIR, or discovery-report V2FLY_SHA")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"GeoSite input lock: {error}", file=sys.stderr)
        sys.exit(1)
