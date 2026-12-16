"""Public, lock-verified Release CAS transport; writes only from trusted main."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from fetch_geosite_sources import curl
from locked_geosite_inputs import (LOCK, SnapshotMissing, read_lock,
                                   require, v2fly_row, offline_sources, prepare_reviewed, locked_cli)
import geosite_input_archive as archive

REPO = "SpeedeMiner/Geosite-ru-light"
TAG = "locked-inputs-cas"
API = f"repos/{REPO}/releases"
WORKFLOW = f"{REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main"
MAX_PACK = archive.MAX_DATA_BYTES + 2 * 1024 * 1024
MAX_MANIFEST = archive.STORE_MAX_MANIFEST


def restore_release(output, lock_path=LOCK):
    raw = lock_path.read_bytes()
    result = subprocess.run([locked_cli()[1], "reviewed-tree", "restore-release", output],
                            input=raw, capture_output=True)
    archive.checked_snapshot_result(result, raw)


def require_writer(env=None):
    env = os.environ if env is None else env
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == REPO
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW and bool(env.get("GH_TOKEN")),
            "Release CAS writes require trusted main workflow_dispatch")


def upload_snapshot(snapshot, lock_path=LOCK):
    require_writer()
    lock = archive.verify_restored(snapshot, lock_path)
    archive.validate_store_lock(lock)
    with tempfile.TemporaryDirectory(prefix="release-cas-write-") as tmp:
        work = Path(tmp)
        tree = work / "tree.zip"
        paths = archive.data_paths(snapshot / "domain-list-community")
        with zipfile.ZipFile(tree, "w") as z:
            for name, path in sorted(paths.items()):
                archive.screen_credentials(path, v2fly_row(lock))
                archive.write_entry(z, name, path)
        require(0 < tree.stat().st_size <= MAX_PACK, "invalid Release CAS object identity")
        raw = lock_path.read_bytes()
        result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-publish", snapshot, tree, work],
                                input=raw, capture_output=True)
        archive.checked_snapshot_result(result, raw)


def verify_public(candidate=None):
    """Independent runner readback; never accesses the upstream or a token."""
    with tempfile.TemporaryDirectory(prefix="release-cas-verify-") as tmp:
        work = Path(tmp)
        lock_path = work / "lock.json"
        if candidate:
            require(re.fullmatch(r"[0-9a-f]{40}", candidate), "candidate must be an exact commit SHA")
            curl(f"https://raw.githubusercontent.com/{REPO}/{candidate}/{LOCK}",
                 lock_path, max_size=MAX_MANIFEST)
        else:
            lock_path.write_bytes(LOCK.read_bytes())
        restore_release(work / "snapshot", lock_path)
        lock = read_lock(lock_path)
        print("RELEASE_CAS public readback verified lock_sha256=" + archive.file_sha(lock_path)
              + " sources=" + str(len(lock["sources"]) + 1))


def seed(candidate=None):
    require_writer()
    with tempfile.TemporaryDirectory(prefix="release-cas-seed-") as tmp:
        work = Path(tmp)
        lock_path = work / LOCK
        lock_path.parent.mkdir()
        result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-seed-lock", LOCK, candidate or ""],
                                capture_output=True)
        require(result.returncode == 0, result.stderr.decode().strip())
        lock_path.write_bytes(result.stdout)
        lock = json.loads(result.stdout)
        previous = Path.cwd()
        try:
            os.chdir(work)
            # Only exact pins or an already verified Release CAS are eligible.
            prepare_reviewed(lock, offline_sources(lock), release=True)
            packed = work / "inputs.zip"
            archive.create(work, work / "domain-list-community", packed, lock_path)
            snapshot = work / "snapshot"
            archive.restore(packed, snapshot, lock_path)
            upload_snapshot(snapshot, lock_path)
        finally:
            os.chdir(previous)
        print("RELEASE_CAS verified lock_sha256=" + archive.file_sha(lock_path))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate", default="")
    p.add_argument("--verify-only", action="store_true")
    args = p.parse_args()
    if args.verify_only:
        verify_public(args.candidate)
    else:
        seed(args.candidate)
