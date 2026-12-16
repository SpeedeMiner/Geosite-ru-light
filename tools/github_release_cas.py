"""Public, lock-verified Release CAS transport; writes only from trusted main."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

from locked_geosite_inputs import (LOCK, require, v2fly_row, locked_cli)
import geosite_input_archive as archive

REPO = "SpeedeMiner/Geosite-ru-light"
TAG = "locked-inputs-cas"
API = f"repos/{REPO}/releases"
WORKFLOW = f"{REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main"
MAX_PACK = archive.MAX_DATA_BYTES + 2 * 1024 * 1024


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
    subprocess.run([locked_cli()[1], "reviewed-tree", "release-verify", LOCK,
                    candidate or ""], check=True)


def seed(candidate=None):
    require_writer()
    with tempfile.TemporaryDirectory(prefix="release-cas-seed-") as tmp:
        work = Path(tmp)
        result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-seed-prepare",
                                 LOCK.resolve(), candidate or ""], cwd=work,
                                stderr=subprocess.PIPE)
        require(result.returncode == 0, result.stderr.decode().strip())
        snapshot = work / "snapshot"
        lock_path = snapshot / archive.LOCK_ENTRY
        upload_snapshot(snapshot, lock_path)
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
