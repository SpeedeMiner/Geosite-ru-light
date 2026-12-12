"""Public, lock-verified Release CAS transport; writes only from trusted main."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

from fetch_geosite_sources import curl, TransferError, public_http_status
from locked_geosite_inputs import (LOCK, SnapshotMissing, check_snapshot, read_lock,
                                   require, v2fly_row, offline_sources, prepare_reviewed)
import geosite_input_archive as archive

REPO = "SpeedeMiner/Geosite-ru-light"
TAG = "locked-inputs-cas"
API = f"repos/{REPO}/releases"
URL = f"https://github.com/{REPO}/releases/download/{TAG}/"
WORKFLOW = f"{REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main"
HASH = re.compile(r"[0-9a-f]{64}")
OBJECT = re.compile(r"sha256-([0-9a-f]{64})")
MANIFEST = re.compile(r"lock-([0-9a-f]{64})\.json")
MAX_ASSETS = 900
MAX_PACK = archive.MAX_DATA_BYTES + 2 * 1024 * 1024
MAX_TOTAL = archive.STORE_MAX_BYTES
MAX_MANIFEST = archive.STORE_MAX_MANIFEST


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def identity(path):
    return {"size": path.stat().st_size, "sha256": archive.file_sha(path)}


def object_name(entry):
    return "sha256-" + entry["sha256"]


def manifest_name(lock_path):
    return "lock-" + archive.file_sha(lock_path) + ".json"


def valid_entry(entry, limit):
    require(isinstance(entry, dict) and set(entry) == {"size", "sha256"}
            and type(entry["size"]) is int and 0 < entry["size"] <= limit
            and isinstance(entry["sha256"], str) and HASH.fullmatch(entry["sha256"]),
            "invalid Release CAS object identity")


def parse_manifest(raw, name, lock_path=None):
    m = json.loads(raw)
    require(isinstance(m, dict) and set(m) == {"schema", "lock_sha256", "sources", "tree"}
            and type(m["schema"]) is int and m["schema"] == 1
            and MANIFEST.fullmatch(name) and m["lock_sha256"] == MANIFEST.fullmatch(name)[1]
            and raw == canonical(m), "invalid Release CAS manifest")
    rows = m["sources"]
    require(isinstance(rows, dict) and 0 < len(rows) <= 64, "invalid Release CAS inventory")
    for output, entry in rows.items():
        require(re.fullmatch(r"[a-z0-9][a-z0-9.-]+\.(dat|txt)", output),
                "invalid Release CAS output")
        valid_entry(entry, 128 * 1024 * 1024)
    require(sum(e["size"] for e in rows.values()) <= 256 * 1024 * 1024,
            "oversized Release CAS payload inventory")
    valid_entry(m["tree"], MAX_PACK)
    if lock_path is not None:
        lock = read_lock(lock_path)
        archive.validate_store_lock(lock)
        require(name == manifest_name(lock_path), "Release CAS lock mismatch")
        require(rows == {r["output"]: {k: r[k] for k in ("size", "sha256")}
                         for r in lock["sources"]}, "Release CAS source identity mismatch")
    return m


def public_fetch(name, dest, limit):
    require(OBJECT.fullmatch(name) or MANIFEST.fullmatch(name), "invalid CAS asset name")
    # No Authorization header, even when GH_TOKEN is present in the process.
    curl(URL + name, dest, max_size=limit)


def fetch_manifest(name, dest, fetch=public_fetch):
    try:
        fetch(name, dest, MAX_MANIFEST)
    except TransferError as exc:
        if exc.status == 404:
            raise SnapshotMissing("Release CAS exact-lock manifest missing") from exc
        raise ValueError("Release CAS manifest transport failure") from exc
    require(0 < dest.stat().st_size <= MAX_MANIFEST, "invalid Release CAS manifest size")
    return dest.read_bytes()


def fetch_object(entry, dest, row, fetch=public_fetch):
    try:
        fetch(object_name(entry), dest, entry["size"])
    except TransferError as exc:
        check_snapshot(row, False, "http_404" if exc.status == 404 else "network_failure",
                       "Release CAS referenced object unavailable")
    archive.verified_object(dest, entry["size"], entry["sha256"], row)


def unpack_tree(pack, stage):
    # Bound expansion and reject duplicate entries, traversal and symlinks.
    names = set()
    total = 0
    with zipfile.ZipFile(pack) as z:
        for info in z.infolist():
            name = info.filename
            require(name == info.orig_filename and name not in names
                    and stat.S_ISREG(info.external_attr >> 16)
                    and (name == archive.DATA + "LICENSE" or
                         (name.startswith(archive.DATA + "data/") and
                          archive.safe_name(name.removeprefix(archive.DATA + "data/")))),
                    "invalid Release CAS tree entry")
            names.add(name)
            total += info.file_size
            require(len(names) <= archive.MAX_DATA_FILES and total <= archive.MAX_DATA_BYTES,
                    "oversized Release CAS tree")
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, target.open("xb") as dst:
                remaining = info.file_size
                while chunk := src.read(min(1024 * 1024, remaining + 1)):
                    remaining -= len(chunk)
                    require(remaining >= 0, "Release CAS tree entry exceeds size")
                    dst.write(chunk)
                require(remaining == 0, "truncated Release CAS tree entry")


def restore_release(output, lock_path=LOCK, *, fetch=public_fetch):
    require(not os.path.lexists(output), "Release CAS destination already exists")
    lock = read_lock(lock_path)
    with tempfile.TemporaryDirectory(prefix=".release-cas-", dir=output.parent) as tmp:
        work = Path(tmp)
        name = manifest_name(lock_path)
        m = parse_manifest(fetch_manifest(name, work / "manifest", fetch), name, lock_path)
        stage = work / "snapshot"
        (stage / "inputs").mkdir(parents=True)
        (stage / LOCK.name).write_bytes(lock_path.read_bytes())
        for row in lock["sources"]:
            dest = stage / "inputs" / row["output"]
            fetch_object(m["sources"][row["output"]], dest, row, fetch)
            archive.screen_credentials(dest, row)
        tree_row = v2fly_row(lock)
        pack = work / "tree.zip"
        fetch_object(m["tree"], pack, tree_row, fetch)
        unpack_tree(pack, stage)
        archive.verify_restored(stage, lock_path)
        for path in archive.data_paths(stage / "domain-list-community").values():
            archive.screen_credentials(path, tree_row)
        require(not os.path.lexists(output), "Release CAS destination already exists")
        stage.rename(output)


def require_writer(env=None):
    env = os.environ if env is None else env
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == REPO
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW and bool(env.get("GH_TOKEN")),
            "Release CAS writes require trusted main workflow_dispatch")


def gh(*args):
    require_writer()
    return subprocess.check_output(["gh", *args], timeout=180)


def release_inventory():
    release = json.loads(gh("api", f"{API}/tags/{TAG}"))
    require(release["tag_name"] == TAG and release["draft"] is False
            and release["prerelease"] is True and type(release["id"]) is int,
            "unexpected CAS release metadata")
    pages = json.loads(gh("api", "--paginate", "--slurp",
                          f"{API}/{release['id']}/assets?per_page=100"))
    assets = {}
    for asset in (a for page in pages for a in page):
        name = asset["name"]
        require((OBJECT.fullmatch(name) or MANIFEST.fullmatch(name)) and name not in assets
                and type(asset["id"]) is int and type(asset["size"]) is int
                and asset["size"] >= 0, "unexpected CAS asset inventory")
        assets[name] = asset
    return assets


def asset_matches(asset, path):
    require(asset["state"] == "uploaded" and asset["size"] == path.stat().st_size
            and asset["digest"] == "sha256:" + archive.file_sha(path),
            "existing Release CAS asset differs; refusing overwrite")


def cleanup_orphans(assets, work, now, pending=()):
    work.mkdir()
    # All admitted lock manifests are retained. Only old unreferenced objects
    # (including failed upload stubs) may be removed; malformed manifests stop GC.
    protected = set(pending)
    for name, asset in assets.items():
        if MANIFEST.fullmatch(name):
            dest = work / name
            raw = fetch_manifest(name, dest)
            asset_matches(asset, dest)
            m = parse_manifest(raw, name)
            for entry in [*m["sources"].values(), m["tree"]]:
                obj = object_name(entry)
                require(obj in assets and assets[obj]["state"] == "uploaded"
                        and assets[obj]["size"] == entry["size"]
                        and assets[obj]["digest"] == "sha256:" + entry["sha256"],
                        "referenced CAS asset missing or corrupt; refusing GC")
                protected.add(obj)
    for name, asset in list(assets.items()):
        if OBJECT.fullmatch(name) and name not in protected:
            updated = datetime.fromisoformat(asset["updated_at"].replace("Z", "+00:00"))
            if now - updated >= timedelta(days=7):
                gh("api", "--method", "DELETE", f"{API}/assets/{asset['id']}")
                del assets[name]


def upload_snapshot(snapshot, lock_path=LOCK):
    require_writer()
    lock = archive.verify_restored(snapshot, lock_path)
    archive.validate_store_lock(lock)
    with tempfile.TemporaryDirectory(prefix="release-cas-write-") as tmp:
        work = Path(tmp)
        objects = {}
        def stage(path, row):
            archive.screen_credentials(path, row)
            entry = identity(path)
            name = object_name(entry)
            if name not in objects:
                target = work / name
                shutil.copyfile(path, target)
                archive.verified_object(target, entry["size"], entry["sha256"], row)
                objects[name] = target
            return entry
        rows = {r["output"]: stage(snapshot / "inputs" / r["output"], r)
                for r in lock["sources"]}
        tree = work / "tree.zip"
        paths = archive.data_paths(snapshot / "domain-list-community")
        with zipfile.ZipFile(tree, "w") as z:
            for name, path in sorted(paths.items()):
                archive.screen_credentials(path, v2fly_row(lock))
                archive.write_entry(z, name, path)
        tree_entry = identity(tree)
        valid_entry(tree_entry, MAX_PACK)
        # Verify the encoded tree before any remote writes or manifest publication.
        checked = work / "checked-tree"
        checked.mkdir()
        unpack_tree(tree, checked)
        archive.verify_data_tree(lock, checked / "domain-list-community")
        tree_name = object_name(tree_entry)
        if tree_name not in objects:
            tree.rename(work / tree_name)
            objects[tree_name] = work / tree_name
        name = manifest_name(lock_path)
        manifest = work / name
        manifest.write_bytes(canonical(dict(schema=1, lock_sha256=archive.file_sha(lock_path),
                                            sources=rows, tree=tree_entry)))
        parse_manifest(manifest.read_bytes(), name, lock_path)
        status = public_http_status(f"{API}/tags/{TAG}")
        if status == 404:
            gh("release", "create", TAG, "--repo", REPO, "--target", os.environ["GITHUB_SHA"],
               "--prerelease", "--latest=false", "--title", "Locked inputs CAS",
               "--notes", "Service storage only. Not a GeoSite distribution release.")
        else:
            require(status == 200, "CAS release lookup failed")
        assets = release_inventory()
        # Existing manifests must be read back without replacing assets, even
        # if a different zip compressor would produce another valid tree pack.
        if name in assets:
            restore_release(work / "readback", lock_path)
            cleanup_orphans(assets, work / "gc", datetime.now(timezone.utc))
            return
        # Validate/clean inventory before measuring capacity. Never delete
        # objects needed by the pending snapshot, even if previously orphaned.
        cleanup_orphans(assets, work / "gc", datetime.now(timezone.utc), objects)
        pending = {**objects, name: manifest}
        for n, path in pending.items():
            if n in assets:
                asset_matches(assets[n], path)
        new = {n: p for n, p in pending.items() if n not in assets}
        require(len(assets) + len(new) <= MAX_ASSETS and
                sum(a["size"] for a in assets.values()) +
                sum(p.stat().st_size for p in new.values()) <= MAX_TOTAL,
                "Release CAS capacity exceeded")
        # Manifest last; no clobber. Verify the bytes through public transport.
        for n, path in pending.items():
            if n in new:
                gh("release", "upload", TAG, str(path), "--repo", REPO)
            downloaded = work / "readback-asset"
            public_fetch(n, downloaded, path.stat().st_size)
            require(identity(downloaded) == identity(path), "Release CAS upload readback mismatch")
            downloaded.unlink()
        restore_release(work / "readback", lock_path)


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
    reviewed = read_lock()
    with tempfile.TemporaryDirectory(prefix="release-cas-seed-") as tmp:
        work = Path(tmp)
        lock_path = work / LOCK
        lock_path.parent.mkdir()
        if candidate:
            require(re.fullmatch(r"[0-9a-f]{40}", candidate), "candidate must be an exact commit SHA")
            lock_path.write_bytes(gh("api", "-H", "Accept: application/vnd.github.raw+json",
                                     f"repos/{REPO}/contents/{LOCK}?ref={candidate}"))
        else:
            lock_path.write_bytes(LOCK.read_bytes())
        lock = read_lock(lock_path)
        archive.validate_store_lock(lock)
        def registry(data):
            return {(r["name"], r["repository"], r["output"], r["asset"] is None)
                    for r in data["sources"]}
        require(registry(lock) == registry(reviewed), "candidate source registry changed")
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
