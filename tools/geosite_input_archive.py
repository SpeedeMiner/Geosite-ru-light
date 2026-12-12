"""Pack and verify reviewed GeoSite inputs for private offline storage."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

from locked_geosite_inputs import (LOCK, read_lock, require, verify_tree, v2fly_row,
                                   SnapshotMissing, SnapshotIntegrityError, check_snapshot)

DATA = "domain-list-community/"
PAYLOAD = "inputs/"
LOCK_ENTRY = LOCK.name
FILE = re.compile(r"[a-zA-Z0-9_!.-]+")
MAX_DATA_FILES = 4096
MAX_DATA_BYTES = 16 * 1024 * 1024


def safe_name(name):
    return FILE.fullmatch(name) and name not in {".", ".."}


def expected_inputs(lock):
    return {PAYLOAD + r["output"]: r for r in lock["sources"]}


def data_paths(tree):
    require(tree.is_dir() and not tree.is_symlink(), "invalid v2fly tree directory")
    data = tree / "data"
    require(data.is_dir() and not data.is_symlink(), "missing or invalid v2fly data directory")
    paths = {DATA + "LICENSE": tree / "LICENSE"}
    for p in data.iterdir():
        require(safe_name(p.name), f"invalid v2fly filename: {p.name}")
        paths[DATA + "data/" + p.name] = p
    require(1 < len(paths) <= MAX_DATA_FILES, "invalid number of v2fly files")
    return paths


def data_digest(tree):
    """Bind relative filenames, exact sizes and bytes, including v2fly LICENSE."""
    h = hashlib.sha256(b"geosite-v2fly-data-v1\n")
    total = 0
    for name, path in sorted(data_paths(tree).items()):
        require(path.is_file() and not path.is_symlink(), f"not a regular file: {name}")
        size = path.stat().st_size
        total += size
        require(total <= MAX_DATA_BYTES, "v2fly data too large")
        content = path.read_bytes()
        require(len(content) == size, f"v2fly data changed while hashing: {name}")
        h.update(f"{name}\0{size}\0{hashlib.sha256(content).hexdigest()}\n".encode("ascii"))
    return h.hexdigest()


def verify_data_tree(lock, tree):
    expected = lock["domain_list_community"].get("archive_tree_sha256")
    row = v2fly_row(lock)
    try:
        actual = data_digest(tree)
    except (ValueError, OSError) as exc:
        raise SnapshotIntegrityError(row, "archive_invalid", "invalid v2fly archive tree") from exc
    check_snapshot(row, expected and actual == expected, "checksum_mismatch",
                   "v2fly data archive fingerprint mismatch")


def write_entry(z, name, path):
    require(path.is_file() and not path.is_symlink(), f"not a regular file: {name}")
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    with path.open("rb") as source, z.open(info, "w") as dest:
        shutil.copyfileobj(source, dest)


def allowed_entries(z, lock, lock_path):
    payloads = expected_inputs(lock)
    names, data_size, data_count = set(), 0, 0
    for info in z.infolist():
        name = info.filename
        require(name == info.orig_filename and name not in names and
                stat.S_ISREG(info.external_attr >> 16), f"invalid or duplicate archive entry: {name!r}")
        names.add(name)
        if name == LOCK_ENTRY:
            require(info.file_size == lock_path.stat().st_size, "archive lock size mismatch")
        elif name in payloads:
            require(info.file_size == payloads[name]["size"], f"archive payload size mismatch: {name}")
        elif name == DATA + "LICENSE" or (name.startswith(DATA + "data/") and
                                         safe_name(name.removeprefix(DATA + "data/"))):
            data_size += info.file_size
            data_count += 1
            require(data_size <= MAX_DATA_BYTES and data_count <= MAX_DATA_FILES, "oversized v2fly archive")
        else:
            raise ValueError(f"unexpected archive entry: {name!r}")
    require({LOCK_ENTRY, DATA + "LICENSE", *payloads} <= names and data_count > 1,
            "incomplete archive")


def verify_archive(archive, stage, lock_path, lock):
    payloads = expected_inputs(lock)
    with zipfile.ZipFile(archive) as z:
        allowed_entries(z, lock, lock_path)
        for info in z.infolist():
            p = stage / info.filename
            p.parent.mkdir(exist_ok=True, parents=True)
            h = hashlib.sha256()
            with z.open(info) as src, p.open("xb") as dest:
                remaining = info.file_size
                while chunk := src.read(min(1024 * 1024, remaining + 1)):
                    remaining -= len(chunk)
                    require(remaining >= 0, f"entry exceeds declared size: {info.filename}")
                    h.update(chunk)
                    dest.write(chunk)
                require(remaining == 0, f"truncated archive entry: {info.filename}")
            if info.filename in payloads:
                require(h.hexdigest() == payloads[info.filename]["sha256"],
                        f"archive payload SHA-256 mismatch: {info.filename}")
    require((stage / LOCK_ENTRY).read_bytes() == lock_path.read_bytes(), "archive lock differs from reviewed lock")
    verify_data_tree(lock, stage / "domain-list-community")


def create(inputs, tree, output, lock_path=LOCK):
    require(not os.path.lexists(output), "archive destination already exists")
    lock = read_lock(lock_path)
    if (tree / ".git").exists():
        verify_tree(lock, tree)
    verify_data_tree(lock, tree)
    paths = {LOCK_ENTRY: lock_path, **data_paths(tree)}
    for name, row in expected_inputs(lock).items():
        p = inputs / row["output"]
        require(p.stat().st_size == row["size"], f"input size mismatch: {name}")
        paths[name] = p
    with tempfile.TemporaryDirectory(prefix=".geosite-archive-", dir=output.parent) as tmp:
        stage = Path(tmp)
        archive = stage / "archive.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for name, p in sorted(paths.items()):
                write_entry(z, name, p)
        verify_archive(archive, stage / "verify", lock_path, lock)
        os.link(archive, output)


def restore(archive, output, lock_path=LOCK):
    require(not os.path.lexists(output), "restore destination already exists")
    lock = read_lock(lock_path)
    with tempfile.TemporaryDirectory(prefix=".geosite-restore-", dir=output.parent) as tmp:
        stage = Path(tmp) / "verified"
        verify_archive(archive, stage, lock_path, lock)
        require(not os.path.lexists(output), "restore destination already exists")
        stage.rename(output)



# Persistent private store: one object per SHA-256, one manifest per exact
# reviewed lock. A manifest is published last. No automatic eviction: old
# reviewed locks remain reproducible until an explicit retention decision.
STORE_MAX_BYTES = 2 * 1024 * 1024 * 1024
STORE_MAX_MANIFEST = 4 * 1024 * 1024


def verify_restored(snapshot, lock_path=LOCK):
    lock = read_lock(lock_path)
    require(snapshot.is_dir() and not snapshot.is_symlink(), "invalid snapshot directory")
    p = snapshot / LOCK_ENTRY
    require(p.is_file() and not p.is_symlink() and p.stat().st_size == lock_path.stat().st_size
            and p.read_bytes() == lock_path.read_bytes(),
            "restored snapshot uses a different input lock")
    for name, row in expected_inputs(lock).items():
        p = snapshot / name
        check_snapshot(row, p.is_file() and not p.is_symlink() and not p.parent.is_symlink(),
                       "archive_invalid", f"missing snapshot payload: {name}")
        check_snapshot(row, p.stat().st_size == row["size"], "checksum_mismatch",
                       f"snapshot size mismatch: {name}")
        check_snapshot(row, file_sha(p) == row["sha256"], "checksum_mismatch",
                       f"snapshot SHA-256 mismatch: {name}")
    verify_data_tree(lock, snapshot / "domain-list-community")
    return lock


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_store_lock(lock):
    # Do not serialize arbitrary metadata (including embedded credentials).
    require(set(lock) == {"schema", "sources", "domain_list_community"}, "unexpected lock fields")
    require(0 < len(lock["sources"]) <= 64 and
            sum(row["size"] for row in lock["sources"]) <= 256 * 1024 * 1024,
            "durable lock inventory exceeds limits")
    require(set(lock["domain_list_community"]) == {"repository", "revision", "archive_tree_sha256"},
            "unexpected tree lock fields")
    for row in lock["sources"]:
        require(set(row) == {"name", "output", "size", "sha256", "repository", "revision", "url", "asset"},
                "unexpected source lock fields")
        require(row["asset"] is None or set(row["asset"]) == {"id", "size", "digest", "tag"},
                "unexpected asset lock fields")


# Bounded, conservative screening, not a claim that arbitrary payloads
# cannot contain an unknown credential format. Never print a match.
CREDENTIAL_SIGNATURE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]{0,32} )?PRIVATE KEY-----"
    rb"|(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,255}"
    rb"|github_pat_[A-Za-z0-9_]{30,255}|AKIA[A-Z0-9]{16})(?![A-Za-z0-9_])")


def screen_credentials(path, row):
    tail = b""
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            block = tail + chunk
            check_snapshot(row, not CREDENTIAL_SIGNATURE.search(block), "archive_invalid",
                           "credential signature found in reviewed archive; refusing storage")
            tail = block[-512:]


def sync_file(path):
    with path.open("rb") as stream:
        os.fsync(stream.fileno())


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def store_manifest_path(store, lock_path):
    return store / "manifests" / (file_sha(lock_path) + ".json")


def private_dir(path):
    require(path.is_dir() and not path.is_symlink() and not (path.stat().st_mode & 0o077),
            f"private non-symlink directory required: {path}")


def store_dirs(store, *, initialize=False):
    if initialize:
        # Require the owner-provisioned mount/parent to exist. Never create
        # a hierarchy that could masquerade as an absent persistent mount.
        require(store.parent.is_dir(), "durable store parent is not provisioned")
        store.mkdir(mode=0o700, exist_ok=True)
    private_dir(store)
    for name in ("objects", "manifests"):
        p = store / name
        if initialize:
            p.mkdir(mode=0o700, exist_ok=True)
        private_dir(p)


def store_size(store):
    total = 0
    for folder in ("objects", "manifests"):
        for p in (store / folder).iterdir():
            require(p.is_file() and not p.is_symlink(), "invalid durable store entry")
            total += p.stat().st_size
    return total


def verified_object(path, size, sha, row):
    check_snapshot(row, path.is_file() and not path.is_symlink(),
                   "archive_invalid", f"missing durable object: {sha}")
    check_snapshot(row, path.stat().st_size == size, "checksum_mismatch",
                   f"durable object size mismatch: {sha}")
    check_snapshot(row, file_sha(path) == sha, "checksum_mismatch",
                   f"durable object SHA-256 mismatch: {sha}")


def manifest_for(snapshot, lock_path):
    lock = verify_restored(snapshot, lock_path)
    validate_store_lock(lock)
    paths = {name: snapshot / name for name in expected_inputs(lock)}
    paths.update(data_paths(snapshot / "domain-list-community"))
    entries = {name: dict(size=p.stat().st_size, sha256=file_sha(p))
               for name, p in sorted(paths.items())}
    return dict(schema=1, lock_sha256=file_sha(lock_path), lock=lock, entries=entries), paths


def ingest_store(archive, store, lock_path=LOCK):
    """Ingest an independently verified archive into an owner-private mount.

    The caller is responsible for authorization to retain these upstream bytes;
    this command never uploads them or accepts credentials as manifest fields.
    """
    import fcntl
    validate_store_lock(read_lock(lock_path))
    store_dirs(store, initialize=True)
    sync_dir(store.parent)
    sync_dir(store)
    fd = os.open(store / ".writer.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a+b") as writer:
        require(stat.S_ISREG(os.fstat(writer.fileno()).st_mode), "invalid store writer lock")
        fcntl.flock(writer, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(prefix="geosite-ingest-") as tmp:
            snapshot = Path(tmp) / "snapshot"
            restore(archive, snapshot, lock_path)
            manifest, paths = manifest_for(snapshot, lock_path)
            raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
            require(len(raw) <= STORE_MAX_MANIFEST, "durable manifest too large")
            target = store_manifest_path(store, lock_path)
            if os.path.lexists(target):
                require(target.is_file() and not target.is_symlink() and target.read_bytes() == raw,
                        "durable manifest differs")
            pending = {}
            lock = manifest["lock"]
            rows = expected_inputs(lock)
            for name, entry in manifest["entries"].items():
                row = rows.get(name, v2fly_row(lock))
                sha, size = entry["sha256"], entry["size"]
                p = store / "objects" / sha
                if os.path.lexists(p):
                    verified_object(p, size, sha, row)
                else:
                    pending[sha] = (paths[name], size, row)
            growth = sum(size for _, size, _ in pending.values()) + (0 if target.exists() else len(raw))
            require(store_size(store) + growth <= STORE_MAX_BYTES, "durable store capacity exceeded")
            # Screen the exact reviewed corpus before adding any objects.
            scanned = set()
            for name, entry in manifest["entries"].items():
                if entry["sha256"] not in scanned:
                    screen_credentials(paths[name], rows.get(name, v2fly_row(lock)))
                    scanned.add(entry["sha256"])
            for sha, (source, size, row) in pending.items():
                # Stage in the destination directory. If killed, orphan
                # staging files count against the store cap on the next ingest.
                fd, name = tempfile.mkstemp(prefix=".pending-", dir=store / "objects")
                os.close(fd)
                p = Path(name)
                try:
                    shutil.copyfile(source, p)
                    verified_object(p, size, sha, row)
                    os.chmod(p, 0o600)
                    sync_file(p)
                    os.link(p, store / "objects" / sha)
                finally:
                    p.unlink(missing_ok=True)
            sync_dir(store / "objects")
            if not target.exists():
                fd, name = tempfile.mkstemp(prefix=".pending-", dir=store / "manifests")
                os.close(fd)
                p = Path(name)
                try:
                    p.write_bytes(raw)
                    os.chmod(p, 0o600)
                    sync_file(p)
                    os.link(p, target)
                finally:
                    p.unlink(missing_ok=True)
            sync_dir(store / "manifests")
            # Verify through the reader, including all reconstructed bytes.
            restore_store(store, Path(tmp) / "readback", lock_path)


def restore_store(store, output, lock_path=LOCK):
    """Restore one exact lock; only absence of its manifest is a cache miss.

    A present but corrupt manifest/object is a fatal integrity failure.
    """
    if not os.path.lexists(store):
        raise SnapshotMissing("durable storage directory missing")
    store_dirs(store)
    target = store_manifest_path(store, lock_path)
    if not os.path.lexists(target):
        raise SnapshotMissing("durable snapshot missing for reviewed lock")
    require(target.is_file() and not target.is_symlink() and
            0 < target.stat().st_size <= STORE_MAX_MANIFEST, "invalid durable manifest")
    manifest = json.loads(target.read_text())
    lock = read_lock(lock_path)
    validate_store_lock(lock)
    require(isinstance(manifest, dict) and set(manifest) == {"schema", "lock_sha256", "lock", "entries"}
            and manifest.get("schema") == 1 and manifest.get("lock_sha256") == file_sha(lock_path)
            and manifest.get("lock") == lock, "durable manifest lock mismatch")
    require(target.read_bytes() == (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode(),
            "noncanonical durable manifest")
    entries = manifest["entries"]
    inputs = expected_inputs(lock)
    require(isinstance(entries, dict), "invalid durable inventory")
    for name, row in inputs.items():
        check_snapshot(row, name in entries, "archive_invalid", "missing durable manifest entry: " + name)
    require(DATA + "LICENSE" in entries, "incomplete durable manifest")
    require(len(entries) <= MAX_DATA_FILES + len(inputs), "oversized durable inventory")
    data_bytes = 0
    for name, entry in entries.items():
        row = inputs.get(name, v2fly_row(lock))
        check_snapshot(row, isinstance(entry, dict) and set(entry) == {"sha256", "size"},
                       "archive_invalid", "invalid durable entry fields: " + name)
        sha, size = entry["sha256"], entry["size"]
        check_snapshot(row, isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) and
                       type(size) is int and 0 <= size <= STORE_MAX_BYTES,
                       "archive_invalid", "invalid durable entry identity: " + name)
        if name in inputs:
            check_snapshot(row, sha == row["sha256"] and size == row["size"],
                           "checksum_mismatch", "durable manifest payload mismatch: " + name)
        else:
            require(name == DATA + "LICENSE" or
                    (name.startswith(DATA + "data/") and safe_name(name.removeprefix(DATA + "data/"))),
                    "unexpected durable entry: " + name)
            data_bytes += size
            require(data_bytes <= MAX_DATA_BYTES, "oversized durable v2fly tree")
    require(not os.path.lexists(output), "restore destination already exists")
    with tempfile.TemporaryDirectory(prefix=".geosite-durable-", dir=output.parent) as tmp:
        stage = Path(tmp) / "verified"
        stage.mkdir()
        (stage / LOCK_ENTRY).write_bytes(lock_path.read_bytes())
        scanned = set()
        for name, entry in entries.items():
            source = store / "objects" / entry["sha256"]
            row = inputs.get(name, v2fly_row(lock))
            verified_object(source, entry["size"], entry["sha256"], row)
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
            verified_object(dest, entry["size"], entry["sha256"], row)
            if entry["sha256"] not in scanned:
                screen_credentials(dest, row)
                scanned.add(entry["sha256"])
        verify_restored(stage, lock_path)
        require(not os.path.lexists(output), "restore destination already exists")
        stage.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=LOCK)
    modes = parser.add_subparsers(dest="mode", required=True)
    fingerprint = modes.add_parser("fingerprint")
    fingerprint.add_argument("v2fly_checkout", type=Path)
    pack = modes.add_parser("create")
    pack.add_argument("inputs", type=Path)
    pack.add_argument("v2fly_checkout", type=Path)
    pack.add_argument("archive", type=Path)
    unpack = modes.add_parser("restore")
    unpack.add_argument("archive", type=Path)
    unpack.add_argument("destination", type=Path)
    ingest = modes.add_parser("ingest-store")
    ingest.add_argument("archive", type=Path)
    ingest.add_argument("store", type=Path)
    stored = modes.add_parser("restore-store")
    stored.add_argument("store", type=Path)
    stored.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "fingerprint":
            verify_tree(read_lock(args.lock), args.v2fly_checkout)
            print(data_digest(args.v2fly_checkout))
        elif args.mode == "create":
            create(args.inputs, args.v2fly_checkout, args.archive, args.lock)
        elif args.mode == "ingest-store":
            ingest_store(args.archive, args.store, args.lock)
        elif args.mode == "restore-store":
            restore_store(args.store, args.destination, args.lock)
        else:
            restore(args.archive, args.destination, args.lock)
    except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile,
            RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"GeoSite input archive: {exc}\n")


if __name__ == "__main__":
    main()
