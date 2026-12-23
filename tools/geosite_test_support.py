"""Test support for exercising native reviewed-input archive/CAS commands."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

from locked_geosite_inputs import (LOCK, SnapshotIntegrityError, SnapshotMissing,
                                   fields, locked_cli, require,
                                   reviewed_tree_cli, v2fly_row)

DATA = "domain-list-community/"
LOCK_ENTRY = LOCK.name
MAX_DATA_BYTES = 16 * 1024 * 1024
STORE_MAX_BYTES = 2 * 1024 * 1024 * 1024


def file_sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def data_paths(tree):
    names = json.loads(reviewed_tree_cli("paths", tree))
    return {DATA + name: Path(tree) / name for name in names}


def data_digest(tree):
    return reviewed_tree_cli("digest", tree).strip()


def verify_data_tree(lock, tree):
    from locked_geosite_inputs import verify_data_tree as verify
    verify(lock, tree)


def checked_snapshot_result(result, raw):
    if result.returncode:
        if result.stdout:
            failure = json.loads(result.stdout)
            if failure["Reason"] == "snapshot_missing":
                raise SnapshotMissing(failure["Message"])
            lock = json.loads(raw)
            row = (v2fly_row(lock) if not failure["Source"] else
                   next(row for row in lock["sources"] if row["name"] == failure["Source"]))
            raise SnapshotIntegrityError(row, failure["Reason"], failure["Message"])
        require(False, result.stderr.decode().strip())
    return json.loads(raw)


def _native(mode, args, lock_path):
    raw = Path(lock_path).read_bytes()
    result = subprocess.run([locked_cli()[1], "reviewed-tree", mode, *map(str, args)],
                            input=raw, capture_output=True)
    return checked_snapshot_result(result, raw)


def create(inputs, tree, output, lock_path=LOCK):
    require(not os.path.lexists(output), "archive destination already exists")
    _native("archive-create", [inputs, tree, lock_path, output], lock_path)


def restore(archive, output, lock_path=LOCK):
    require(not os.path.lexists(output), "restore destination already exists")
    _native("restore-archive", [archive, output], lock_path)


def verify_restored(snapshot, lock_path=LOCK, *, stage_tree=None):
    args = [snapshot] if stage_tree is None else [snapshot, stage_tree]
    return _native("snapshot", args, lock_path)


def store_manifest_path(store, lock_path):
    return Path(store) / "manifests" / (file_sha(lock_path) + ".json")


def store_size(store):
    total = 0
    for folder in ("objects", "manifests"):
        for path in (Path(store) / folder).iterdir():
            require(path.is_file() and not path.is_symlink(), "invalid durable store entry")
            total += path.stat().st_size
    return total


def ingest_store(archive, store, lock_path=LOCK):
    return _native("ingest-archive", [archive, store], lock_path)


def restore_store(store, output, lock_path=LOCK):
    return _native("restore-store", [store, output], lock_path)


# Release CAS tests must exercise the Go transport, never a Python runtime facade.
CAS_REPO = "SpeedeMiner/Geosite-ru-light"
CAS_TAG = "locked-inputs-cas"
CAS_API = f"repos/{CAS_REPO}/releases"
CAS_WORKFLOW = f"{CAS_REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main"
CAS_MAX_PACK = MAX_DATA_BYTES + 2 * 1024 * 1024


def restore_release(output, lock_path):
    return _native("restore-release", [output], lock_path)


def upload_snapshot(snapshot, lock_path):
    return _native("release-pack-publish", [snapshot], lock_path)


def seed_release(lock_path, candidate=""):
    result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-seed",
                             str(lock_path), candidate], capture_output=True)
    require(result.returncode == 0, result.stderr.decode().strip())
    return result.stdout


def _encode_varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def _encode_message(field, value):
    return _encode_varint(field * 8 + 2) + _encode_varint(len(value)) + value


def site(name, entries):
    result = _encode_message(1, name.encode())
    for kind, host, extra in entries:
        result += _encode_message(2, b"\x08" + _encode_varint(kind) + _encode_message(2, host.encode()) + extra)
    return _encode_message(1, result)


def legacy_parse_dat(dat):
    import re
    category_re = re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*")
    domain_fields = {2: "domain_suffix", 3: "domain"}
    categories = {}
    for _, raw_site in fields(dat.read_bytes(), {1: 2}):
        category = None
        rules = {field: set() for field in domain_fields.values()}
        for number, value in fields(raw_site, {1: 2, 2: 2}):
            if number == 1:
                if category is not None:
                    raise ValueError("duplicate category name field")
                category = value.decode("ascii")
                continue
            row = list(fields(value, {1: 0, 2: 2}))
            domain = dict(row)
            field = domain_fields.get(domain.get(1, 0))
            host = domain.get(2, b"").decode("utf-8")
            if len(domain) != len(row) or field is None or not host:
                raise ValueError(f"invalid or unsupported GeoSite rule in {category}: {host!r}")
            if host in rules[field]:
                raise ValueError(f"duplicate {field} rule in {category}: {host!r}")
            rules[field].add(host)
        if category is None or not category_re.fullmatch(category) or category in categories:
            raise ValueError(f"invalid or duplicate GeoSite category: {category!r}")
        if not any(rules.values()):
            raise ValueError(f"empty GeoSite category: {category}")
        categories[category] = {field: sorted(hosts) for field, hosts in rules.items() if hosts}
    if not {"RU", "BLOCK"} <= categories.keys():
        raise ValueError("GeoSite Light DAT must contain RU and BLOCK")
    return categories
