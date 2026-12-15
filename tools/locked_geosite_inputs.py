"""Validate and materialize reviewed GeoSite inputs from pinned URLs or local bytes."""
import json
from functools import lru_cache
import os
from pathlib import Path
import re
import shutil
import sys
import subprocess
import tempfile

from fetch_geosite_sources import (Source, sources, diagnostic, transfer_reason,
                                   public_http_status, TransferError, SnapshotMissing, SnapshotIntegrityError)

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


@lru_cache(maxsize=1)
def locked_cli():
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


def verify_tree(lock, tree=Path("domain-list-community")):
    """Require checked-out source data to be exactly the tracked tree."""
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tree), *args], text=True).strip()
    require(git("rev-parse", "HEAD") == lock["domain_list_community"]["revision"],
            "v2fly checkout revision does not match input lock")
    require(not git("status", "--porcelain", "--untracked-files=all", "--ignored", "--", "data"),
            "v2fly data contains modified or untracked files")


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
        from geosite_input_archive import verify_data_tree
        lock = read_lock()
        verify_data_tree(lock, tree)
        return lock["domain_list_community"]["revision"]
    return subprocess.check_output(["git", "-C", str(tree), "rev-parse", "HEAD"],
                                   text=True).strip()


def checkout_pinned_tree(lock, tree):
    revision = lock["domain_list_community"]["revision"]
    subprocess.run(["git", "init", "--quiet", str(tree)], check=True, timeout=30)
    try:
        subprocess.run(["git", "-C", str(tree), "fetch", "--depth=1", "--no-tags",
                        "https://github.com/v2fly/domain-list-community.git", revision],
                       check=True, timeout=180, capture_output=True)
    except subprocess.SubprocessError as exc:
        # Git transport alone cannot reliably distinguish a missing object
        # from a network failure. Probe the exact revision, not a floating ref.
        status = public_http_status("repos/v2fly/domain-list-community/commits/" + revision)
        raise TransferError(getattr(exc, "returncode", 1), status if status >= 400 else 0) from None
    subprocess.run(["git", "-C", str(tree), "checkout", "--detach", "FETCH_HEAD"],
                   check=True, timeout=90)
    verify_tree(lock, tree)


def prepare_reviewed(lock, inputs, *, snapshot=None, store=None, release=False, require_durable=False,
                     checkout=checkout_pinned_tree):
    """Resolve the exact reviewed set, never live/LKG, including the v2fly tree.

    Missing snapshots may fall through; present invalid snapshots are fatal.
    A changed lock requires a readback from the persistent store itself.
    """
    from geosite_input_archive import restore_store, verify_restored, verify_data_tree
    import zipfile

    def restore_durable(destination):
        if store is not None:  # explicit local/offline rehearsal backend
            restore_store(store, destination)
        else:
            from github_release_cas import restore_release
            restore_release(destination)

    tree = Path("domain-list-community")
    tree_row = v2fly_row(lock)
    require({(s.name, s.output.as_posix()) for s in inputs} ==
            {(r["name"], r["output"]) for r in lock["sources"]} and
            len(inputs) == len(lock["sources"]), "lock does not match configured build inputs")
    require(not os.path.lexists(tree), "reviewed tree destination already exists")

    def reject(exc, method):
        row = exc.row if isinstance(exc, SnapshotIntegrityError) else tree_row
        reason = exc.reason if isinstance(exc, SnapshotIntegrityError) else "archive_invalid"
        diagnostic(row, method, reason, mode="locked")

    def install(source, method):
        from geosite_input_archive import data_paths
        with tempfile.TemporaryDirectory(prefix=".geosite-tree-", dir=".") as tmp:
            staged_tree = Path(tmp) / "tree"
            try:
                verify_restored(source)
                original = source / "domain-list-community"
                for p in data_paths(original).values():
                    dest = staged_tree / p.relative_to(original)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(p, dest)
                verify_data_tree(lock, staged_tree)
            except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile) as exc:
                reject(exc, method)
                raise
            materialize(lock, inputs, source / "inputs", method=method)
            staged_tree.rename(tree)
        diagnostic(tree_row, method, "verified", mode="locked")

    with tempfile.TemporaryDirectory(prefix=".geosite-reviewed-", dir=".") as tmp:
        durable = Path(tmp) / "durable"
        # For a changed lock, a local snapshot alone cannot satisfy approval.
        # The persistent store must be independently read back first.
        if require_durable:
            if store is None and not release:
                diagnostic(tree_row, "durable_storage", "snapshot_missing", mode="locked")
                raise ValueError("new lock requires durable snapshot")
            try:
                restore_durable(durable)
            except SnapshotMissing:
                diagnostic(tree_row, "durable_storage", "snapshot_missing", mode="locked")
                raise
            except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile) as exc:
                reject(exc, "durable_storage")
                raise
        if snapshot is not None:
            if os.path.lexists(snapshot):
                install(snapshot, "local_snapshot")
                return
            diagnostic(tree_row, "local_snapshot", "snapshot_missing", mode="locked")
        if store is not None or release:
            if not require_durable:
                try:
                    restore_durable(durable)
                except SnapshotMissing:
                    diagnostic(tree_row, "durable_storage", "snapshot_missing", mode="locked")
                except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile) as exc:
                    reject(exc, "durable_storage")
                    raise
            if durable.is_dir():
                install(durable, "durable_storage")
                return
        else:
            diagnostic(tree_row, "durable_storage", "snapshot_missing", mode="locked")
        require(not require_durable, "new lock requires durable snapshot")
        staged_tree = Path(tmp) / "upstream-tree"
        try:
            checkout(lock, staged_tree)
            verify_data_tree(lock, staged_tree)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            reason = exc.reason if isinstance(exc, SnapshotIntegrityError) else transfer_reason(exc, tree_row)
            diagnostic(tree_row, "pinned_upstream", reason, mode="locked")
            raise
        diagnostic(tree_row, "pinned_upstream", "verified", mode="locked")
        materialize(lock, inputs)
        staged_tree.rename(tree)


def live_report(lock, inputs, revision, report=REPORT):
    """Record observations only. A live report must not authorize a release."""
    import csv
    with Path("geosite_RU_source_fetch.tsv").open() as f:
        observed = {row["source"]: row for row in csv.DictReader(f, delimiter="\t")}
    expected = {r["name"]: r["sha256"] for r in lock["sources"]}
    report.write_text(json.dumps({
        "schema": 1, "mode": "discovery", "domain_list_community_revision": revision,
        "tree_changed": revision != lock["domain_list_community"]["revision"],
        "sources": [
            {"name": s.name, "url": s.url, "output": s.output.as_posix(),
             "size": s.output.stat().st_size, "changed": observed[s.name]["sha256"] != expected[s.name],
             **observed[s.name]}
            for s in inputs
        ],
    }, indent=2) + "\n")


def offline_sources(lock):
    return [Source(row["name"], row["url"], Path(row["output"]), 0) for row in lock["sources"]]


if __name__ == "__main__":
    try:
        mode, *args = sys.argv[1:]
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
            from geosite_input_archive import verify_data_tree

            verify_tree(lock)
            if "archive_tree_sha256" in lock["domain_list_community"]:
                verify_data_tree(lock, Path("domain-list-community"))
            materialize(lock, sources() if not args else offline_sources(lock),
                        Path(args[0]) if args else None)
        elif mode == "materialize-archive" and len(args) == 1:
            from geosite_input_archive import verify_data_tree

            snapshot = Path(args[0])
            require((snapshot / LOCK.name).read_bytes() == LOCK.read_bytes(),
                    "restored snapshot uses a different input lock")
            # The compiler consumes the local tree, not the one in the snapshot directory.
            verify_data_tree(lock, Path("domain-list-community"))
            materialize(lock, offline_sources(lock), snapshot / "inputs")
        elif mode == "discovery-report" and len(args) == 1 and re.fullmatch(r"[a-f0-9]{40}", args[0]):
            live_report(lock, sources(), args[0])
        else:
            raise ValueError("use ref, prepare-reviewed [--require-durable], materialize [payloads-dir], materialize-archive RESTORED_DIR, or discovery-report V2FLY_SHA")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"GeoSite input lock: {error}", file=sys.stderr)
        sys.exit(1)
