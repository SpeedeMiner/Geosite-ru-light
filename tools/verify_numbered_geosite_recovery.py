"""Prove an archived numbered GeoSite candidate and a prior published release are recoverable."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

from fetch_geosite_sources import digest
from geosite_input_archive import create
from locked_geosite_inputs import LOCK, require
from stage_geosite_rollback import CHECK, DAT, NAMES, REGISTRY, numbered_cli

RECEIPT = "geosite_numbered_recovery.json"
def selection(tag, sha, previous):
    numbered_cli("selection", tag, sha, previous)


def asset_pins(folder):
    return json.loads(numbered_cli("pins", folder))


def replay(root, snapshot, work):
    print(numbered_cli("replay-work", root, snapshot, work), end="")


def replay_current():
    print(numbered_cli("replay-current"), end="")


def rehearse_current_cas(rolling, floor, report):
    """Real-input, disposable CAS and full no-op promotion validation.

    No candidates, state, receipts or transaction refs are created remotely.
    The private temporary store is not proof of operational persistence.
    Only the digest-only rehearsal report leaves the temporary directory.
    """
    from apply_auto_promotion import validate_build, seal_bundle
    from geosite_input_archive import ingest_store, store_size, store_manifest_path
    from locked_geosite_inputs import read_lock

    root = Path.cwd()
    require(not os.path.lexists(report), "rehearsal report already exists")
    rolling, floor, report = rolling.resolve(), floor.resolve(), report.resolve()
    lock = read_lock()
    binary_names = {DAT}
    binary_names.update(p.name for p in root.glob("geosite_*.srs"))
    binary_names.update(p.name for p in root.glob("geosite_*.mrs"))
    require(len(binary_names) == 37, "expected all 37 runtime binaries")
    expected = {n: digest(root/n) for n in sorted(binary_names)}
    require(digest(rolling) == expected[DAT],
            "no-op promotion rehearsal requires identical reviewed and rolling DAT")
    evidence = dict(schema=1, authorization=False, mode="read_only_noop_promotion_rehearsal",
                    persistence_verified=False, lock_sha256=digest(LOCK),
                    source_sha=os.getenv("GITHUB_SHA"), status="failed")
    try:
        with tempfile.TemporaryDirectory(prefix="geosite-cas-rehearsal-") as directory:
            tmp = Path(directory)
            archive, store, work = tmp/"inputs.zip", tmp/"store", tmp/"work"
            create(root, root/"domain-list-community", archive)
            ingest_store(archive, store)
            archive.unlink()  # replay from CAS only, not the seed ZIP
            evidence["store_bytes"] = store_size(store)
            evidence["manifest_sha256"] = digest(store_manifest_path(store, LOCK))
            receipt = tmp/"noop.json"
            receipt.write_text(json.dumps(dict(schema_version=1, blocked_by_cap=False,
                                               promotions=[], exclusions=[]))+"\n")
            diagnostics = tmp/"diagnostics.jsonl"
            old_env = os.environ.copy()
            subprocess.run(["git", "worktree", "add", "--detach", str(work), "HEAD"],
                           check=True, timeout=60)
            try:
                os.environ.pop("GH_TOKEN", None)
                os.environ.pop("GITHUB_TOKEN", None)
                os.environ.pop("GEOSITE_LOCKED_SNAPSHOT_DIR", None)
                os.environ.update(GEOSITE_DURABLE_INPUT_DIR=str(store),
                                  GEOSITE_INPUT_DIAGNOSTICS=str(diagnostics))
                dat = validate_build(work, rolling, floor, receipt, require_durable=True)
                bundle_hash = seal_bundle(work, tmp, dat)
                seen = [json.loads(line) for line in diagnostics.read_text().splitlines()]
                wanted = {r["name"]: (r["revision"], r["sha256"]) for r in lock["sources"]}
                tree = lock["domain_list_community"]
                wanted["v2fly"] = (tree["revision"], tree["archive_tree_sha256"])
                require(len(seen) == len(wanted) and
                        all(row["mode"] == "locked" and row["fetch_method"] == "durable_storage"
                            and row["failure_reason"] == "verified" for row in seen) and
                        {row["source"]: (row["revision"], row["expected_digest"]) for row in seen} == wanted,
                        "rehearsal did not use exact CAS inputs exclusively")
                actual = {n: digest(tmp/"validated-bundle"/n) for n in expected}
                require(actual == expected, "CAS replay runtime binary mismatch")
                evidence.update(status="passed", verified_sources=len(seen), upstream_input_fetches=0,
                                validated_bundle_sha256=bundle_hash, dat_sha256=dat,
                                binaries=actual, diagnostic_receipts=seen)
            finally:
                os.environ.clear()
                os.environ.update(old_env)
                subprocess.run(["git", "worktree", "remove", "--force", str(work)],
                               check=True, timeout=60)
    finally:
        report.write_text(json.dumps(evidence, sort_keys=True, indent=2)+"\n")
    print("CAS_REHEARSAL all reviewed inputs restored from disposable CAS; "
          "full no-op promotion validation and 37/37 binary equality passed; authorization=false")


def check(tag, sha, previous, report, previous_files=None):
    args = ["check", tag, sha, previous, report]
    if previous_files is not None:
        args.extend(["--previous-files", previous_files])
    print(numbered_cli(*args), end="")


def verify_receipt(tag, sha, previous, bundle, expected_receipt_sha, receipt_path):
    numbered_cli("verify-receipt", tag, sha, previous, bundle, expected_receipt_sha,
                 receipt_path, REGISTRY, LOCK)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("replay-current", help="verify current locked assets without a release receipt")
    rehearsal = modes.add_parser("rehearse-current-cas")
    rehearsal.add_argument("rolling", type=Path)
    rehearsal.add_argument("floor", type=Path)
    rehearsal.add_argument("report", type=Path)
    preflight = modes.add_parser("check")
    publish = modes.add_parser("verify-receipt")
    for mode in (preflight, publish):
        mode.add_argument("tag")
        mode.add_argument("dat_sha")
        mode.add_argument("previous_tag")
    preflight.add_argument("receipt", type=Path)
    preflight.add_argument("--previous-files", type=Path,
                           help="use a local release backup rather than fetching from GitHub")
    publish.add_argument("bundle", type=Path)
    publish.add_argument("receipt_sha")
    args = parser.parse_args()
    try:
        if args.mode == "replay-current":
            replay_current()
        elif args.mode == "rehearse-current-cas":
            rehearse_current_cas(args.rolling, args.floor, args.report)
        elif args.mode == "check":
            check(args.tag, args.dat_sha, args.previous_tag, args.receipt, args.previous_files)
        else:
            verify_receipt(args.tag, args.dat_sha, args.previous_tag, args.bundle,
                           args.receipt_sha, args.bundle / RECEIPT)
    except (ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile,
            RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"GeoSite numbered release recovery: {error}\n")


if __name__ == "__main__":
    main()
