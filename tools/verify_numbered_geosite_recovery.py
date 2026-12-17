"""Prove an archived numbered GeoSite candidate and a prior published release are recoverable."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from fetch_geosite_sources import digest
from geosite_input_archive import create, restore
from locked_geosite_inputs import LOCK, require
from stage_geosite_rollback import CHECK, DAT, NAMES, read_release, stage_release

TAG = r"v[0-9]+\.[0-9]+(?:\.[0-9]+)?"
SHA = r"[0-9a-f]{64}"
RECEIPT = "geosite_numbered_recovery.json"
# Use the same checked-in defaults as a normal local build. CI's build job
# sets absolute paths and filenames referring to the *original* workspace.
# VPNYASHA_INPUT_FILE is retained only to scrub inherited legacy environments;
# the retired payload is not a build input.
BUILD_ENV = {
    "CATEGORY_FILE", "HYDRA_APPEND_FILE", "RU_APPROVED_MANIFEST", "RU_SUPPRESSED_ROOTS_REPORT",
    "OUTPUT_FILE", "NEW_SOURCES_REPORT_FILE", "INPUT_FILE", "HYDRA_INPUT_FILE", "GRIMBIRD_INPUT_FILE",
    "MVR_INPUT_FILE", "YULARZHI_INPUT_FILE", "VPNYASHA_INPUT_FILE", "KIRILL_INPUT_FILE",
    "DIGNE_INPUT_FILE", "DAVOYAN_LEGACY_INPUT_FILE", "LOCAL_RU_INPUT_FILE", "LOCAL_BLOCK_INPUT_FILE",
    "W1ZARDZ_RU_DIRECT_INPUT_FILE", "KYORESUAS_RU_STANDARD_INPUT_FILE", "MIN_RU_RULES",
    "GEOSITE_INPUT_DELTA", "GEOSITE_CATEGORY_DELTA",
}


def selection(tag, sha, previous):
    require(re.fullmatch(TAG, tag) and re.fullmatch(TAG, previous) and tag != previous,
            "select distinct numbered release and recovery baseline tags")
    # Treat vX.Y as vX.Y.0 for version ordering.
    def version(text):
        parts = [int(p) for p in text[1:].split(".")]
        return tuple(parts + [0] * (3 - len(parts)))
    require(version(previous) < version(tag), "recovery baseline must precede candidate tag")
    require(re.fullmatch(SHA, sha), "invalid approved numbered DAT SHA-256")


def asset_pins(folder):
    pins = {}
    for name in NAMES:
        path = folder / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0,
                f"missing or invalid recovery asset: {name}")
        pins[name] = {"size": path.stat().st_size, "sha256": digest(path)}
    expected = f'{pins[DAT]["sha256"]}  {DAT}\n'.encode("ascii")
    require((folder / CHECK).read_bytes() == expected, "recovery DAT checksum is not canonical")
    return pins


def replay(root, snapshot, work):
    work.mkdir()
    # The filter imports checked-in Go packages from internal/.
    for part in ("data", "local", "tools", "internal"):
        shutil.copytree(root / part, work / part, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(root / name, work / name)
    shutil.copytree(snapshot / "domain-list-community", work / "domain-list-community")

    env = {key: val for key, val in os.environ.items() if key not in BUILD_ENV}
    env.update(GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", GOWORK="off",
               PYTHONDONTWRITEBYTECODE="1")

    def run(*args, **overrides):
        subprocess.run(args, cwd=work, env=dict(env, **overrides), check=True)

    delta = str((work / "recovery-delta").resolve())
    run("go", "build", "-mod=readonly", "-o", delta, "./tools/geosite-delta")
    run("python3", "tools/locked_geosite_inputs.py", "materialize-archive", str(snapshot),
        GEOSITE_INPUT_DELTA=delta)
    run("go", "build", "-mod=readonly", "-o", "./recovery-filter", "./tools/ru-geosite-filter")
    run("bash", "tools/build_geosite_dat.sh", "./recovery-filter", GEOSITE_CATEGORY_DELTA=delta)
    (work / CHECK).write_text(f'{digest(work / DAT)}  {DAT}\n', encoding="ascii")


def verify_archive_replay(root, tmp):
    """Reproduce the current five core assets, without authorizing publication."""
    candidate = asset_pins(root)
    archive, snapshot, work = tmp / "inputs.zip", tmp / "restored", tmp / "replay"
    # The archive API resolves its default lock relative to the caller's cwd.
    # The caller is always the source root for both CLI entrypoints.
    require(root == Path.cwd(), "replay source must be the current directory")
    create(root, root / "domain-list-community", archive)
    restore(archive, snapshot)
    replay(root, snapshot, work)
    for name, observed in asset_pins(work).items():
        require(candidate[name] == observed, f"archive replay differs: {name}")
    return candidate, digest(archive)


def replay_current():
    """Read-only CI regression for locked inputs, regardless of numbered DAT pin."""
    with tempfile.TemporaryDirectory(prefix="geosite-replay-current-") as directory:
        verify_archive_replay(Path.cwd(), Path(directory))
    print("Current locked input recovery: all five core assets match after offline replay")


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
    selection(tag, sha, previous)
    root = Path.cwd()
    require(not os.path.lexists(report), "recovery receipt already exists")
    if digest(root / DAT) != sha:
        print(f"Recovery proof not required: candidate is not approved snapshot {tag}")
        return
    with tempfile.TemporaryDirectory(prefix="geosite-numbered-recovery-") as directory:
        tmp = Path(directory)
        candidate, archive_sha = verify_archive_replay(root, tmp)

        baseline = stage_release(previous, tmp / "rollback", source=previous_files)
        receipt = {
            "schema": 1, "tag": tag, "candidate_assets": candidate,
            "baseline_tag": previous, "baseline_commit": baseline["commit"],
            "baseline_assets": baseline["assets"], "inputs_lock_sha256": digest(LOCK),
            "input_archive_sha256": archive_sha,
        }
    with report.open("x", encoding="utf-8") as output:
        output.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Numbered recovery verified for {tag}: all five files match after offline replay")
    print(f"Rollback to {previous}: all five pinned release files are available without rebuilding")


def verify_receipt(tag, sha, previous, bundle, expected_receipt_sha, receipt_path):
    selection(tag, sha, previous)
    require(re.fullmatch(SHA, expected_receipt_sha) and digest(receipt_path) == expected_receipt_sha,
            "numbered recovery receipt missing or digest mismatch")
    row = json.loads(receipt_path.read_text())
    pins = asset_pins(bundle)
    require(row["schema"] == 1 and row["tag"] == tag and row["baseline_tag"] == previous and
            row["candidate_assets"] == pins and pins[DAT]["sha256"] == sha,
            "numbered recovery receipt does not match approved bundle")
    baseline = read_release(previous)
    require(row["baseline_commit"] == baseline["commit"] and row["baseline_assets"] == baseline["assets"]
            and row["inputs_lock_sha256"] == digest(LOCK) and re.fullmatch(SHA, row["input_archive_sha256"]),
            "numbered recovery receipt does not match reviewed inputs or rollback baseline")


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
