"""Prove an archived numbered GeoSite candidate and a prior published release are recoverable."""
import argparse
import json
from pathlib import Path
import subprocess
import zipfile

from fetch_geosite_sources import digest
from locked_geosite_inputs import LOCK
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
    """Read-only no-op promotion rehearsal using an isolated disposable CAS."""
    print(numbered_cli("rehearse-current-cas", rolling, floor, report), end="")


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
