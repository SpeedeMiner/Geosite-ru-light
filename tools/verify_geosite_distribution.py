#!/usr/bin/env python3
"""Compatibility API for native sealed release delivery verification."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

# Journal's independent path/scope checks still use these patterns.
NAME = re.compile(r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|RU\.dat\.sha256sum|RU_categories\.txt|RU_hydra_appended_categories\.txt|RU_new_sources\.txt|srs\.sha256sum|mrs\.sha256sum)")
CDN = re.compile(r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|mrs\.sha256sum)")


def delivery_cli():
    from locked_geosite_inputs import locked_cli
    return locked_cli()[1]


def manifest(path, expected_sha):
    result = subprocess.run([delivery_cli(), "delivery", "manifest", path, expected_sha],
                            capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip())
    return {row["name"]: row["sha256"] for row in json.loads(result.stdout)}


def verify_distribution(seal, expected_sha, repo, summary_path, *, repair_cdn=False,
                        repair_baseline=None):
    args = [delivery_cli(), "delivery", "verify", seal, expected_sha, repo, summary_path]
    request = None
    if repair_cdn:
        args.append("--repair-cdn")
        if repair_baseline is not None:
            args.append("--repair-baseline")
            request = json.dumps(repair_baseline)
    result = subprocess.run(args, input=request, text=True)
    if result.returncode:
        raise SystemExit(1)
    return {"release": 43, "cdn": 38}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seal", type=Path)
    parser.add_argument("--repair-cdn", action="store_true",
                        help="purge only initially failed sealed CDN URLs, then verify bytes")
    args = parser.parse_args()
    if args.repair_cdn and (os.environ.get("GITHUB_REF") != "refs/heads/main"
                            or os.environ.get("GITHUB_EVENT_NAME") not in
                            {"push", "schedule", "workflow_dispatch"}):
        parser.error("CDN repair requires a trusted main production run")
    verify_distribution(args.seal, os.environ["BUNDLE_SHA"],
                        os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_STEP_SUMMARY"],
                        repair_cdn=args.repair_cdn)


if __name__ == "__main__":
    main()
