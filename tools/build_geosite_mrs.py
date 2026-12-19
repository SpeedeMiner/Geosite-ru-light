#!/usr/bin/env python3
"""Compatibility CLI for the Go MRS builder and asset verifier."""

import argparse
from pathlib import Path
import subprocess

from build_geosite_srs import MAX_WORKERS, run_with_go


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "verify-assets"))
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--mihomo")
    parser.add_argument("--workers", type=int, choices=range(1, MAX_WORKERS+1), default=2)
    parser.add_argument("--compare-sequential", action="store_true")
    args = parser.parse_args()
    # The build requires a verified compiler; verification does not execute it.
    if args.mode == "build" and not args.mihomo:
        parser.error("use tools/build_geosite_mrs.sh to build with the pinned mihomo")
    try:
        run_with_go(args, "mrs")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"GeoSite MRS: {error}\n")


if __name__ == "__main__":
    main()
