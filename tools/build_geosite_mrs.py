#!/usr/bin/env python3
"""Compatibility build CLI and local MRS asset verification for publisher/recovery."""

import argparse
from pathlib import Path
import subprocess
import tempfile

from geosite_format_parallel import MAX_WORKERS

from build_geosite_srs import parse_dat, sha256


CHECKSUM = "geosite_mrs.sha256sum"
def mrs_name(category):
    return f"geosite_{category}.mrs"


def checksum_manifest(folder, names):
    lines = []
    for name in names:
        path = folder / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"invalid MRS asset: {name}")
        lines.append(f"{sha256(path)}  {name}\n")
    return "".join(lines).encode("ascii")


def verify_assets(folder, names):
    if {path.name for path in folder.glob("geosite_*.mrs")} != set(names):
        raise ValueError("MRS files do not match GeoSite DAT categories")
    manifest = folder / CHECKSUM
    if manifest.is_symlink() or manifest.read_bytes() != checksum_manifest(folder, names):
        raise ValueError("MRS checksum manifest does not match exported files")


def build_with_go(args):
    # Compatibility CLI for callers that supply an already verified compiler.
    # The shell wrapper and the paired benchmark use the Go command directly.
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="geosite-mrs-cli-") as tmp:
        binary = Path(tmp) / "geosite-delta"
        subprocess.run(["go", "-C", root, "build", "-o", binary, "./tools/geosite-delta"], check=True)
        command = [binary, "mrs-build", "--dat", args.dat, "--mihomo", args.mihomo,
                   "--output-dir", args.output_dir, "--workers", str(args.workers)]
        if args.compare_sequential:
            command.append("--compare-sequential")
        subprocess.run(command, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "verify-assets"))
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--mihomo")
    parser.add_argument("--workers", type=int, choices=range(1, MAX_WORKERS+1), default=2)
    parser.add_argument("--compare-sequential", action="store_true")
    args = parser.parse_args()
    # Only the shell wrapper is the supported build entry point. The
    # publisher uses verify-assets without downloading or executing mihomo.
    if args.mode == "build" and not args.mihomo:
        parser.error("use tools/build_geosite_mrs.sh to build with the pinned mihomo")
    try:
        if args.mode == "build":
            build_with_go(args)
        else:
            categories = parse_dat(args.dat)
            names = [mrs_name(category) for category in sorted(categories)]
            verify_assets(args.output_dir, names)
            print(*names, CHECKSUM, sep="\n")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"GeoSite MRS: {error}\n")


if __name__ == "__main__":
    main()
