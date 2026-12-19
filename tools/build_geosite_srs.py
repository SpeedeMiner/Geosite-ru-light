#!/usr/bin/env python3
"""Compatibility format CLI, Go DAT inventory adapter and upstream wire helpers."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

MAX_WORKERS = 4
CHECKSUM = "geosite_srs.sha256sum"


def varint(data, offset):
    value = 0
    for shift in range(0, 64, 7):
        if offset == len(data):
            break
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("invalid GeoSite protobuf varint")


def fields(data, schema):
    """Read only the fields emitted by the Light builder (routercommon/common.proto)."""
    offset = 0
    while offset < len(data):
        tag, offset = varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if number not in schema or schema[number] != wire:
            raise ValueError(f"unexpected GeoSite protobuf field {number}/{wire}")
        value, offset = varint(data, offset)
        if wire == 2:
            end = offset + value
            if end > len(data):
                raise ValueError("truncated GeoSite protobuf field")
            value, offset = data[offset:end], end
        yield number, value


def parse_dat(dat, *, go_binary=None):
    if go_binary is None:
        from locked_geosite_inputs import locked_cli
        go_binary = locked_cli()[1]
    result = subprocess.run([go_binary, "dat-inventory", dat],
                            text=True, capture_output=True, encoding="utf-8")
    if result.returncode:
        raise ValueError(result.stderr.strip())
    return json.loads(result.stdout)


def run_with_go(args, fmt):
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix=f"geosite-{fmt}-cli-") as tmp:
        binary = Path(tmp) / "geosite-delta"
        subprocess.run(["go", "-C", root, "build", "-o", binary, "./tools/geosite-delta"], check=True)
        if args.mode == "verify-assets":
            command = [binary, "format-verify-assets", "--format", fmt,
                       "--dat", args.dat, "--output-dir", args.output_dir]
        else:
            compiler = ("--sing-box", args.sing_box) if fmt == "srs" else ("--mihomo", args.mihomo)
            command = [binary, f"{fmt}-build", "--dat", args.dat, *compiler,
                       "--output-dir", args.output_dir, "--workers", str(args.workers)]
            if args.compare_sequential:
                command.append("--compare-sequential")
        subprocess.run(command, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "verify-assets"))
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--sing-box", default="sing-box")
    parser.add_argument("--workers", type=int, choices=range(1, MAX_WORKERS+1), default=2)
    parser.add_argument("--compare-sequential", action="store_true")
    args = parser.parse_args()
    try:
        run_with_go(args, "srs")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"GeoSite SRS: {error}\n")


if __name__ == "__main__":
    main()
