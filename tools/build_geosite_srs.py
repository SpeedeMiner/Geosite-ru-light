#!/usr/bin/env python3
"""Compatibility build CLI and strict DAT/asset readers for remaining Python consumers."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

MAX_WORKERS = 4
CHECKSUM = "geosite_srs.sha256sum"
CATEGORY = re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*")
DOMAIN_FIELDS = {2: "domain_suffix", 3: "domain"}  # RootDomain and Full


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


def parse_dat(dat):
    categories = {}
    for _, site in fields(dat.read_bytes(), {1: 2}):
        category = None
        rules = {field: set() for field in DOMAIN_FIELDS.values()}
        for number, value in fields(site, {1: 2, 2: 2}):
            if number == 1:
                if category is not None:
                    raise ValueError("duplicate category name field")
                category = value.decode("ascii")
                continue
            # Domain attributes and any fields that the DAT writer does not emit
            # are rejected. In proto3 an omitted type is Plain (0), unsupported here.
            row = list(fields(value, {1: 0, 2: 2}))
            domain = dict(row)
            field = DOMAIN_FIELDS.get(domain.get(1, 0))
            host = domain.get(2, b"").decode("utf-8")
            if len(domain) != len(row) or field is None or not host:
                raise ValueError(f"invalid or unsupported GeoSite rule in {category}: {host!r}")
            if host in rules[field]:
                raise ValueError(f"duplicate {field} rule in {category}: {host!r}")
            rules[field].add(host)
        if category is None or not CATEGORY.fullmatch(category) or category in categories:
            raise ValueError(f"invalid or duplicate GeoSite category: {category!r}")
        if not any(rules.values()):
            raise ValueError(f"empty GeoSite category: {category}")
        categories[category] = {field: sorted(hosts) for field, hosts in rules.items() if hosts}
    if not {"RU", "BLOCK"} <= categories.keys():
        raise ValueError("GeoSite Light DAT must contain RU and BLOCK")
    return categories


def srs_name(category):
    return f"geosite_{category}.srs"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checksum_lines(folder, names):
    for name in names:
        path = folder / name
        if not path.is_file() or path.is_symlink() or not path.stat().st_size:
            raise ValueError(f"invalid SRS asset: {name}")
        yield f"{sha256(path)}  {name}\n"


def verify_assets(folder, names):
    if {path.name for path in folder.glob("geosite_*.srs")} != set(names):
        raise ValueError("SRS files do not match GeoSite DAT categories")
    manifest = folder / CHECKSUM
    if manifest.is_symlink() or manifest.read_text(encoding="ascii") != "".join(checksum_lines(folder, names)):
        raise ValueError("SRS checksum manifest does not match exported files")


def build_with_go(args):
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="geosite-srs-cli-") as tmp:
        binary = Path(tmp) / "geosite-delta"
        subprocess.run(["go", "-C", root, "build", "-o", binary, "./tools/geosite-delta"], check=True)
        command = [binary, "srs-build", "--dat", args.dat, "--sing-box", args.sing_box,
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
        if args.mode == "build":
            build_with_go(args)
        else:
            categories = parse_dat(args.dat)
            names = [srs_name(category) for category in sorted(categories)]
            verify_assets(args.output_dir, names)
            print(*names, CHECKSUM, sep="\n")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"GeoSite SRS: {error}\n")


if __name__ == "__main__":
    main()
