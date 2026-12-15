#!/usr/bin/env python3
"""Observational DAT-input fingerprint.

The fingerprint is not a release receipt or a cache authorization. All builds,
semantic gates, format validation and delivery checks still execute as before.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from fetch_geosite_sources import digest, sources
from geosite_input_archive import data_digest
from locked_geosite_inputs import reviewed_tree_revision

def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], timeout=30)


def file_identity(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError("invalid fingerprint input: " + str(path))
    size = path.stat().st_size
    sha = digest(path)
    if path.stat().st_size != size:
        raise ValueError("input changed while hashing")
    return dict(size=size, sha256=sha)


def observe(filter_bin, delta_bin, mode):
    head = git("rev-parse", "HEAD").decode().strip()
    # Unknown tracked modifications make this receipt unusable even for
    # comparison. Untracked files are bound individually where consumed.
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("tracked build files changed")
    inventory = {}
    for source in sources():
        if source.name in inventory:
            raise ValueError("duplicate source name")
        inventory[source.name] = dict(file_identity(source.output), tier=source.tier,
                                      url_sha256=hashlib.sha256(source.url.encode()).hexdigest())
    inputs = dict(
        schema=1, scope="preprojection_dat_observation", mode=mode,
        tracked_projection=subprocess.check_output(
            [str(Path(delta_bin).resolve()), "attribution", "projection", head],
            text=True, timeout=40).strip(),
        v2fly_revision=reviewed_tree_revision(mode),
        v2fly_data_sha256=data_digest(Path("domain-list-community")),
        sources=inventory,
        policy={key:file_identity(os.environ.get(key, default)) for key,default in (
            ("RU_APPROVED_MANIFEST","data/v11-approved-effective-ru.txt"),
            ("LOCAL_RU_INPUT_FILE","local/ru.txt"), ("LOCAL_BLOCK_INPUT_FILE","local/block.txt"),
        )},
        minimum_ru=os.environ.get("MIN_RU_RULES", ""),
        filter=file_identity(filter_bin), comparator=file_identity(delta_bin),
        python=sys.version, go=subprocess.check_output(
            ["go","env","-json","GOVERSION","GOOS","GOARCH","CGO_ENABLED","GOFLAGS",
             "GOTOOLCHAIN","GOWORK"],text=True,timeout=30))
    return dict(schema=1, commit=head, fingerprint=canonical_hash(inputs), inputs=inputs,
                authorization=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    capture = sub.add_parser("observe")
    capture.add_argument("filter", type=Path)
    capture.add_argument("delta", type=Path)
    capture.add_argument("input_mode", choices=("locked","live"))
    capture.add_argument("output", type=Path)
    a = parser.parse_args()
    result = observe(a.filter, a.delta, a.input_mode)
    a.output.write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")
    print("Observed DAT-input fingerprint: "+result["fingerprint"])


if __name__ == "__main__":
    main()
