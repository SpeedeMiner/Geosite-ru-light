#!/usr/bin/env python3
"""Compatibility CLI for the observational Go DAT-input fingerprint."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from fetch_geosite_sources import sources
from locked_geosite_inputs import read_lock


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    capture = sub.add_parser("observe")
    capture.add_argument("filter", type=Path)
    capture.add_argument("delta", type=Path)
    capture.add_argument("input_mode", choices=("locked", "live"))
    capture.add_argument("output", type=Path)
    a = parser.parse_args()
    config = dict(Sources=[dict(Name=s.name, URL=s.url, Output=str(s.output), Tier=s.tier)
                           for s in sources(a.delta)], Python=sys.version)
    if a.input_mode == "locked" and not (Path("domain-list-community") / ".git").exists():
        tree = read_lock()["domain_list_community"]
        config.update(ArchivedRevision=tree["revision"],
                      ArchivedDigest=tree.get("archive_tree_sha256") or "")
    result = subprocess.run([a.delta.resolve(), "fingerprint", a.filter, a.delta,
                             a.input_mode, a.output], input=json.dumps(config), text=True)
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
