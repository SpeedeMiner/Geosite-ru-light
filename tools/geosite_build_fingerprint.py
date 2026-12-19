#!/usr/bin/env python3
"""Compatibility CLI for the observational Go DAT-input fingerprint."""
import argparse
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    capture = sub.add_parser("observe")
    capture.add_argument("filter", type=Path)
    capture.add_argument("delta", type=Path)
    capture.add_argument("input_mode", choices=("locked", "live"))
    capture.add_argument("output", type=Path)
    a = parser.parse_args()
    result = subprocess.run([a.delta.resolve(), "fingerprint", "configured", a.filter,
                             a.delta, a.input_mode, a.output, sys.version])
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
