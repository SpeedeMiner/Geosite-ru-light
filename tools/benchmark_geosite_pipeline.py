#!/usr/bin/env python3
"""Compatibility CLI for the read-only native paired warm-input benchmark."""
import subprocess
import sys
from locked_geosite_inputs import locked_cli


if __name__ == "__main__":
    sys.exit(subprocess.call([locked_cli()[1], "paired-benchmark", *sys.argv[1:]]))
