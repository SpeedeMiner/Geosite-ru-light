#!/usr/bin/env python3
"""Compatibility CLI for the native, read-only sealed bundle identity check."""
import os
import subprocess
import sys
from verify_geosite_distribution import delivery_cli


def main():
    subprocess.run([delivery_cli(), "delivery", "identity", sys.argv[1],
                    os.environ["BUNDLE_SHA"]], check=True)


if __name__ == "__main__":
    main()
