"""Compatibility CLI for the native read-only source lock proposal."""
import subprocess
import sys

from locked_geosite_inputs import locked_cli


if __name__ == "__main__":
    sys.exit(subprocess.call([locked_cli()[1], "reviewed-tree", "lock-proposal", *sys.argv[1:]]))
