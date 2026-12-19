"""Compatibility CLI for native read-only numbered recovery registry verification."""
import argparse
import subprocess
import sys

from locked_geosite_inputs import locked_cli
from stage_geosite_rollback import REGISTRY


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_registry")
    args = parser.parse_args()
    sys.exit(subprocess.call([locked_cli()[1], "numbered-recovery", "registry",
                              args.base_registry, REGISTRY]))
