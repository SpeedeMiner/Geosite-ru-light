"""Compatibility API and CLI for native numbered release staging."""
import argparse
import json
from pathlib import Path
import subprocess

from locked_geosite_inputs import locked_cli, require

REGISTRY = Path("data/geosite-recovery-releases.json")
REPO = "SpeedeMiner/Geosite-ru-light"
DAT = "geosite_RU.dat"
CHECK = DAT + ".sha256sum"
NAMES = (DAT, CHECK, "geosite_RU_categories.txt",
         "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt")


def numbered_cli(*args):
    result = subprocess.run([locked_cli()[1], "numbered-recovery", *args],
                            text=True, capture_output=True)
    require(result.returncode == 0, result.stderr.strip())
    return result.stdout


def read_release(tag, registry=REGISTRY):
    return json.loads(numbered_cli("read", tag, registry))


def stage_release(tag, destination, source=None, registry=REGISTRY):
    return json.loads(numbered_cli("stage", tag, destination,
                                   source if source is not None else "", registry))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--from-directory", type=Path,
                        help="verify an existing copy without contacting GitHub")
    args = parser.parse_args()
    try:
        row = stage_release(args.tag, args.destination, args.from_directory)
        print(f'{args.tag} ({row["commit"]}) staged at {args.destination}; '
              f'{DAT} SHA-256 {row["assets"][DAT]["sha256"]}')
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"GeoSite rollback staging: {error}\n")


if __name__ == "__main__":
    main()
