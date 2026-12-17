"""Compatibility boundary for native advisory discovery cursor validation."""
import json
from pathlib import Path
import subprocess

NAME = "geosite_RU_discovery_state.json"
MAX_BYTES = 2 * 1024 * 1024


def unique(pairs):
    # Also used by the legacy research backlog reader until State migration.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate cursor key")
        result[key] = value
    return result


def native(command, *args, raw=None, go_binary=None):
    from locked_geosite_inputs import locked_cli
    binary = go_binary if go_binary is not None else locked_cli()[1]
    result = subprocess.run([binary, command, *map(str, args)], input=raw, capture_output=True)
    if result.returncode:
        raise ValueError(result.stderr.decode().strip())
    return result.stdout


def decode(raw):
    return json.loads(native("discovery-cursor", "decode", raw=raw))


def prune(raw, seeds):
    return json.loads(native("discovery-cursor", "prune", seeds, raw=raw))


def write(path, state):
    native("discovery-cursor", "write", path, raw=json.dumps(state).encode())


def committed_cursor(run, jobs, created_at):
    return json.loads(native("discovery-cursor", "committed",
        raw=json.dumps(dict(run=run, jobs=jobs, created=created_at)).encode()))


def restore(archive_path, destination):
    native("discovery-cursor", "restore", archive_path, destination)
    return json.loads(Path(destination).read_bytes())


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    restore(args.archive, args.destination)
