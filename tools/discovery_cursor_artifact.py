"""Strict, advisory discovery cursor artifact reader; never promotion State."""
import json
from pathlib import Path
import stat
import zipfile
from discovery_graph import atomic_json

NAME = "geosite_RU_discovery_state.json"
MAX_BYTES = 2 * 1024 * 1024

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate cursor key")
        result[key] = value
    return result

def decode(raw):
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("invalid discovery cursor size")
    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite cursor")))
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ValueError("invalid discovery cursor schema")
    for key in ("ct_cursors", "documents", "ct_schedule"):
        if not isinstance(value.get(key, {}), dict):
            raise ValueError("invalid discovery cursor map")
    return value

def restore(archive_path, destination):
    """Read a single exact filename, never extract arbitrary ZIP paths."""
    with zipfile.ZipFile(archive_path) as archive:
        files = archive.infolist()
        if (len(files) != 1 or files[0].filename != NAME
                or not 0 < files[0].file_size <= MAX_BYTES
                or stat.S_ISLNK(files[0].external_attr >> 16)):
            raise ValueError("invalid discovery cursor artifact")
        state = decode(archive.read(files[0]))
    atomic_json(Path(destination), state)
    return state

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    restore(args.archive, args.destination)
