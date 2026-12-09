"""Validate appended numbered recovery pins against actual published files.

Read-only PR gate. Historical pins are immutable in this append-only path.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from locked_geosite_inputs import require
from stage_geosite_rollback import REGISTRY, REPO, NAMES, read_release, stage_release

MAX_ADDITIONS = 4


def added_tags(base, current):
    for spec in (base, current):
        require(set(spec) == {"schema", "repository", "releases"} and
                spec["schema"] == 1 and spec["repository"] == REPO and
                isinstance(spec["releases"], dict), "invalid recovery registry")
    old, new = base["releases"], current["releases"]
    require(all(tag in new and new[tag] == row for tag, row in old.items()),
            "historical recovery pins must not be changed or removed")
    additions = sorted(new.keys() - old.keys())
    require(len(additions) <= MAX_ADDITIONS, "too many new recovery tags in one PR")
    return additions


def remote_commit(tag):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+(?:\.[0-9]+)?", tag), "numbered release tag required")
    ref = f"refs/tags/{tag}"
    output = subprocess.check_output(
        ["git", "ls-remote", "--tags", f"https://github.com/{REPO}.git",
         ref, ref + "^{}"], text=True, timeout=45)
    refs = {}
    for line in output.splitlines():
        sha, name = line.split("\t")
        require(name in (ref, ref + "^{}") and name not in refs and
                re.fullmatch(r"[0-9a-f]{40}", sha), "invalid remote tag response")
        refs[name] = sha
    require(ref in refs, "numbered release tag not found")
    return refs.get(ref + "^{}", refs[ref])


def verify(base, registry=REGISTRY):
    tags = added_tags(json.loads(base.read_text()), json.loads(registry.read_text()))
    for tag in tags:
        row = read_release(tag, registry)
        require(remote_commit(tag) == row["commit"], f"{tag}: source commit mismatch")
        with tempfile.TemporaryDirectory(prefix="geosite-registry-verify-") as tmp:
            root = Path(tmp)
            downloaded, offline = root / "downloaded", root / "offline"
            stage_release(tag, downloaded, registry=registry)
            stage_release(tag, offline, source=downloaded, registry=registry)
            for name in NAMES:
                require((downloaded / name).read_bytes() == (offline / name).read_bytes(),
                        f"{tag}: offline stage mismatch: {name}")
        require(remote_commit(tag) == row["commit"], f"{tag}: tag moved during verification")
        print(f"Recovery registry {tag}: source commit and all five assets verified; offline staging identical")
    print(f"Recovery registry: {len(tags)} new tags verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_registry", type=Path)
    args = parser.parse_args()
    try:
        verify(args.base_registry)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Recovery registry validation: {error}\n")


if __name__ == "__main__":
    main()
