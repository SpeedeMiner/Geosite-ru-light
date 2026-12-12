#!/usr/bin/env python3
"""Conservative PR attribution scope and observational DAT-input fingerprint.

The fingerprint is not a release receipt or a cache authorization. All builds,
semantic gates, format validation and delivery checks still execute as before.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from fetch_geosite_sources import digest, sources
from geosite_input_archive import data_digest
from locked_geosite_inputs import reviewed_tree_revision

AUDIT_MD = re.compile(rb"docs/audit/[A-Za-z0-9_.-]+\.md")
OID = re.compile(r"[0-9a-f]{40}")


def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], timeout=30)


def tree(commit):
    if not OID.fullmatch(commit):
        raise ValueError("invalid commit identity")
    rows = {}
    for line in git("ls-tree", "-r", "-z", commit).split(b"\0"):
        if not line:
            continue
        info, name = line.split(b"\t", 1)
        if name in rows:
            raise ValueError("duplicate tracked path")
        rows[name] = info
    return rows


def audit_only(name, info):
    # No renames, symlinks, executable files, or broad docs/ exemption.
    return bool(AUDIT_MD.fullmatch(name)) and info.startswith(b"100644 blob ")


def projection(rows):
    # Bind all tracked entries except explicitly eligible audit Markdown.
    h = hashlib.sha256(b"geosite-attribution-tree-v1\0")
    for name, info in sorted(rows.items()):
        if not audit_only(name, info):
            h.update(info + b"\t" + name + b"\0")
    return h.hexdigest()


def attribution_scope(base, head, *, force=False):
    before, after = tree(base), tree(head)
    changed = set(before) | set(after)
    changed = {p for p in changed if before.get(p) != after.get(p)}
    old_hash, new_hash = projection(before), projection(after)
    eligible = bool(changed) and all(
        all(audit_only(p, rows[p]) for rows in (before, after) if p in rows)
        for p in changed) and old_hash == new_hash
    skip = eligible and not force
    return dict(schema=1, mode="scope", base=base, head=head, base_projection=old_hash,
                head_projection=new_hash, changed_paths=len(changed), forced=force,
                required=not skip,
                reason="audit_markdown_only" if skip else "forced" if force else "full_audit")


def file_identity(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError("invalid fingerprint input: " + str(path))
    size = path.stat().st_size
    sha = digest(path)
    if path.stat().st_size != size:
        raise ValueError("input changed while hashing")
    return dict(size=size, sha256=sha)


def observe(filter_bin, delta_bin, mode):
    head = git("rev-parse", "HEAD").decode().strip()
    # Unknown tracked modifications make this receipt unusable even for
    # comparison. Untracked files are bound individually where consumed.
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("tracked build files changed")
    inventory = {}
    for source in sources():
        if source.name in inventory:
            raise ValueError("duplicate source name")
        inventory[source.name] = dict(file_identity(source.output), tier=source.tier,
                                      url_sha256=hashlib.sha256(source.url.encode()).hexdigest())
    inputs = dict(
        schema=1, scope="preprojection_dat_observation", mode=mode,
        tracked_projection=projection(tree(head)),
        v2fly_revision=reviewed_tree_revision(mode),
        v2fly_data_sha256=data_digest(Path("domain-list-community")),
        sources=inventory,
        policy={key:file_identity(os.environ.get(key, default)) for key,default in (
            ("RU_APPROVED_MANIFEST","data/v11-approved-effective-ru.txt"),
            ("LOCAL_RU_INPUT_FILE","local/ru.txt"), ("LOCAL_BLOCK_INPUT_FILE","local/block.txt"),
        )},
        minimum_ru=os.environ.get("MIN_RU_RULES", ""),
        filter=file_identity(filter_bin), comparator=file_identity(delta_bin),
        python=sys.version, go=subprocess.check_output(
            ["go","env","-json","GOVERSION","GOOS","GOARCH","CGO_ENABLED","GOFLAGS",
             "GOTOOLCHAIN","GOWORK"],text=True,timeout=30))
    return dict(schema=1, commit=head, fingerprint=canonical_hash(inputs), inputs=inputs,
                authorization=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    scope = sub.add_parser("scope")
    scope.add_argument("output", type=Path)
    scope.add_argument("--force", action="store_true")
    capture = sub.add_parser("observe")
    capture.add_argument("filter", type=Path)
    capture.add_argument("delta", type=Path)
    capture.add_argument("input_mode", choices=("locked","live"))
    capture.add_argument("output", type=Path)
    a = parser.parse_args()
    if a.mode == "scope":
        head = git("rev-parse","HEAD").decode().strip()
        parents = git("rev-list","--parents","-n","1",head).decode().split()
        # GitHub PR default checkout is a synthetic two-parent merge.
        # A missing/ambiguous parent must never be interpreted as no change.
        if len(parents) != 3 or parents[0] != head:
            raise ValueError("expected PR merge commit with two parents")
        result = attribution_scope(parents[1], head, force=a.force)
        a.output.write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")
        with open(os.environ["GITHUB_OUTPUT"],"a") as out:
            out.write("required="+str(result["required"]).lower()+"\n")
        print("Source attribution scope: "+result["reason"])
    else:
        result = observe(a.filter, a.delta, a.input_mode)
        a.output.write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")
        print("Observed DAT-input fingerprint: "+result["fingerprint"])


if __name__ == "__main__":
    main()
