#!/usr/bin/env python3
"""Isolated remote delivery experiment; never touches a production ref or release."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys
import time

from routing_assertions import CATEGORIES
from verify_geosite_distribution import CDN, manifest, verify, verify_channel

REPO = "SpeedeMiner/Geosite-ru-light"
assert os.environ["GITHUB_REPOSITORY"] == REPO
assert os.environ["GITHUB_REF"] == "refs/heads/r10-9-lab/delivery"
run = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
assert re.fullmatch(r"[0-9]+-[0-9]+", run)
tag = "r10-9-lab-draft-" + run
branch = "r10-9-lab-cdn-" + run
ref = "refs/heads/" + branch
names = sorted({"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                "geosite_srs.sha256sum", "geosite_mrs.sha256sum"} |
               {f"geosite_{c}.{ext}" for c in CATEGORIES for ext in ("srs", "mrs")})
assert len(names) == 43
cdn_names = [n for n in names if CDN.fullmatch(n)]
assert len(cdn_names) == 38
bad = "geosite_RU.dat"
missing = "geosite_RU.dat.sha256sum"

def cmd(*args, input=None, check=True, capture=False):
    return subprocess.run(args, input=input, check=check, stdout=subprocess.PIPE if capture else None,
                          timeout=120)

def out(*args, input=None):
    return cmd(*args, input=input, capture=True).stdout.decode().strip()

def observe():
    return out("git", "ls-remote", "--refs", "origin", ref).split("\t")[0]

def git_commit(files, parent=None):
    tree_lines = []
    for name, raw in sorted(files.items()):
        blob = out("git", "hash-object", "-w", "--stdin", input=raw)
        tree_lines.append(f"100644 blob {blob}\t{name}\n")
    tree = out("git", "mktree", input="".join(tree_lines).encode())
    args = ["git", "commit-tree", tree, "-m", "Synthetic R10.9 isolated CDN fixture " + run]
    if parent:
        args += ["-p", parent]
    return out(*args)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def mismatches(folder, entries):
    return [name for name, sha in entries.items()
            if not (folder / name).is_file() or digest((folder / name).read_bytes()) != sha]

def download(folder):
    folder.mkdir()
    cmd("gh", "release", "download", tag, "--repo", REPO, "--pattern", "*", "--dir", str(folder))

def main():
    assert not observe(), "scratch branch already exists"
    assert not out("git", "ls-remote", "--refs", "origin", "refs/tags/" + tag), "scratch tag exists"
    # The run-specific name is exclusive; only a successfully created draft is deleted.
    created = False
    old = new = None
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        good = root / "good"; good.mkdir()
        initial = root / "initial"; initial.mkdir()
        final = {name: ("SYNTHETIC TEST ONLY " + run + " " + name + "\n").encode() for name in names}
        stale = ("STALE SYNTHETIC TEST " + run + "\n").encode()
        for name, data in final.items():
            (good / name).write_bytes(data)
            if name != missing:
                (initial / name).write_bytes(stale if name == bad else data)
        seal = root / "seal"
        seal.write_text("".join(f"{digest(final[n])}  {n}\n" for n in names), encoding="ascii")
        entries = manifest(seal, digest(seal.read_bytes()))
        try:
            cmd("gh", "release", "create", tag, "--repo", REPO, "--draft", "--target",
                os.environ["GITHUB_SHA"], "--title", "R10.9 isolated synthetic delivery test", "--notes",
                "Temporary unpublished synthetic test; not a GeoSite release.")
            created = True
            cmd("gh", "release", "upload", tag, "--repo", REPO, *map(str, sorted(initial.iterdir())))
            download(root / "partial")
            assert set(mismatches(root / "partial", entries)) == {bad, missing}
            print("PASS: real draft release interruption detected (41/43)", flush=True)
            cmd("gh", "release", "upload", tag, "--repo", REPO, "--clobber",
                str(good / bad), str(good / missing))
            download(root / "repaired")
            assert not mismatches(root / "repaired", entries)
            print("PASS: real draft release recovered 43/43 hashes", flush=True)
            download(root / "recheck")
            assert not mismatches(root / "recheck", entries)
            print("PASS: repeated draft verification 43/43", flush=True)

            files = {n: final[n] for n in cdn_names}
            old = git_commit({**files, bad: stale})
            new = git_commit(files, old)
            cmd("git", "push", "--force-with-lease=" + ref + ":", "origin", old + ":" + ref)
            assert observe() == old
            prefix = f"https://cdn.jsdelivr.net/gh/{REPO}@{branch}/"
            warm = (prefix + bad, digest(stale))
            assert not verify_channel([warm], (0, 15, 45, 90, 150), channel="scratch CDN warmup")
            print("PASS: stale scratch CDN object retrieved", flush=True)
            cmd("git", "push", "--force-with-lease=" + ref + ":" + old, "origin", new + ":" + ref)
            assert observe() == new
            jobs = [(prefix + n, entries[n]) for n in cdn_names]
            def purge(pending):
                allowed = dict(jobs)
                assert all(allowed.get(url) == sha for url, sha in pending)
                for url, sha in pending:
                    name = url[len(prefix):]
                    assert name in cdn_names
                    endpoint = f"https://purge.jsdelivr.net/gh/{REPO}@{branch}/{name}"
                    cmd("curl", "-fsS", "--proto", "=https", "--connect-timeout", "6",
                        "--max-time", "12", "-o", os.devnull, "--", endpoint, check=False)
                print(f"Scratch CDN targeted purges: {len(pending)}", flush=True)
            failed = verify_channel(jobs, (0, 15, 45, 105, 195, 315, 435, 555),
                                    channel="scratch CDN", on_first_pending=purge)
            assert not failed, failed
            print("PASS: scratch CDN recovered 38/38 hashes", flush=True)
            assert not verify_channel(jobs, (0, 15, 45), channel="scratch CDN recheck")
            print("PASS: repeated scratch CDN verification 38/38", flush=True)
        finally:
            if created:
                cmd("gh", "release", "delete", tag, "--repo", REPO, "--yes")
            actual = observe()
            if actual:
                assert actual in (old, new), "unexpected scratch branch head"
                cmd("git", "push", "--force-with-lease=" + ref + ":" + actual, "origin", ":" + ref)
            assert not observe()
            print("PASS: scratch branch and created draft cleaned up", flush=True)

if __name__ == "__main__":
    main()
