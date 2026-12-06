#!/usr/bin/env python3
"""Read-only no-op check after strict gate and verified/sealed formats."""
import json
import os
import re
from pathlib import Path
import subprocess
import sys
from verify_geosite_distribution import manifest, verify_channel, CDN


def assets_match(entries, release):
    assets = release.get("assets", [])
    names = [a.get("name") for a in assets]
    return (release.get("tag_name") == "latest-optimized"
            and release.get("draft") is False and release.get("prerelease") is False
            and len(names) == len(set(names)) and set(names) == set(entries)
            and all(a.get("digest") == "sha256:" + entries[a["name"]] for a in assets))


def identical(entries, release, repo, rolling_sha, *, channel=verify_channel):
    if entries.get("geosite_RU.dat") != rolling_sha or not assets_match(entries, release):
        return False
    releases = [(f"https://github.com/{repo}/releases/download/latest-optimized/{name}", sha)
                for name, sha in entries.items()]
    cdn = [(f"https://cdn.jsdelivr.net/gh/{repo}@release/{name}", sha)
           for name, sha in entries.items() if CDN.fullmatch(name)]
    if len(releases) != 43 or len(cdn) != 38:
        raise ValueError("delivery contract changed")
    # One bounded read-only check; any mismatch takes the normal publisher
    # lane, which rechecks its anchor and repairs delivery.
    failed = channel(releases, (0,), channel="GitHub Releases")
    failed += channel(cdn, (0,), channel="jsDelivr CDN")
    print(f"No-op delivery check: {81-len(failed)}/81")
    return not failed


def numbered_ready(entries, release, tag, pinned):
    """Do not skip a numbered release creation, recovery or asset backfill."""
    if not re.fullmatch(r"v[0-9]+\.[0-9]+(?:\.[0-9]+)?", tag) or not re.fullmatch(r"[0-9a-f]{64}", pinned):
        return False
    if release.get("tag_name") != tag or release.get("draft") is not False or release.get("prerelease") is not False:
        return False
    assets = release.get("assets", [])
    names = [a.get("name") for a in assets]
    if len(names) != len(set(names)):
        return False
    digests = {a["name"]: a.get("digest") for a in assets}
    if digests.get("geosite_RU.dat") != "sha256:" + pinned:
        return False
    if entries["geosite_RU.dat"] == pinned:
        return all(digests.get(name) == "sha256:" + sha for name, sha in entries.items())
    return True


def main():
    entries = manifest(Path(sys.argv[1]), os.environ["BUNDLE_SHA"])
    repo = os.environ["GITHUB_REPOSITORY"]
    try:
        release = json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{repo}/releases/tags/latest-optimized"], timeout=30))
        same = identical(entries, release, repo, os.environ["ROLLING_SHA"])
        tag = os.environ.get("NUMBERED_RELEASE", "")
        if same and os.environ.get("GEOSITE_ROLLING_ONLY") != "true" and tag:
            numbered = json.loads(subprocess.check_output(
                ["gh", "api", f"repos/{repo}/releases/tags/{tag}"], timeout=30))
            same = numbered_ready(entries, numbered, tag, os.environ.get("NUMBERED_DAT_SHA", ""))
        if same:
            main = json.loads(subprocess.check_output(
                ["gh", "api", f"repos/{repo}/git/ref/heads/main"], timeout=30))
            same = main.get("object", {}).get("sha") == os.environ["GITHUB_SHA"]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        print("No-op not established; use normal publication lane:", exc)
        same = False
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        out.write(f"identical={'true' if same else 'false'}\n")
    if same:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            out.write("### No-op: all 43 release assets and 38 CDN downloads match; publication skipped.\n")


if __name__ == "__main__":
    main()
