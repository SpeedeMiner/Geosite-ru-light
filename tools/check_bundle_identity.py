#!/usr/bin/env python3
"""Read-only no-op check after strict gate and verified/sealed formats."""
import json
import os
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


def main():
    entries = manifest(Path(sys.argv[1]), os.environ["BUNDLE_SHA"])
    repo = os.environ["GITHUB_REPOSITORY"]
    try:
        release = json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{repo}/releases/tags/latest-optimized"], timeout=30))
        same = identical(entries, release, repo, os.environ["ROLLING_SHA"])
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
