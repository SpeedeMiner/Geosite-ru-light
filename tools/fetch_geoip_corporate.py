#!/usr/bin/env python3
"""Fetch a coherent, schema-validated GeoIP corporate release snapshot.

Trust is scoped to the upstream repository's GitHub release asset digests.
A rolling tag may change; take metadata before and after the downloads and
reject races rather than silently accepting mixed revisions.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from discover_corporate_domains import read_policy, read_core_prefixes

REPO = "SpeedeMiner/Geoip-ru-server"
TAG = re.compile(r"latest-geoip-client-v([1-9][0-9]*)")
NAMES = {"geoip_RU_company_asn_core_bgp_prefixes.txt": "core.txt",
         "geoip_RU_company_asn_policy.tsv": "policy.tsv"}
LIMIT = 2 * 1024 * 1024

def api(path):
    url = f"https://api.github.com/repos/{REPO}/{path}"
    # No credentials or redirect following are required for public API metadata.
    result = subprocess.run(["curl", "-fsS", "--retry", "2", "--connect-timeout", "10",
                             "--max-time", "20", "--max-filesize", "8388608", url],
                            check=True, capture_output=True)
    return json.loads(result.stdout)

def select_tag(refs):
    tags = []
    for item in refs:
        ref = item["ref"]
        if not ref.startswith("refs/tags/"):
            continue
        match = TAG.fullmatch(ref.removeprefix("refs/tags/"))
        if match and int(match[1]) >= 41:
            tags.append((int(match[1]), match[0]))
    if not tags:
        raise ValueError("no supported GeoIP rolling tag")
    return max(tags)[1]

def release_assets(release, tag):
    if (release.get("tag_name") != tag or release.get("draft") is not False
            or release.get("prerelease") is not False
            or type(release.get("id")) is not int):
        raise ValueError("upstream release identity mismatch")
    assets = {}
    for item in release["assets"]:
        name = item.get("name")
        if name not in NAMES:
            continue
        digest = item.get("digest")
        size = item.get("size")
        asset_id = item.get("id")
        url = f"https://github.com/{REPO}/releases/download/{tag}/{name}"
        if (name in assets or not isinstance(digest, str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                or type(size) is not int or not 0 < size <= LIMIT
                or type(asset_id) is not int or item.get("browser_download_url") != url):
            raise ValueError(f"invalid upstream asset metadata: {name}")
        assets[name] = dict(id=asset_id, sha256=digest[7:], size=size, url=url)
    if set(assets) != set(NAMES):
        raise ValueError("missing required upstream corporate artifacts")
    return dict(repository=REPO, tag=tag, release_id=release["id"], assets=assets)

def download(url, path):
    subprocess.run(["curl", "-fsSL", "--retry", "2", "--connect-timeout", "10",
                    "--max-time", "30", "--max-filesize", str(LIMIT),
                    "-o", str(path), url], check=True)

def fetch(output, receipt, get=api, retrieve=download):
    tag = select_tag(get("git/matching-refs/tags/latest-geoip-client-v"))
    endpoint = f"releases/tags/{tag}"
    first = release_assets(get(endpoint), tag)
    output.mkdir(parents=True, exist_ok=True)
    for name, asset in first["assets"].items():
        path = output / NAMES[name]
        retrieve(asset["url"], path)
        data = path.read_bytes()
        if len(data) != asset["size"] or hashlib.sha256(data).hexdigest() != asset["sha256"]:
            raise ValueError(f"upstream digest/size mismatch: {name}")
    if release_assets(get(endpoint), tag) != first:
        raise ValueError("upstream release changed during download")
    policy = read_policy(output / "policy.tsv")
    prefixes = read_core_prefixes(output / "core.txt", policy)
    first["validated_policy_asns"] = len(policy)
    first["validated_core_prefixes"] = len(prefixes)
    receipt.write_text(json.dumps(first, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Verified {tag}: {len(policy)} policy ASNs; {len(prefixes)} core prefixes")
    return first

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("receipt", type=Path)
    a = parser.parse_args()
    fetch(a.output, a.receipt)

if __name__ == "__main__":
    main()
