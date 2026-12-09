#!/usr/bin/env python3
"""Verify release downloads and all CDN-distributed files against the sealed build."""
import concurrent.futures
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

NAME = re.compile(r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|RU\.dat\.sha256sum|RU_categories\.txt|RU_hydra_appended_categories\.txt|RU_new_sources\.txt|srs\.sha256sum|mrs\.sha256sum)")
CDN = re.compile(r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|mrs\.sha256sum)")

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def manifest(path, expected_sha):
    if not re.fullmatch("[0-9a-f]{64}", expected_sha) or digest(path) != expected_sha:
        raise ValueError("sealed manifest hash mismatch")
    entries = {}
    for line in path.read_text(encoding="ascii").splitlines():
        value, name = line.split("  ", 1)
        if not re.fullmatch("[0-9a-f]{64}", value) or not NAME.fullmatch(name) or name in entries:
            raise ValueError("invalid manifest entry")
        entries[name] = value
    if len(entries) != 43:
        raise ValueError(f"unexpected release file count: {len(entries)}")
    from routing_assertions import CATEGORIES
    required = {"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                "geosite_srs.sha256sum", "geosite_mrs.sha256sum"}
    required.update(f"geosite_{category}.{ext}" for category in CATEGORIES for ext in ("srs", "mrs"))
    if set(entries) != required:
        raise ValueError("release artifact contract changed")
    return entries

# Absolute offsets from each channel's first attempt. Only failed assets
# are retried. A shared schedule avoids multiplying the sleep by worker waves.
RELEASE_RETRIES = (0, 15, 45, 90)
CDN_RETRIES = (0, 15, 45, 105, 195, 315, 435, 555)
MAX_WORKERS = 16

def verify(item):
    url, expected = item
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "asset"
        try:
            subprocess.run(["curl", "-fsSL", "--connect-timeout", "8", "--max-time", "15",
                            "--max-filesize", "2097152", "-o", str(path), url], check=True)
            return digest(path) == expected
        except (OSError, subprocess.SubprocessError):
            return False

def verify_channel(jobs, offsets, *, check=verify, clock=time.monotonic, sleep=time.sleep, channel="delivery"):
    pending = list(jobs)
    started = clock()
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for offset in offsets:
            if not pending:
                break
            delay = started + offset - clock()
            if delay > 0:
                sleep(delay)
            results = list(pool.map(check, pending))
            pending = [item for item, ok in zip(pending, results) if not ok]
            print(f"Delivery {channel} attempt={offsets.index(offset)+1} offset={offset}s: {len(pending)} pending", flush=True)
    return [url for url, _ in pending]

def verify_distribution(seal, expected_sha, repo, summary_path):
    """Verify all sealed downloads; return counts only after full success."""
    entries = manifest(seal, expected_sha)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("invalid repository")
    release = f"https://github.com/{repo}/releases/download/latest-optimized"
    cdn = f"https://cdn.jsdelivr.net/gh/{repo}@release"
    release_jobs = [(f"{release}/{name}", value) for name, value in entries.items()]
    cdn_jobs = [(f"{cdn}/{name}", value) for name, value in entries.items() if CDN.fullmatch(name)]
    # Independent channels: a slow CDN must not postpone release verification.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        release_result = pool.submit(verify_channel, release_jobs, RELEASE_RETRIES, channel="GitHub Releases")
        cdn_result = pool.submit(verify_channel, cdn_jobs, CDN_RETRIES, channel="jsDelivr CDN")
        failed = release_result.result() + cdn_result.result()
    total = len(release_jobs) + len(cdn_jobs)
    summary = f"Delivery verification: {total-len(failed)}/{total} downloads matched sealed SHA-256."
    print(summary)
    with open(summary_path, "a", encoding="utf-8") as out:
        out.write(summary + "\n")
        for url in failed:
            out.write(f"- Mismatch or unavailable: {url}\n")
    if failed:
        raise SystemExit(1)
    return {"release": len(release_jobs), "cdn": len(cdn_jobs)}


def main():
    import sys
    verify_distribution(Path(sys.argv[1]), os.environ["BUNDLE_SHA"],
                        os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_STEP_SUMMARY"])

if __name__ == "__main__":
    main()
