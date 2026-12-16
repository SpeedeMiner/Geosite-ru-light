#!/usr/bin/env python3
"""Independent, versioned golden routing assertions (JSON subset of YAML)."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

CATEGORIES = set("RU BLOCK APPLE EPICGAMES ESCAPEFROMTARKOV FACEIT GITHUB GOOGLE-DEEPMIND GOOGLE-PLAY MICROSOFT PINTEREST RIOT STEAM TELEGRAM TWITCH TWITCH-ADS WIN-SPY YOUTUBE".split())
HOST = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")

def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(data) != {"must_match_ru", "must_not_match_ru"}:
        raise ValueError("invalid routing assertion keys")
    groups = list(data.values())
    if any(not isinstance(group, list) or not group for group in groups):
        raise ValueError("empty routing assertions")
    hosts = [host for group in groups for host in group]
    if any(not isinstance(host, str) or not HOST.fullmatch(host) for host in hosts):
        raise ValueError("invalid assertion hostname")
    if len(set(hosts)) != len(hosts) or not 50 <= len(hosts) <= 100:
        raise ValueError("expected 50–100 distinct routing assertions")
    return data

def matches(host, rules):
    exact = rules.get("domain", [])
    suffix = rules.get("domain_suffix", [])
    return host in exact or any(host == root or host.endswith("." + root) for root in suffix)

def check(path, rules, label):
    data = load(path)
    failed = [host for host in data["must_match_ru"] if not matches(host, rules)]
    forbidden = [host for host in data["must_not_match_ru"] if matches(host, rules)]
    if failed or forbidden:
        raise ValueError(f"{label}: missing RU coverage={failed}; forbidden RU coverage={forbidden}")
    print(f"{label}: {sum(map(len, data.values()))} golden routing assertions passed")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", required=True, type=Path)
    p.add_argument("--assertions", default="tests/routing_assertions.yaml")
    args = p.parse_args()
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="geosite-dat-assertions-") as tmp:
        binary = Path(tmp) / "geosite-delta"
        subprocess.run(["go", "-C", root, "build", "-o", binary,
                        "./tools/geosite-delta"], check=True)
        subprocess.run([binary, "dat-assertions", "--dat", args.dat,
                        "--assertions", args.assertions], check=True)

if __name__ == "__main__":
    main()
