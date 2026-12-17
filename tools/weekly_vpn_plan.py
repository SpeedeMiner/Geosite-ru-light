#!/usr/bin/env python3
"""Generate a bounded, evidence-only VPN plan from the current RU semantic delta."""
import re
from pathlib import Path

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
BATCH_SIZE = 20
RUN_BATCH_CAP = 8  # at most two waves with workflow max-parallel=4
RUN_TARGET_CAP = RUN_BATCH_CAP * BATCH_SIZE
COMPACT_ROOTS = set('ru su by kz xn--90ais xn--80ao21a xn--p1ai moscow tatar xn--80adxhks xn--p1acf xn--d1acj3b xn--c1avg xn--j1aef xn--80aswg xn--80asehdb yandex sber'.split())

def valid_host(host):
    return (len(host) <= 253 and "." in host and
            all(LABEL.fullmatch(x) for x in host.split(".")) and
            not host.rsplit(".", 1)[1].isdigit() and
            not host.endswith((".local", ".localhost", ".internal", ".arpa")))

def held_roots(source):
    body = source.split("var reviewedWeeklyHeldRoots = map[string]bool{", 1)[1].split("}", 1)[0]
    rows = [line.strip() for line in body.splitlines() if line.strip()]
    result = []
    for row in rows:
        match = re.fullmatch(r'"([^"]+)":\s*true,', row)
        if not match or not valid_host(match[1]):
            raise ValueError("invalid held suffix: " + row)
        result.append(match[1])
    if len(result) != len(set(result)):
        raise ValueError("duplicate held suffix")
    return result

def reviewed_weekly_holds(root=Path(__file__).resolve().parents[1]):
    """The checked-in Go non-import decisions, distinct from TSV HOLD."""
    return set(held_roots((root/"tools/ru-geosite-filter/weekly_review.go").read_text(encoding="utf-8")))


def compacted(host):
    return host.rsplit(".", 1)[-1] in COMPACT_ROOTS

def main():
    # Compatibility entrypoint; the normal workflow uses the trusted Go CLI.
    import argparse
    import subprocess
    from locked_geosite_inputs import locked_cli

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("held", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--unknown", type=Path)
    p.add_argument("--published-dat", type=Path)
    p.add_argument("--dat-decoder", type=Path)
    p.add_argument("--cycle-date")
    p.add_argument("--pilot-limit", type=int)
    a = p.parse_args()
    binary = a.dat_decoder if a.dat_decoder is not None else locked_cli()[1]
    args = [binary, "vpn-plan", a.report, a.held, a.output]
    for key in ("unknown", "published_dat", "cycle_date", "pilot_limit"):
        value = getattr(a, key)
        if value is not None:
            args.extend(["--" + key.replace("_", "-"), str(value)])
    subprocess.run(args, check=True)


if __name__ == "__main__":
    main()
