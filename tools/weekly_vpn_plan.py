#!/usr/bin/env python3
"""Generate a bounded, evidence-only VPN plan from the current RU semantic delta."""
import argparse
import csv
import json
import os
import re
from pathlib import Path

HEADER = re.compile(r"^## RU — added effective rules \((\d+)\)$", re.M)
RULE = re.compile(r"^- `(domain|full):([^`]+)`$")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
BATCH_SIZE = 20

def valid_host(host):
    return (len(host) <= 253 and "." in host and
            all(LABEL.fullmatch(x) for x in host.split(".")) and
            not host.rsplit(".", 1)[1].isdigit() and
            not host.endswith((".local", ".localhost", ".internal", ".arpa")))

def parse_delta(report):
    matches = list(HEADER.finditer(report))
    if len(matches) != 1:
        raise ValueError("expected exactly one RU additions section")
    match = matches[0]
    section = report[match.end():].split("\n## ", 1)[0]
    entries = [line for line in section.splitlines() if line.strip()]
    if len(entries) != int(match[1]):
        raise ValueError("RU delta count mismatch")
    return entries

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

def make_plan(report, held, out):
    targets, skipped = {}, []
    for line in parse_delta(report):
        match = RULE.fullmatch(line)
        if not match or not valid_host(match[2]):
            skipped.append(line)
            continue
        kind, host = match.groups()
        if host in targets and targets[host]["type"] != kind:
            raise ValueError("ambiguous rule type for " + host)
        targets[host] = dict(cohort="weekly_delta", type=kind, rule=host, host=host,
                             url="https://" + host + "/", markers="", source="current semantic delta")
    for host in held:
        targets.setdefault(host, dict(cohort="weekly_hold", type="domain", rule=host, host=host,
                                     url="https://" + host + "/", markers="", source="reviewed hold list"))
    rows = [targets[h] for h in sorted(targets)]
    if len(rows) > 256 * BATCH_SIZE:
        raise ValueError("too many candidates for Actions matrix; no silent truncation")
    out.mkdir(parents=True, exist_ok=False)
    batches = []
    for start in range(0, len(rows), BATCH_SIZE):
        n = start // BATCH_SIZE
        batches.append(n)
        with (out / f"batch-{n:03d}.tsv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["cohort","type","rule","host","url","markers","source"], delimiter="\t")
            writer.writeheader()
            writer.writerows(rows[start:start+BATCH_SIZE])
    manifest = dict(source_run=os.environ.get("GITHUB_RUN_ID"), source_sha=os.environ.get("GITHUB_SHA"),
                    source_attempt=os.environ.get("GITHUB_RUN_ATTEMPT"), targets=rows,
                    skipped=skipped, batch_count=len(batches))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return batches

def main():
    p = argparse.ArgumentParser()
    p.add_argument("report", type=Path)
    p.add_argument("held", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    batches = make_plan(a.report.read_text(encoding="utf-8"), held_roots(a.held.read_text(encoding="utf-8")), a.output)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        f.write("batches=" + json.dumps(batches) + "\n")
        f.write("has_targets=" + str(bool(batches)).lower() + "\n")
    print(f"VPN plan: {len(batches)} batches; evidence only")
if __name__ == "__main__":
    main()
