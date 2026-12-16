#!/usr/bin/env python3
"""Generate a bounded, evidence-only VPN plan from the current RU semantic delta."""
import argparse
from weekly_run import manual_full
import csv
from datetime import date, timedelta, datetime, timezone
import json
import os
import re
from pathlib import Path

HEADER = re.compile(r"^## RU — added effective rules \((\d+)\)$", re.M)
RULE = re.compile(r"^- `(domain|full):([^`]+)`$")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
BATCH_SIZE = 20
RUN_BATCH_CAP = 8  # at most two waves with workflow max-parallel=4
RUN_TARGET_CAP = RUN_BATCH_CAP * BATCH_SIZE
ROTATION_MAX = 40
ROTATION_ANCHOR = date(2026, 12, 7)
COMPACT_ROOTS = set('ru su by kz xn--90ais xn--80ao21a xn--p1ai moscow tatar xn--80adxhks xn--p1acf xn--d1acj3b xn--c1avg xn--j1aef xn--80aswg xn--80asehdb yandex sber'.split())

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

def reviewed_weekly_holds(root=Path(__file__).resolve().parents[1]):
    """The checked-in Go non-import decisions, distinct from TSV HOLD."""
    return set(held_roots((root/"tools/ru-geosite-filter/weekly_review.go").read_text(encoding="utf-8")))


def compacted(host):
    return host.rsplit(".", 1)[-1] in COMPACT_ROOTS

def rotation(snapshot, rules, cycle_date):
    """Stable nine-day rotation, preserving the original published rule type."""
    hosts = [line.strip() for line in snapshot.splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if not hosts or len(hosts) != len(set(hosts)):
        raise ValueError("empty or duplicate UNKNOWN snapshot")
    if any(not valid_host(host) or compacted(host) for host in hosts):
        raise ValueError("UNKNOWN snapshot includes invalid or compacted hostname")
    # Keep the same partition even when a reviewed name is no longer published.
    hosts.sort()
    count = (len(hosts) + ROTATION_MAX - 1) // ROTATION_MAX
    day = (cycle_date - ROTATION_ANCHOR).days
    index = day % count
    selected = hosts[index::count]
    exact, suffix = set(rules.get("domain", [])), set(rules.get("domain_suffix", []))
    targets, absent = [], []
    for host in selected:
        if host in exact:
            kind = "full"
        elif host in suffix:
            kind = "domain"
        else:
            absent.append(host)
            continue
        targets.append((host, kind))
    active=sum(h in exact or h in suffix for h in hosts)
    return targets, dict(day=day, partition=index, partitions=count,
                         snapshot_size=len(hosts), active_unknown=active,
                         nominal_daily_quota=(active+count-1)//count,
                         actual_daily_quota=len(targets),
                         selected=selected, no_longer_explicit=absent)

def make_plan(report, held, out, unknown=(), rotation_info=None, cycle_date=None, pilot_limit=None, archive_hosts=()):
    targets, skipped = {}, []
    for line in parse_delta(report):
        match = RULE.fullmatch(line)
        if not match or not valid_host(match[2]) or compacted(match[2]):
            skipped.append(line)
            continue
        kind, host = match.groups()
        if host in targets and targets[host]["type"] != kind:
            raise ValueError("ambiguous rule type for " + host)
        targets[host] = dict(cohort="weekly_delta", type=kind, rule=host, host=host,
                             url="https://" + host + "/", markers="", source="current semantic delta")
    for host in held:
        if compacted(host):
            continue
        targets.setdefault(host, dict(cohort="weekly_hold", type="domain", rule=host, host=host,
                                     url="https://" + host + "/", markers="", source="reviewed hold list"))
    if cycle_date:
        for host in archive_hosts:
            targets.pop(host,None)
    for host, kind in unknown:
        if not valid_host(host) or compacted(host) or kind not in ("full", "domain"):
            raise ValueError("invalid UNKNOWN rotation target")
        entry=dict(cohort="weekly_unknown", type=kind, rule=host, host=host,
                   url="https://" + host + "/", markers="", source="archived UNKNOWN rotation")
        if cycle_date:
            targets[host]=entry
        else:
            targets.setdefault(host,entry)
    rows = [targets[h] for h in sorted(targets)]
    base_candidates=[]
    if cycle_date:
        base_candidates=[r for r in rows if r['cohort']!='weekly_unknown']
        if len(base_candidates)>2000:
            raise ValueError('daily candidate backlog exceeds cap')
        archived=[r for r in rows if r['cohort']=='weekly_unknown']
        if len(archived)>RUN_TARGET_CAP:
            raise ValueError('archive rotation exceeds per-run shard limit')
        rows=archived+base_candidates[:RUN_TARGET_CAP-len(archived)]
    pilot_omitted = []
    if pilot_limit is not None:
        if os.environ.get("GITHUB_EVENT_NAME")!="pull_request" or not 1<=pilot_limit<=BATCH_SIZE:
            raise ValueError("pilot limit only for read-only PR checks")
        pilot_omitted = [r["host"] for r in rows[pilot_limit:]]
        rows = rows[:pilot_limit]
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
    manifest = dict(planned_at=datetime.now(timezone.utc).isoformat(),source_run=os.environ.get("GITHUB_RUN_ID"), source_sha=os.environ.get("GITHUB_SHA"),
                    source_attempt=os.environ.get("GITHUB_RUN_ATTEMPT"), event=os.environ.get("GITHUB_EVENT_NAME"),
                    full_weekly_run=manual_full(),
                    cycle_key=cycle_date.isoformat() if cycle_date else None, targets=rows,
                    skipped=skipped, pilot_omitted=pilot_omitted, batch_count=len(batches), rotation=rotation_info,
                    base_candidates=base_candidates,archive_hosts=sorted(set(archive_hosts)))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return batches

def main():
    p = argparse.ArgumentParser()
    p.add_argument("report", type=Path)
    p.add_argument("held", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--unknown", type=Path)
    p.add_argument("--published-dat", type=Path)
    p.add_argument("--dat-decoder", type=Path, help="trusted prebuilt geosite-delta")
    p.add_argument("--cycle-date", type=date.fromisoformat)
    p.add_argument("--pilot-limit",type=int)
    a = p.parse_args()
    options = [a.unknown, a.published_dat, a.cycle_date]
    if any(options) and not all(options):
        p.error("UNKNOWN rotation requires snapshot, published DAT and cycle date")
    unknown, info, archive_hosts = [], None, []
    if all(options):
        from build_geosite_srs import parse_dat
        archive=a.unknown.read_text(encoding="utf-8")
        archive_hosts=[h.strip() for h in archive.splitlines() if h.strip() and not h.lstrip().startswith("#")]
        unknown, info = rotation(archive,
                                 parse_dat(a.published_dat, go_binary=a.dat_decoder)["RU"], a.cycle_date)
    batches = make_plan(a.report.read_text(encoding="utf-8"), held_roots(a.held.read_text(encoding="utf-8")), a.output, unknown, info, a.cycle_date, a.pilot_limit, archive_hosts)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        f.write("batches=" + json.dumps(batches) + "\n")
        f.write("has_targets=" + str(bool(batches)).lower() + "\n")
    print(f"VPN plan: {len(batches)} batches; evidence only")
if __name__ == "__main__":
    main()
