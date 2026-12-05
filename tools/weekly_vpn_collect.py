#!/usr/bin/env python3
"""Validate per-host VPN evidence. Never authorize routing changes."""
import argparse
import csv
import json
from ipaddress import ip_address
from weekly_vpn_classify import classify
from pathlib import Path

def collect(plan, results):
    manifest = json.loads((plan / "manifest.json").read_text())
    expected = {r["host"]: r for r in manifest["targets"]}
    if len(expected) != len(manifest["targets"]):
        raise ValueError("duplicate target")
    evidence = {host: {} for host in expected}
    errors, partition = [], set()
    for i in range(manifest["batch_count"]):
        with (plan / f"batch-{i:03d}.tsv").open(newline="") as f:
            names = [r["host"] for r in csv.DictReader(f, delimiter="\t")]
        batch = set(names)
        if len(names) != len(batch) or partition & batch:
            raise ValueError("overlapping batches")
        partition |= batch
        files = list((results / f"weekly-vpn-shard-{i}").rglob("vpnobratno-observations.jsonl"))
        if not files:
            errors.append(f"batch {i}: missing observations")
        for path in files:
            for line in path.read_text().splitlines():
                try:
                    r = json.loads(line)
                    host, asn = r["host"], str(r["vpn_asn"])
                    if (host not in batch or host not in expected or not asn.isdecimal() or int(asn) <= 0
                        or r.get("vpn_country") != "RU" or r.get("asn_conflict") is not False
                        or r.get("verified_by_sources", 0) < 2 or not r.get("vpn_exit_ip")
                        or any(r.get(k) != manifest.get(k) for k in ("source_run","source_sha","source_attempt"))
                        or r.get("url") != expected[host]["url"] or r.get("type") != expected[host]["type"]):
                        raise ValueError("unverified/off-plan observation")
                    if asn in evidence[host]:
                        raise ValueError("duplicate host/ASN observation")
                    if r.get("engine") == "utls-chrome":
                        obs = r.get("evidence")
                        if (not isinstance(obs,dict) or obs.get("host") != host or
                                classify(obs)[0] != r.get("verdict") or
                                r.get("observed_at") != obs.get("observed_at") or
                                not ip_address(r["vpn_exit_ip"]).is_global or
                                ip_address(r["vpn_exit_ip"]).is_multicast):
                            raise ValueError("invalid uTLS evidence")
                    evidence[host][asn] = r
                except (KeyError, ValueError, TypeError) as e:
                    errors.append(f"batch {i}: {e}")
    if partition != set(expected):
        raise ValueError("batch partition mismatch")
    rows = []
    for host, by_asn in sorted(evidence.items()):
        replies = [a for a,r in by_asn.items() if r.get("tls_verify_result") == 0 and isinstance(r.get("http"), int) and 100 <= r["http"] <= 599]
        available = [a for a,r in by_asn.items() if a in replies and r.get("state") == "available" and 200 <= r["http"] < 300]
        status = ("INCOMPLETE" if len(by_asn) < 2 else "TWO_RU_2XX" if len(available) >= 2 else
                  "TWO_RU_HTTP_RESPONSES" if len(replies) >= 2 else "REVIEW_NETWORK_OR_TLS")
        new = {a:r for a,r in by_asn.items() if r.get("engine") == "utls-chrome"}
        verdicts = {a:classify(r["evidence"])[0] for a,r in new.items()}
        complete = len(new)>=2 and len({r["vpn_exit_ip"] for r in new.values()})>=2
        values = set(verdicts.values())
        verdict = next(iter(values)) if complete and len(values)==1 else "GEO_OR_WAF_BLOCKED" if complete and "GEO_OR_WAF_BLOCKED" in values else "UNKNOWN"
        rows.append(dict(host=host, cohort=expected[host]["cohort"], status=status,
                         distinct_asns=sorted(by_asn), valid_http_asns=replies, available_asns=available,
                         rule_type=expected[host]["type"], verdict=verdict,
                         legacy_verdict={"INFRA_EXPECTED":"INFRASTRUCTURE","GEO_OR_WAF_BLOCKED":"UNKNOWN"}.get(verdict,verdict), asn_verdicts=verdicts,
                         utls_complete=complete, contradictory=complete and len(values)>1,
                         last_checked_at=max((r.get('observed_at','') for r in new.values()), default='')))
    return dict(schema_version=2,event=manifest.get("event"),week_key=manifest.get("week_key"),
                utls_complete=sum(r["utls_complete"] for r in rows),
                source_run=manifest["source_run"], source_sha=manifest["source_sha"],
                source_attempt=manifest["source_attempt"], targets=len(expected),
                complete=sum(len(r["distinct_asns"]) >= 2 for r in rows),
                skipped=manifest["skipped"], pilot_omitted=manifest.get("pilot_omitted",[]), errors=errors, rows=rows,
                policy="Network evidence only; no automatic RU approval or ownership inference.")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("plan", type=Path)
    p.add_argument("results", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    report = collect(a.plan, a.results)
    a.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f'VPN evidence: {report["complete"]}/{report["targets"]} hosts with two verified distinct RU ASNs; skipped={len(report["skipped"])} integrity_errors={len(report["errors"])}')
    if report["complete"] != report["targets"] or report["utls_complete"] != report["targets"] or report["errors"] or report["skipped"]:
        raise SystemExit(1)
if __name__ == "__main__":
    main()
