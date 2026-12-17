#!/usr/bin/env python3
"""Produce an actionable, read-only company/domain research queue from the DAT audit.

No external API access, no automated owner attribution, no changes to DIRECT.
"""
import argparse
import csv
from pathlib import Path


# Weak edges can justify investigation, never a DIRECT reason. CSP/preconnect
# alone and unverified seed names are deliberately excluded.
WEAK_SEED_SIGNALS = {"DNS_CNAME", "DNS_HTTPS", "DNS_SVCB", "HTTPS_REDIRECT",
                     "HTML_CANONICAL", "ASSETLINKS", "MANIFEST"}


def weak_diagnostic(meta):
    signals=set(meta.get("signals", []))
    kind=meta.get("diagnostic_kind")
    return (kind=="seed_dependency" and bool(meta.get("seeds")) and bool(signals & WEAK_SEED_SIGNALS)
            or kind=="external_inventory" and "EXTERNAL_INVENTORY" in signals
            and meta.get("dns_checked")=="yes")


def corporate_candidates(path, *, core_snapshot=None, policy=None, observed_at=None):
    """Admit priority evidence and narrowly selected reasonless diagnostics."""
    from datetime import datetime, timezone
    import re
    from discover_corporate_domains import load_seeds, is_target, CORE_CLASS
    from discovery_graph import load_denylist, matches_suffix
    denylist = load_denylist()
    seeds={host for _,host in load_seeds(Path("data/corporate_discovery_seeds.tsv"))}
    observed_at = observed_at or datetime.now(timezone.utc).isoformat()
    policy = policy or {}
    result={}
    with path.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream,delimiter="\t"):
            host=row["domain"]
            if (not is_target(host) or any(matches_suffix(host, suffix) for suffix in denylist)
                    or row["other_dat_categories"]
                    or row["review_decision"]!="UNREVIEWED" or row["auto_direct"]!="NO"
                    or row["review_priority"] not in {"PRIORITY_MANUAL_REVIEW","WEAK_FOREIGN_DEPENDENCY"}):
                continue
            signals=set(row["signals"].split(",")) - {""}
            observed={cell.split(" (",1)[0] for cell in row["seeds"].split("; ")}
            verified=sorted(seeds & observed)
            # New DNS, canonical, manifest and assetlinks edges are provenance
            # only. Keep the existing reason contract and independent VPN gates.
            reasons={"corporate_san_or_seed"} if verified and signals&{"TLS_SAN","CT_SAN"} else set()
            asns = set(row["matched_core_asns"].split(",")) - {""}
            valid_core = (core_snapshot and row["dns_checked"] == "yes" and asns
                          and all(re.fullmatch(r"AS[1-9][0-9]*", a)
                                  and policy.get(int(a[2:]), (None,))[0] == CORE_CLASS for a in asns))
            if valid_core:
                reasons.add("ru_asn_ip")
            diagnostic=None
            if row["review_priority"]=="WEAK_FOREIGN_DEPENDENCY":
                # Never grant positive reasons from a weak review row.
                reasons=set()
                if verified and signals & WEAK_SEED_SIGNALS:
                    diagnostic="seed_dependency"
                elif "EXTERNAL_INVENTORY" in signals and row["dns_checked"]=="yes":
                    diagnostic="external_inventory"
            if not reasons and diagnostic is None:
                continue
            entry={"reasons":sorted(reasons),"signals":sorted(signals),"seeds":verified,
                   "evidence":row["evidence"][:2048],
                   "first_seen_at":observed_at,"first_source":"corporate_audit","first_seen_quality":"observed","last_seen_at":observed_at}
            if diagnostic:
                entry.update(diagnostic_kind=diagnostic,dns_checked=row["dns_checked"])
            if valid_core and "ru_asn_ip" in reasons:
                entry["matched_core_asns"] = sorted(asns)
            result[host] = merge_provenance(result.get(host, {}), entry)
    return result


def corporate_admission_summary(queue):
    """Count admitted evidence and diagnostics without granting DIRECT reasons."""
    from collections import Counter
    empty = [item for item in queue.values() if not item["reasons"]]
    if any(not weak_diagnostic(item) for item in empty):
        raise ValueError("empty reasons in admitted corporate queue without diagnostic evidence")
    return {"accepted": len(queue),
            "reasons": dict(Counter(reason for item in queue.values() for reason in item["reasons"])),
            "empty_reasons": len(empty)}


def official_candidates(path, *, base, run, attempt, event, rolling_sha, categories,
                        reviews, banned, weekly_holds=(), observed_at=None):
    """Same-attempt exact endpoint diagnostics; documentation grants no DIRECT reason."""
    from datetime import datetime, timezone
    import json
    import re
    from fetch_official_endpoints import validate_official_input, level0
    if (not re.fullmatch(r"[0-9a-f]{64}", rolling_sha or "")
            or not re.fullmatch(r"[0-9a-f]{40}", base or "")
            or not re.fullmatch(r"[1-9][0-9]*", run or "")
            or not re.fullmatch(r"[1-9][0-9]*", attempt or "")):
        raise ValueError("invalid official intake identity")
    with path.open("rb") as stream:
        raw=stream.read(8*1024*1024+1)
    if len(raw)>8*1024*1024:
        raise ValueError("official research exceeds size bound")
    official=json.loads(raw)
    validate_official_input(official,base,run,attempt,event,rolling_sha)
    stamp=observed_at or datetime.now(timezone.utc).isoformat()
    return {row["host"]:dict(reasons=[],signals=["OFFICIAL_ENDPOINT"],seeds=[],
                            official_endpoints=row["provenance"],
                            official_observation=dict(source_sha=base,source_run=run,
                                source_attempt=attempt,event=event,rolling_sha256=rolling_sha),
                            first_seen_at=stamp,first_source="official_endpoints",
                            first_seen_quality="observed",last_seen_at=stamp)
            for row in official["candidates"]
            if level0(row["host"],categories,reviews,banned,weekly_holds) is None}


def merge_provenance(old, new):
    """Merge reasons and source metadata without replacing stronger evidence."""
    merged = dict(old)
    merged.update(new)
    for key in ("reasons", "signals", "seeds", "matched_core_asns"):
        if key in old or key in new:
            merged[key] = sorted(set(old.get(key, [])) | set(new.get(key, [])))
    for key, choose in (("first_seen_at", min), ("last_seen_at", max)):
        values = [v for v in (old.get(key), new.get(key)) if v]
        if values:
            merged[key] = choose(values)
    if old.get("first_seen_at") and (not new.get("first_seen_at") or old["first_seen_at"]<=new["first_seen_at"]):
        for key in ("first_source","first_seen_quality"):
            if key in old:
                merged[key]=old[key]
            else:
                merged.pop(key,None)
    evidence = list(dict.fromkeys(v for v in (old.get("evidence"), new.get("evidence")) if v))
    if evidence:
        merged["evidence"] = "; ".join(evidence)[:2048]
    return merged


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("audit", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    import subprocess
    from locked_geosite_inputs import locked_cli
    subprocess.run([locked_cli()[1], "research-queue", args.audit, args.output], check=True)


if __name__ == "__main__":
    main()
