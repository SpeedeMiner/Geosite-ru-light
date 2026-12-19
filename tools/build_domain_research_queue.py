#!/usr/bin/env python3
"""Produce an actionable, read-only company/domain research queue from the DAT audit.

No external API access, no automated owner attribution, no changes to DIRECT.
"""
import argparse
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


def corporate_candidates(path, *, core_snapshot=None, policy=None, observed_at=None, go_binary=None):
    """Native corporate admission; the caller still validates the CORE receipt."""
    from datetime import datetime, timezone
    import json
    from discovery_cursor_artifact import native
    root = Path(__file__).resolve().parents[1]
    request = dict(path=str(path), seeds=str(Path("data/corporate_discovery_seeds.tsv")),
                   denylist=str(root/"data/shared-infra-denylist.txt"), core=bool(core_snapshot),
                   policy=policy or {}, stamp=observed_at or datetime.now(timezone.utc).isoformat())
    return json.loads(native("corporate-intake", raw=json.dumps(request).encode(), go_binary=go_binary))


def corporate_admission_summary(queue):
    """Count admitted evidence and diagnostics without granting DIRECT reasons."""
    import json
    from discovery_cursor_artifact import native
    return json.loads(native("corporate-intake", "summary", raw=json.dumps(queue).encode()))


def official_candidates(path, *, base, run, attempt, event, rolling_sha, categories,
                        reviews, banned, weekly_holds=(), observed_at=None, go_binary=None):
    """Same-attempt exact endpoint diagnostics; documentation grants no DIRECT reason."""
    from datetime import datetime, timezone
    import json
    from discovery_cursor_artifact import native
    request = dict(path=str(path), registry="data/official-endpoint-sources.json",
                   source_sha=base, source_run=run, source_attempt=attempt,
                   event=event, rolling_sha256=rolling_sha, categories=categories,
                   reviews=reviews, banned=sorted(banned), weekly_holds=sorted(weekly_holds),
                   stamp=observed_at or datetime.now(timezone.utc).isoformat())
    return json.loads(native("official-intake", "intake", raw=json.dumps(request).encode(), go_binary=go_binary))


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
