#!/usr/bin/env python3
"""Fail-closed registry-level checks. No exclusion from recursive NXDOMAIN alone."""
import sys
import time
import json
from pathlib import Path

from weekly_vpn_plan import valid_host, compacted

DOMAIN_TIMEOUT=45
BATCH_BUDGET=360
MAX_BATCH_HOSTS=40
PSL_BATCH_HOSTS=256
PSL_BATCH_BYTES=96*1024

from locked_geosite_inputs import COUNTERS


def registry_transport(mode, *args, raw=None):
    from discovery_cursor_artifact import native
    fields = {"parent": ("dns",), "expiry": ("dns",), "children": ("dns",),
              "rdap": ("rdap",), "whois": ("dns", "tcp", "whois"),
              **dict.fromkeys(("check", "batch", "review"),
                              ("dns", "tcp", "rdap", "whois", "cache_lookups", "cache_hits"))}[mode]
    try:
        report = json.loads(native("vpn-evidence", "registration", mode, *args, **({"raw": raw} if raw is not None else {})))
    except BaseException:
        # A killed worker cannot provide reliable partial counters. The outer
        # deadline still propagates; telemetry never changes authorization.
        COUNTERS.incomplete(fields)
        raise
    for key, count in report["counts"].items():
        COUNTERS.add(key, count)
    if report.get("error"):
        raise ValueError(report["error"])
    return report["value"]


def registration_psl(hosts):
    """Resolve roots with the embedded, digest-pinned PSL through the Go CLI."""
    hosts=list(dict.fromkeys(hosts))
    result={}
    if not hosts:
        return result
    if any(not isinstance(host,str) or not host for host in hosts):
        raise ValueError("invalid PSL host list")
    from discovery_cursor_artifact import native
    for offset in range(0,len(hosts),PSL_BATCH_HOSTS):
        chunk=hosts[offset:offset+PSL_BATCH_HOSTS]
        raw=json.dumps({"hosts":chunk},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
        if len(raw)>PSL_BATCH_BYTES:
            raise ValueError("PSL batch input too large")
        report=json.loads(native("vpn-evidence","registration","psl",raw=raw))
        if not isinstance(report,dict) or report.get("error"):
            raise ValueError("native PSL lookup failed")
        rows=report.get("value")
        if not isinstance(rows,dict) or set(rows)!=set(chunk):
            raise ValueError("invalid native PSL inventory")
        for host,row in rows.items():
            if (not isinstance(row,dict) or set(row)!={"root","shared_zone"}
                    or (row["root"] is not None and not isinstance(row["root"],str))
                    or type(row["shared_zone"]) is not bool):
                raise ValueError("invalid native PSL row")
        result.update(rows)
    return result


def registrable(host):
    if not valid_host(host) or compacted(host):
        return None
    return registration_psl([host])[host]["root"]

def _native_registry(mode, targets, *, budget, domain_timeout, require_registry=False):
    request = dict(targets=[dict(host=host, root=root or "") for host, root in targets],
                   budget=budget, domain_timeout=domain_timeout, require_registry=require_registry)
    return registry_transport(mode, raw=json.dumps(request).encode())


def check(host, *, require_registry=False):
    started=time.monotonic()
    try:
        root=registrable(host)
    except Exception as exc:
        return {"status":"inconclusive","reason":"registrable_lookup_error","error":type(exc).__name__}
    remaining=DOMAIN_TIMEOUT-(time.monotonic()-started)
    if remaining<=0:
        return {"status":"inconclusive","reason":"registration_domain_deadline"}
    if root is None:
        return {"status":"inconclusive","reason":"no_safe_registrable_domain"}
    return _native_registry("check", [(host, root)], budget=remaining,
                            domain_timeout=DOMAIN_TIMEOUT, require_registry=require_registry)[host]


def batch(hosts, *, budget=BATCH_BUDGET, domain_timeout=DOMAIN_TIMEOUT, require_registry=False):
    """Resolve all ICANN roots in one bounded native PSL request, then audit in Go."""
    started=time.monotonic()
    hosts=list(dict.fromkeys(hosts))
    if len(hosts)>MAX_BATCH_HOSTS or not 0<budget<=BATCH_BUDGET or not 0<domain_timeout<=DOMAIN_TIMEOUT:
        raise ValueError("invalid registration batch limits")
    if not hosts:
        return {}
    try:
        psl=registration_psl(hosts)
    except Exception:
        return {h:{"status":"inconclusive","reason":"icann_psl_unavailable"} for h in hosts}
    targets=[(h, psl[h]["root"]) for h in hosts]
    remaining=budget-(time.monotonic()-started)
    if remaining<=0:
        return {h:{"status":"inconclusive","reason":"batch_budget_exhausted"} for h in hosts}
    return _native_registry("batch", targets, budget=remaining,
                            domain_timeout=domain_timeout, require_registry=require_registry)


def review(hosts):
    """Read-only expiry audit: reuse registry cache/rate limits across all nine roots."""
    hosts=list(dict.fromkeys(hosts))
    psl=registration_psl(hosts)
    return _native_registry("review", [(h, psl[h]["root"]) for h in hosts],
                            budget=135*max(1,len(hosts)), domain_timeout=DOMAIN_TIMEOUT)

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("domain",nargs="?")
    p.add_argument("--batch",action="store_true",help="read newline-separated hosts from stdin or --input")
    p.add_argument("--input",type=Path)
    p.add_argument("--parking-scope",action="store_true",help="require independent RDAP identity even for delegated names")
    p.add_argument("--budget",type=float,default=BATCH_BUDGET)
    p.add_argument("--operation-metrics",action="store_true")
    a=p.parse_args()
    if a.batch:
        if a.domain:
            p.error("--batch uses stdin or --input")
        if a.input:
            with a.input.open(encoding="utf-8") as stream:
                raw=stream.read(16385)
        else:
            raw=sys.stdin.read(16385)
        if len(raw)>16384:
            p.error("registration batch input too large")
        hosts=[h.strip() for h in raw.splitlines() if h.strip()]
        print(json.dumps(batch(hosts,budget=a.budget,require_registry=a.parking_scope),indent=2,sort_keys=True))
    else:
        if not a.domain or a.input:
            p.error("a domain or --batch is required")
        result=check(a.domain,require_registry=a.parking_scope)
        print(json.dumps(result,indent=2))
    if a.operation_metrics:
        print("OPERATION_COUNTS "+json.dumps(COUNTERS.snapshot(),sort_keys=True),file=sys.stderr)

if __name__=="__main__":
    main()
