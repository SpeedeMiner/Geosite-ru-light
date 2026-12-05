"""Bounded positive HTTPS controls; failures are exit diagnostics, not domain evidence."""
import json

# Independent operators; no enumeration of compacted zones. Explicit controls
# only, never candidates. Require two of four with verified expected status.
CONTROLS={"example.com":200,"www.iana.org":200,"www.wikipedia.org":200,"www.cloudflare.com":200}
MIN_PASS=2

def evaluate(observations):
    rows={}
    for host,expected in CONTROLS.items():
        obs=observations.get(host,{})
        hops=obs.get("hops") or []
        last=hops[-1] if hops else {}
        ok=(not obs.get("error") and bool(hops) and
            all(h.get("tls_verified") is True and h.get("tcp") is True and h.get("tls") is True for h in hops)
            and last.get("http")==expected and bool(str(last.get("body_sample","")).strip()))
        rows[host]={"ok":bool(ok),"http":last.get("http"),"error":obs.get("error") or last.get("error")}
    passed=sum(r["ok"] for r in rows.values())
    return {"status":"HEALTHY" if passed>=MIN_PASS else "VPN_EXIT_DEGRADED","passed":passed,"controls":rows}

def check(probe,asn,phase):
    report=evaluate(probe(list(CONTROLS)))
    print("VPN_CANARY "+json.dumps(dict(report,asn=asn,phase=phase),sort_keys=True),flush=True)
    return report
