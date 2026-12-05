"""Bounded positive HTTPS controls; failures are exit diagnostics, not domain evidence."""
import json
from weekly_vpn_classify import classify, valid_tls_trust

# Independent operators; no enumeration of compacted zones. Explicit controls
# only, never candidates. Require three of five with verified expected status.
CONTROLS={"www.rbc.ru":200,"www.cbr.ru":200,"mail.ru":200,"www.rambler.ru":200,"www.rt.ru":200}
MIN_PASS=3

def evaluate(observations):
    rows={}
    for host,expected in CONTROLS.items():
        obs=observations.get(host,{})
        hops=obs.get("hops") or []
        last=hops[-1] if hops else {}
        ok=(not obs.get("error") and bool(hops) and
            all(h.get("tls_verified") is True and h.get("tcp") is True and h.get("tls") is True and valid_tls_trust(h,required=True) for h in hops)
            and last.get("http")==expected and classify(obs)[0]=="ALIVE_RU")
        verdict,reason=classify(obs)
        rows[host]={"ok":bool(ok),"http":last.get("http"),"error":obs.get("error") or last.get("error"),"verdict":verdict,"reason":reason}
    passed=sum(r["ok"] for r in rows.values())
    return {"status":"HEALTHY" if passed>=MIN_PASS else "VPN_EXIT_DEGRADED","passed":passed,"controls":rows}

def check(probe,asn,phase):
    report=evaluate(probe(list(CONTROLS)))
    print("VPN_CANARY "+json.dumps(dict(report,asn=asn,phase=phase),sort_keys=True),flush=True)
    return report

def valid_receipt(receipt):
    if not isinstance(receipt,dict):return False
    for phase in ("pre","post"):
        row=receipt.get(phase)
        if not isinstance(row,dict) or row.get("status")!="HEALTHY":return False
        controls=row.get("controls")
        if not isinstance(controls,dict) or set(controls)!=set(CONTROLS):return False
        if any(not isinstance(v,dict) or type(v.get("ok")) is not bool for v in controls.values()):return False
        passed=sum(v["ok"] for v in controls.values())
        if passed<MIN_PASS or row.get("passed")!=passed:return False
        if any(v["ok"] and (v.get("http")!=CONTROLS[h] or v.get("error") or v.get("verdict")!="ALIVE_RU") for h,v in controls.items()):return False
    return True
