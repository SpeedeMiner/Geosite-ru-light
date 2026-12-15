"""P1.1.2 parking evidence and shadow readiness, never rule authorization."""
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from urllib.parse import urlsplit
from ipaddress import ip_address
import re
from parking_fingerprints import REGISTRY_PATH, confirmed_parked, hop_signals, entries
from weekly_vpn_classify import classify, valid_tls_trust

REGISTRY_SHA=sha256(REGISTRY_PATH.read_bytes()).hexdigest()
CATEGORIES={"dns_ns","dns_cname","tls_cert","html_content"}
WEAK={"default_hosting","lander_script","shutdown_ru","icq_shutdown","lander_path"}
FINGERPRINTS={item["id"]:(category,strength) for category in CATEGORIES
              for strength in ("strong","supporting") for item in entries(category,strength)
              if item["id"] not in WEAK}
SHA=re.compile(r"[0-9a-f]{64}")
STATES={"parking_quarantine","ready_for_parked_exclusion"}

def observation(obs):
    # Phase A deliberately restricts authorization evidence to exact-host
    # direct, complete verified HTTPS. Other PARKED signals are diagnostic.
    if classify(obs)[0]!="PARKED" or obs.get("error"):
        return None
    hops=obs.get("hops") or []
    if len(hops)!=1:
        return None
    h=hops[0]
    try:
        u=urlsplit(h.get("url",""))
        if (u.scheme!="https" or u.hostname!=obs.get("host") or u.port not in (None,443)
                or u.username is not None or u.password is not None or h.get("url")!=obs.get("final_url")):
            return None
    except (TypeError,ValueError):
        return None
    if (h.get("error") or h.get("tcp") is not True or h.get("tls") is not True
            or h.get("tls_verified") is not True or not valid_tls_trust(h,required=True)
            or h.get("truncated") is True or type(h.get("http")) is not int or not 200<=h["http"]<300):
        return None
    signals=[s for s in hop_signals(h) if s["category"] in CATEGORIES and s["id"] not in
             WEAK]
    if not confirmed_parked(signals):
        return None
    return dict(registry_sha256=REGISTRY_SHA,categories=sorted({s["category"] for s in signals}),
                strong_page=any(s["category"]=="html_content" and s["strength"]=="strong" for s in signals),
                fingerprints=sorted({s["id"] for s in signals}))

def utc(s):
    t=datetime.fromisoformat(s.replace("Z","+00:00"))
    if t.tzinfo is None:
        raise ValueError("missing timezone")
    return t.astimezone(timezone.utc)

def valid_receipt(c,verify,*,current=True):
    if isinstance(c,dict) and c.get("verdict")=="UNKNOWN":
        # SERVICE_CLOSED stays UNKNOWN in the classifier; only the typed
        # exact HTTPS/DNS proof can qualify for retirement review.
        from maintenance_closure import valid_receipt as valid_closure
        return valid_closure(c,verify,current=current)
    if not verify(c,{"PARKED"},True):
        return False
    try:
        if utc(c["checked_at"]).date()!=date.fromisoformat(c["cycle_key"]):
            return False
        hashes=set()
        for a in c["asns"].values():
            p=a["parking"]; cats=p["categories"]; ids=p["fingerprints"]
            if (not SHA.fullmatch(p["registry_sha256"]) or (current and p["registry_sha256"]!=REGISTRY_SHA)
                    or not isinstance(cats,list) or len(cats)!=len(set(cats)) or not set(cats)<=CATEGORIES
                    or len(cats)<2 or "html_content" not in cats or p["strong_page"] is not True
                    or not isinstance(ids,list) or not 1<=len(ids)<=64 or any(not isinstance(x,str) or len(x)>100 for x in ids)):
                return False
            if len(ids)!=len(set(ids)):
                return False
            if current or p["registry_sha256"]==REGISTRY_SHA:
                if (any(i not in FINGERPRINTS for i in ids) or
                        {FINGERPRINTS[i][0] for i in ids}!=set(cats) or
                        not any(FINGERPRINTS[i]==("html_content","strong") for i in ids)):
                    return False
            hashes.add(p["registry_sha256"])
        return len(hashes)==1
    except (KeyError,TypeError,ValueError,AttributeError):
        return False

def consecutive(rs,verify,*,current=True):
    if not isinstance(rs,list) or not 1<=len(rs)<=3 or not all(valid_receipt(c,verify,current=current) for c in rs):
        return False
    try:
        dates=[date.fromisoformat(c["cycle_key"]) for c in rs]
        times=[utc(c["checked_at"]) for c in rs]
        kinds={c["verdict"] for c in rs}
        if len(kinds)!=1:
            return False
        key="parking" if kinds=={"PARKED"} else "service_closed"
        hashes={a[key]["registry_sha256"] for c in rs for a in c["asns"].values()}
        return (len(hashes)==1 and len({str(c["run_id"]) for c in rs})==len(rs)
                and all(b-a==timedelta(days=9) for a,b in zip(dates,dates[1:]))
                and all(b-a>=timedelta(hours=20) for a,b in zip(times,times[1:])))
    except (KeyError,TypeError,ValueError,AttributeError):
        return False

def retirement_reason(receipts):
    return "confirmed_service_closed" if receipts[-1]["verdict"]=="UNKNOWN" else "confirmed_parked"

def current_receipts(row,cycle,verify):
    rs=row.get("parking_receipts",[])
    return (consecutive(rs,verify) and row.get("cycle_key")==cycle==rs[-1]["cycle_key"]
            and row.get("last_status")==rs[-1]["verdict"]
            and str(row.get("last_run_id"))==str(rs[-1]["run_id"])
            and set(map(str,row.get("last_asns",[])))==set(rs[-1]["asns"]))

def update_parking(row,previous,cycle,*,eligible,continuous,verify):
    if not eligible or not valid_receipt(cycle,verify):
        return
    old=previous.get("parking_receipts",[]) if continuous and previous else []
    rs=(old+[cycle])[-3:]
    if not consecutive(rs,verify):
        rs=[cycle]
    row.update(parking_receipts=rs,consecutive_parking_cycles=len(rs),
               parking_first_seen_at=rs[0]["checked_at"],parking_last_seen_at=cycle["checked_at"],
               quarantine_status="ready_for_parked_exclusion",parking_shadow_only=True)

def validate_parking(row,verify):
    rs=row.get("parking_receipts"); status=row["quarantine_status"]
    if rs is None:
        if status in STATES:
            raise ValueError("parking status without receipts")
        return
    retired=status=="excluded" and row.get("parking_shadow_only") is False
    if retired:
        from retired_domains import operation_id, canonical
        evidence=sha256(canonical(dict(cycles=rs,scope=row.get("parking_scope")))).hexdigest()
        if (row.get("rule_type")!="full:" or row.get("retirement_operation_id")!=operation_id(
                row["domain"],row["rule_type"]+row["domain"],row["cycle_key"],evidence)
                or not re.fullmatch(r"[0-9a-f]{40}",str(row.get("applied_commit",""))) or not valid_scope(row)):
            raise ValueError("invalid applied retirement State")
    if (not consecutive(rs,verify,current=False) or type(row.get("consecutive_parking_cycles")) is not int
            or row["consecutive_parking_cycles"]!=len(rs) or (not retired and row.get("parking_shadow_only") is not True)
            or (not retired and status not in STATES) or row.get("last_status")!=rs[-1]["verdict"]
            or row.get("parking_first_seen_at")!=rs[0]["checked_at"] or row.get("parking_last_seen_at")!=rs[-1]["checked_at"]
            or row.get("cycle_key")!=rs[-1]["cycle_key"] or str(row.get("last_run_id"))!=str(rs[-1]["run_id"])
            or set(map(str,row.get("last_asns",[])))!=set(rs[-1]["asns"])):
        raise ValueError("invalid parking shadow state")
    if "parking_scope" in row and ((status!="ready_for_parked_exclusion" and not retired) or not valid_scope(row)):
        raise ValueError("invalid or stale parking scope")

def valid_scope(row, *, root_for=None):
    """Check current registry identity; registration is NOT parking evidence."""
    try:
        scope=row["parking_scope"]
        reg=scope["registration"]
        host=row["domain"]
        root=reg["registrable_domain"]
        if (scope["cycle_key"]!=row["cycle_key"] or str(scope["run_id"])!=str(row["last_run_id"])
                or reg["status"]!="registered" or not isinstance(root,str)
                or not (root==host or host.endswith("."+root))
                or (root_for is not None and root_for(host)!=root)):
            return False
        dns=reg["dns"]
        if dns["status"]!="delegated" or not isinstance(dns["answers"],list) or not dns["answers"]:
            return False
        if any(a.get("rcode")=="NXDOMAIN" for a in dns["answers"]):
            return False
        if not any(a.get("rcode")=="NOERROR" and a.get("ns") and
                   ip_address(a["ip"]).is_global and not ip_address(a["ip"]).is_multicast and
                   (a.get("ns_referral") is True or a.get("aa") is True)
                   for a in dns["answers"] if a.get("ip")):
            return False
        rdap=reg["rdap"]
        u=urlsplit(rdap["url"])
        return (rdap["status"]=="registered" and rdap["http"]==200 and u.scheme=="https" and
                bool(u.hostname) and u.username is None and u.password is None and
                u.port in (None,443) and u.path.rstrip("/").endswith("/domain/"+root) and not u.query and not u.fragment)
    except (KeyError,ValueError,TypeError,AttributeError):
        return False
