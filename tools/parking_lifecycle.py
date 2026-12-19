"""P1.1.2 parking evidence and shadow readiness, never rule authorization."""
from hashlib import sha256
from functools import lru_cache
from urllib.parse import urlsplit
import json
import re
from parking_fingerprints import REGISTRY_PATH, confirmed_parked, hop_signals
from weekly_vpn_classify import classify, valid_tls_trust

REGISTRY_SHA=sha256(REGISTRY_PATH.read_bytes()).hexdigest()
CATEGORIES={"dns_ns","dns_cname","tls_cert","html_content"}
WEAK={"default_hosting","lander_script","shutdown_ru","icq_shutdown","lander_path"}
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

def _proof(rs, verify, *, current=True, row=None):
    from domain_verification_state import typed_receipts
    return typed_receipts("parking", rs, verify=verify, registry=str(REGISTRY_PATH),
                          current=current, row=row)

def valid_receipt(c,verify,*,current=True):
    return _proof([c],verify,current=current)

def consecutive(rs,verify,*,current=True):
    return _proof(rs,verify,current=current)

def retirement_reason(receipts):
    return "confirmed_service_closed" if receipts[-1]["verdict"]=="UNKNOWN" else "confirmed_parked"

def current_receipts(row,cycle,verify):
    return row.get("cycle_key")==cycle and _proof(row.get("parking_receipts",[]),verify,row=row)

def update_parking(row,previous,cycle,*,eligible,continuous,verify):
    # Single-row compatibility entry point for callers and test fixtures.
    if not eligible:
        return
    from domain_verification_state import _receipt_ips, verified_cycle
    old=(previous or {}).get("parking_receipts",[]) if continuous else []
    if verify is not None and verify is not verified_cycle:
        if not verify(cycle,{cycle.get("verdict")},True):
            return
        if not all(verify(c,{c.get("verdict")},True) for c in (old+[cycle])[-3:]):
            old=[]
    job=dict(eligible=True,continuous=continuous,cycle=cycle,previous={"parking_receipts":old},
             public_ips=sorted(_receipt_ips(old+[cycle])))
    patch=parking_patches([job])[0]
    if patch is not None:
        row.update(patch)

def parking_patches(requests):
    """Apply verified shadow receipts in bounded native batches."""
    from discovery_cursor_artifact import native
    result=[]
    for start in range(0,len(requests),128):
        batch=requests[start:start+128]
        raw=json.dumps(dict(registry=str(REGISTRY_PATH),rows=batch),allow_nan=False).encode()
        patches=json.loads(native("vpn-effective-plan","state-parking",raw=raw))
        fields={"parking_receipts","consecutive_parking_cycles","parking_first_seen_at",
                "parking_last_seen_at","quarantine_status","parking_shadow_only"}
        if (not isinstance(patches,list) or len(patches)!=len(batch)
                or any(p is not None and (not isinstance(p,dict) or set(p)!=fields) for p in patches)):
            raise ValueError("invalid native parking patch")
        result.extend(patches)
    return result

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
    if (not _proof(rs,verify,current=False,row=row) or type(row.get("consecutive_parking_cycles")) is not int
            or row["consecutive_parking_cycles"]!=len(rs) or (not retired and row.get("parking_shadow_only") is not True)
            or (not retired and status not in STATES)
            or row.get("parking_first_seen_at")!=rs[0]["checked_at"] or row.get("parking_last_seen_at")!=rs[-1]["checked_at"]):
        raise ValueError("invalid parking shadow state")
    if "parking_scope" in row and ((status!="ready_for_parked_exclusion" and not retired) or not valid_scope(row)):
        raise ValueError("invalid or stale parking scope")

def parking_scope_hosts(domains, missing_hosts, pending_hosts, day, run):
    """Select at most ten fresh exact-host scope checks using the Go planner."""
    from discovery_cursor_artifact import native
    projected={}
    for host,row in domains.items():
        projected[host]={
            "quarantine_status":row.get("quarantine_status"),
            "rule_type":row.get("rule_type"),
            "cycle_key":row.get("cycle_key"),
            "last_run_id":row.get("last_run_id"),
            "has_scope":bool(row.get("parking_scope")),
        }
    request=dict(day=str(day),run_id=str(run),limit=10,domains=projected,
                 missing=sorted(set(missing_hosts)),pending=sorted(set(pending_hosts)))
    raw=json.dumps(request,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    result=json.loads(native("vpn-effective-plan","parking-scope-select",raw=raw))
    if (not isinstance(result,list) or len(result)>10
            or any(not isinstance(host,str) or host not in projected for host in result)
            or result!=sorted(set(result))):
        raise ValueError("invalid native parking scope selection")
    return result


@lru_cache(maxsize=4096)
def _native_scope_valid(host, cycle, run, scope_json):
    # The JSON string is an immutable cache key. Go validates this minimal
    # registry projection with the same pinned PSL used by registration audit.
    from promotion_transaction_journal import journal_release
    scope=json.loads(scope_json)
    return journal_release("evidence-scope", host=host, cycle_key=cycle,
                           run_id=run, scope=scope) is True


def valid_scope(row, *, root_for=None):
    """Validate current DNS/RDAP registration identity through the Go boundary.

    Registration is independent corroboration for the exact host only; it is
    never parking evidence or publication authorization.
    """
    try:
        scope=row["parking_scope"]
        host=row["domain"]
        cycle=row["cycle_key"]
        run=str(row["last_run_id"])
        registration=scope["registration"]
        root=registration["registrable_domain"]
        if root_for is not None and root_for(host)!=root:
            return False
        scope_json=json.dumps(scope,ensure_ascii=True,sort_keys=True,
                              separators=(",",":"),allow_nan=False)
        return _native_scope_valid(host,cycle,run,scope_json)
    except (KeyError,ValueError,TypeError,AttributeError,OverflowError):
        return False
