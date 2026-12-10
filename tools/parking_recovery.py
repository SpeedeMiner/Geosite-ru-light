"""P1.1.2 recovery observations, deliberately separate from applied history."""
from datetime import date,timedelta
from retired_domains import validate as validate_registry
from weekly_vpn_classify import DEGRADED, TLS_TRUST_STORES
RECOVERY_SUCCESS={"ALIVE_RU"}
from routing_assertions import matches

RECOVERY_CAP=10
COHORT="retired_recovery"
STATES={"retired_waiting","recovery_quarantine","ready_for_recovery"}

def eligible_entry(host,entry,state):
    row=state["domains"].get(host,{})
    return (entry.get("status")=="retired" and entry.get("rule")=="full:"+host
            and row.get("quarantine_status")=="excluded" and row.get("parking_shadow_only") is False
            and row.get("retirement_operation_id")==entry.get("operation_id")
            and entry.get("operation_id") not in state.get("recovery_applied",{}))

def due_hosts(registry,state,cycle,*,limit=RECOVERY_CAP):
    validate_registry(registry)
    if type(limit) is not int or not 0<=limit<=RECOVERY_CAP:
        raise ValueError("invalid recovery cap")
    day=date.fromisoformat(cycle)
    candidates=[]
    for h,e in registry["domains"].items():
        if not eligible_entry(h,e,state):
            continue
        prior=state.get("recovery_observations",{}).get(h,{})
        if prior and prior.get("operation_id")!=e["operation_id"]:
            raise ValueError("recovery operation changed")
        next_day=date.fromisoformat(prior["next_check_on"] if prior else e["next_review_on"])
        if day>=next_day:
            candidates.append((0 if prior.get("status")=="recovery_quarantine" else 1,next_day,h))
    return [h for _,__,h in sorted(candidates)[:limit]]

def valid_receipt(host,receipt):
    from domain_verification_state import verified_cycle,utc_time,ALLOWED_DIRECT_REASONS
    try:
        return (verified_cycle(receipt,RECOVERY_SUCCESS,True)
                and utc_time(receipt["checked_at"]).date()==date.fromisoformat(receipt["cycle_key"])
                and all(a.get("final_host")==host and type(a.get("http")) is int and 200<=a["http"]<300
                        and a.get("tls_trust_store") in TLS_TRUST_STORES and a.get("error") is None
                        for a in receipt["asns"].values())
                and isinstance(receipt["reasons"],list) and bool(receipt["reasons"])
                and set(receipt["reasons"])<=ALLOWED_DIRECT_REASONS)
    except (KeyError,TypeError,ValueError,AttributeError):
        return False

def current_reasons(host,receipt,seeds,traffic):
    from domain_verification_state import reason_set
    return reason_set(host,receipt,"corporate_audit",seeds or set(),traffic or {})

def consecutive(host,receipts):
    from domain_verification_state import utc_time
    if not isinstance(receipts,list) or not 1<=len(receipts)<=2 or not all(valid_receipt(host,x) for x in receipts):
        return False
    if len(receipts)==1:
        return True
    a,b=receipts
    return (a["run_id"]!=b["run_id"] and a["verdict"]==b["verdict"]
            and date.fromisoformat(b["cycle_key"])-date.fromisoformat(a["cycle_key"])==timedelta(days=1)
            and utc_time(b["checked_at"])-utc_time(a["checked_at"])>=timedelta(hours=20)
            and bool(set(a["reasons"])&set(b["reasons"])))

def validate_state(state):
    rows=state.get("recovery_observations",{})
    if not isinstance(rows,dict) or len(rows)>20000:
        raise ValueError("invalid recovery State map")
    for h,r in rows.items():
        old=state["domains"].get(h,{})
        if (not isinstance(r,dict) or set(r)!={"operation_id","status","last_cycle","last_run_id","next_check_on","receipts"}
                or old.get("quarantine_status")!="excluded" or old.get("parking_shadow_only") is not False
                or r["operation_id"]!=old.get("retirement_operation_id") or r["status"] not in STATES
                or not str(r["last_run_id"]).isdecimal()):
            raise ValueError("invalid recovery State row")
        day=date.fromisoformat(r["last_cycle"]);due=date.fromisoformat(r["next_check_on"])
        rs=r["receipts"]
        count={"retired_waiting":0,"recovery_quarantine":1,"ready_for_recovery":2}[r["status"]]
        if (not isinstance(rs,list) or len(rs)!=count or due!=day+timedelta(days=1 if count else 14)
                or (count and (not consecutive(h,rs) or rs[-1]["cycle_key"]!=r["last_cycle"]
                               or str(rs[-1]["run_id"])!=str(r["last_run_id"])))):
            raise ValueError("invalid recovery streak")
    applied=state.get("recovery_applied",{})
    if not isinstance(applied,dict) or len(applied)>20000:
        raise ValueError("invalid recovery applied map")
    from retired_domains import canonical,SHA
    from hashlib import sha256
    from domain_verification_state import utc_time,OID
    from parking_monitor import historical_row
    for oid,a in applied.items():
        if (not isinstance(a,dict) or set(a)!={"host","rule","operation_id","recovery_event","observation","reasons","applied_commit","applied_at"}
                or not SHA.fullmatch(oid) or a["operation_id"]!=oid or not OID.fullmatch(a["applied_commit"])):
            raise ValueError("invalid applied recovery identity")
        h=a["host"]; old=historical_row(state,h,oid)
        obs=a["observation"]; rs=obs["receipts"]; reasons=a["reasons"]
        if ((h in rows and rows[h].get("operation_id")==oid) or old.get("domain")!=h or old.get("retirement_operation_id")!=oid or old.get("quarantine_status")!="excluded"
                or old.get("parking_shadow_only") is not False or a["rule"]!="full:"+h or obs.get("operation_id")!=oid
                or obs.get("status")!="ready_for_recovery" or len(rs)!=2 or not consecutive(h,rs)
                or obs.get("last_cycle")!=rs[-1]["cycle_key"] or str(obs.get("last_run_id"))!=str(rs[-1]["run_id"])
                or not isinstance(reasons,list) or not reasons or reasons!=sorted(set(reasons))
                or not set(reasons)<=set(rs[0]["reasons"])&set(rs[1]["reasons"])):
            raise ValueError("invalid applied recovery proof")
        utc_time(a["applied_at"])
        event=dict(operation_id=oid,restored_on=obs["last_cycle"],evidence_sha256=sha256(canonical(dict(cycles=rs,reasons=reasons))).hexdigest())
        if a["recovery_event"]!=dict(event,recovery_id=sha256(canonical(event)).hexdigest()):
            raise ValueError("applied recovery event mismatch")

def record(state,registry,report,r,*,seeds,traffic):
    from domain_verification_state import utc_time,SHA,OID
    from weekly_vpn_evidence_contract import VERSION
    h=r["host"];day=report.get("cycle_key")
    entry=registry["domains"].get(h,{})
    if (report.get("event")!="schedule" or not day or report.get("evidence_contract")!=VERSION
            or not SHA.fullmatch(str(report.get("plan_sha256",""))) or not OID.fullmatch(str(report.get("source_sha","")))
            or not eligible_entry(h,entry,state) or r.get("retirement_operation_id")!=entry.get("operation_id")
            or r.get("rule_type")!="full" or r.get("published_rule") is not False or r.get("utls_complete") is not True):
        raise ValueError("unbound recovery target")
    prior=state.get("recovery_observations",{}).get(h,{})
    if prior and prior.get("last_cycle")==day:
        # The effective plan must not select a previously credited recovery
        # row on the same UTC day; do not count replays or reruns.
        return False
    due=prior.get("next_check_on") or entry["next_review_on"]
    checked=utc_time(r["last_checked_at"])
    if date.fromisoformat(day)<date.fromisoformat(due) or checked.date()!=date.fromisoformat(day):
        raise ValueError("recovery observation outside due cycle")
    values=set(r.get("asn_verdicts",{}).values())
    if DEGRADED in values:
        return False
    run=str(report["source_run"])
    c=dict(cycle_key=day,checked_at=checked.isoformat(),run_id=run,source_sha=report["source_sha"],
           verdict=r.get("verdict"),asns=r.get("cycle_evidence",{}),reasons=r.get("direct_reasons",[]),
           research=r.get("research"),core_snapshot=r.get("core_snapshot"))
    receipts=[]
    if (len(values)==1 and values<=RECOVERY_SUCCESS and not r.get("contradictory") and
            set(c["asns"])==set(r.get("asn_verdicts",{})) and valid_receipt(h,c)):
        reasons=current_reasons(h,c,seeds,traffic)
        if reasons:
            c["reasons"]=sorted(reasons)
            old=prior.get("receipts",[])
            receipts=(old+[c])[-2:]
            if not consecutive(h,receipts) or (len(receipts)==2 and not
                    current_reasons(h,receipts[0],seeds,traffic)&reasons):
                receipts=[c]
    status=("retired_waiting","recovery_quarantine","ready_for_recovery")[len(receipts)]
    state.setdefault("recovery_observations",{})[h]=dict(operation_id=entry["operation_id"],status=status,
          last_cycle=day,last_run_id=run,next_check_on=(date.fromisoformat(day)+timedelta(days=1 if receipts else 14)).isoformat(),
          receipts=receipts)
    return True

def shadow_plan(registry,state,categories,reviews,banned,cycle,*,seeds,traffic):
    validate_registry(registry)
    proposals=[];holds=[]
    for h,r in sorted(state.get("recovery_observations",{}).items()):
        if r["status"]!="ready_for_recovery":
            continue
        entry=registry["domains"].get(h,{})
        reason=None
        if r["last_cycle"]!=cycle:
            reason="recovery_stale_cycle"
        elif not eligible_entry(h,entry,state) or r["operation_id"]!=entry["operation_id"]:
            reason="recovery_registry_mismatch"
        elif reviews.get(h) in {"reject","hold"} or any(h==x or h.endswith("."+x) for x in banned):
            reason="recovery_policy_conflict"
        elif any(matches(h,rules) for rules in categories.values()):
            reason="recovery_existing_or_protected_coverage"
        elif not consecutive(h,r["receipts"]):
            reason="recovery_missing_receipts"
        else:
            reasons=current_reasons(h,r["receipts"][0],seeds,traffic)&current_reasons(h,r["receipts"][1],seeds,traffic)
            if not reasons: reason="recovery_no_current_consistent_ru_reason"
        if reason:
            holds.append(dict(host=h,reason=reason))
        else:
            proposals.append(dict(host=h,rule="full:"+h,operation_id=entry["operation_id"],reasons=sorted(reasons),
                                  cycles=r["receipts"],decision="shadow_only_pending_recovery_transaction"))
    return dict(authorization=False,proposals=proposals,holds=holds)
