"""P1.1.2 recovery observations, deliberately separate from applied history."""
from datetime import date,timedelta
from retired_domains import validate as validate_registry
from weekly_vpn_classify import DEGRADED
RECOVERY_SUCCESS={"ALIVE_RU"}
from locked_geosite_inputs import matches

RECOVERY_CAP=10
COHORT="retired_recovery"
STATES={"retired_waiting","recovery_quarantine","ready_for_recovery"}

def eligible_entry(host,entry,state):
    row=state["domains"].get(host,{})
    return (entry.get("status")=="retired" and entry.get("rule")=="full:"+host
            and row.get("quarantine_status")=="excluded" and row.get("parking_shadow_only") is False
            and row.get("retirement_operation_id")==entry.get("operation_id")
            and entry.get("operation_id") not in state.get("recovery_applied",{}))

def due_hosts(registry,state,cycle,*,limit=RECOVERY_CAP,go_binary=None):
    from weekly_vpn_scheduler import lifecycle_request
    return lifecycle_request("recovery-due",registry,state,cycle,limit=limit,go_binary=go_binary)

def valid_receipt(host,receipt):
    from domain_verification_state import typed_receipts
    return typed_receipts("recovery", [receipt], host=host)

def current_reasons(host,receipt,seeds,traffic):
    from domain_verification_state import reason_set
    return reason_set(host,receipt,"corporate_audit",seeds or set(),traffic or {})

def consecutive(host,receipts):
    from domain_verification_state import typed_receipts
    return typed_receipts("recovery", receipts, host=host)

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

def recovery_request(state,registry,report,r,*,seeds,traffic):
    # The caller supplies the validated registry and independently classified
    # public addresses. Native code checks binding, due date and proof.
    from domain_verification_state import _receipt_ips,utc_time
    h=r["host"]
    entry=registry["domains"].get(h,{})
    old=state["domains"].get(h,{})
    prior=state.get("recovery_observations",{}).get(h,{})
    request=dict(host=h,report={k:report.get(k) for k in
                 ("event","cycle_key","evidence_contract","plan_sha256","source_sha")},
                 row={k:r.get(k) for k in ("retirement_operation_id","rule_type","published_rule",
                      "utls_complete","last_checked_at","asn_verdicts","cycle_evidence","verdict",
                      "direct_reasons","research","core_snapshot","contradictory")},
                 entry={k:entry.get(k) for k in ("status","rule","operation_id","next_review_on")},
                 domain={k:old.get(k) for k in ("quarantine_status","parking_shadow_only","retirement_operation_id")},
                 prior=prior,applied=entry.get("operation_id") in state.get("recovery_applied",{}),
                 public_ips=sorted(_receipt_ips(prior.get("receipts",[])+[{"asns":r.get("cycle_evidence",{})}])),
                 seeds=sorted(seeds or set()),traffic=sorted(traffic or {}))
    request["report"]["source_run"]=str(report.get("source_run"))
    try:
        request["row"]["last_checked_at"]=utc_time(r["last_checked_at"]).isoformat()
    except (KeyError,TypeError,ValueError,AttributeError):
        pass  # The native due check rejects invalid timestamps when needed.
    return request

def apply_recovery(state,h,entry,patch):
    if patch is None:
        return False
    fields={"operation_id","status","last_cycle","last_run_id","next_check_on","receipts"}
    if not isinstance(patch,dict) or set(patch)!=fields or patch["operation_id"]!=entry.get("operation_id"):
        raise ValueError("invalid native recovery patch")
    state.setdefault("recovery_observations",{})[h]=patch
    return True

def record(state,registry,report,r,*,seeds,traffic):
    import json
    from discovery_cursor_artifact import native
    h=r["host"]
    request=recovery_request(state,registry,report,r,seeds=seeds,traffic=traffic)
    patch=json.loads(native("vpn-effective-plan","state-recovery-record",
                            raw=json.dumps(request,allow_nan=False).encode()))
    return apply_recovery(state,h,request["entry"],patch)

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
