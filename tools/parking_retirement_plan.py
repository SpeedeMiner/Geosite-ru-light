"""Parking retirement planning. No writes or production authorization."""
from hashlib import sha256
from pathlib import Path
from domain_verification_state import published, verified_cycle
from parking_lifecycle import current_receipts, retirement_reason, valid_scope
from retired_domains import canonical, conflicts, proposal, validate
from locked_geosite_inputs import matches

def sources_for(root,host):
    result=[]
    for p in ("local/ru.txt","data/v11-approved-effective-ru.txt"):
        path=root/p
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            value=line.split("#",1)[0].strip().lower()
            if value in ("domain:"+host,"domain-suffix,"+host):
                return []  # never silently delete a broader declared source
            if value in ("full:"+host,"domain-full,"+host,host) and p not in result:
                result.append(p)
    return result if "data/v11-approved-effective-ru.txt" in result else []

def shadow_plan(state,categories,reviews,banned,registry,cycle,*,golden=(),root_for,sources):
    validate(registry)
    ru=categories["RU"]
    full=set(ru.get("domain",[])); suffix=set(ru.get("domain_suffix",[]))
    proposals=[]; holds=[]
    for host,row in sorted(state["domains"].items()):
        if row.get("quarantine_status")!="ready_for_parked_exclusion":
            continue
        receipts=row.get("parking_receipts",[])
        reason=None
        if row.get("cycle_key")!=cycle:
            reason="parking_stale_cycle"
        elif not published(row) or row.get("parking_shadow_only") is not True or not current_receipts(row,cycle,verified_cycle):
            reason="parking_missing_current_verified_receipts"
        elif row["rule_type"]!="full:":
            # A parked apex does not establish that its entire suffix is
            # unused. An exhaustive child-service proof is not available.
            reason="parking_suffix_requires_scope_review"
        elif host not in full or any(host==x or host.endswith("."+x) for x in suffix):
            reason="parking_not_exact_published_or_covered_by_parent"
        elif host in golden or host in reviews or any(host==x or host.endswith("."+x) for x in banned):
            reason="parking_protected_or_reviewed"
        elif any(matches(host,rules) for cat,rules in categories.items() if cat!="RU"):
            reason="parking_protected_category"
        elif root_for(host) is None:
            reason="parking_registrable_scope_unknown"
        elif conflicts(registry,"full:"+host):
            reason="parking_registry_conflict"
        elif registry["domains"].get(host,{}).get("status")=="restored" and (
                registry["domains"][host]["operation_id"] not in state.get("retirement_archive",{})
                or receipts[0]["cycle_key"]<=registry["domains"][host]["history"][0]["restored_on"]):
            reason="parking_requires_new_post_recovery_receipts"
        elif not valid_scope(row,root_for=root_for):
            reason="parking_scope_requires_fresh_dns_and_rdap"
        else:
            provenance=sources(host)
            if not provenance:
                reason="parking_missing_original_sources"
        if reason:
            holds.append({"host":host,"reason":reason})
            continue
        evidence=sha256(canonical(dict(cycles=receipts,scope=row["parking_scope"]))).hexdigest()
        entry=proposal(host,"full:"+host,cycle,evidence,provenance,reason=retirement_reason(receipts))
        proposals.append(dict(host=host,rule=entry["rule"],state_row_sha256=sha256(canonical(row)).hexdigest(),
                              cycles=receipts,scope=row["parking_scope"],registry_entry=entry,
                              decision="shadow_only_pending_scope_and_transaction_acceptance"))
    return dict(proposals=proposals,holds=holds,authorization=False)
