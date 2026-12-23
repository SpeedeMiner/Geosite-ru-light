"""Replay the complete pinned schema-2 snapshot; never write refs or live State."""
import json
import sys
from pathlib import Path
from datetime import date
from apply_auto_promotion import plan,reconcile_receipts
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); excluded_names = _w4_m.excluded_names; read_reviews = _w4_m.read_reviews; traffic_candidates = _w4_m.traffic_candidates
from locked_geosite_inputs import load_seeds
from domain_verification_state import update,validate
from domain_verification_codec import read_state
from persist_domain_verification import git,STATE
from locked_geosite_inputs import parse_dat
from locked_geosite_inputs import load

work=Path(sys.argv[1])
base,tip=sys.argv[2:]
state=read_state(git("show",tip+":"+STATE).encode())
validate(state)
assert state["schema_version"]==2 and len(state["domains"])==250
ready={h for h,row in state["domains"].items() if row["quarantine_status"]=="ready_for_promotion"}
assert len(ready)==9
assert all(not receipt["reasons"] for h in ready for receipt in state["domains"][h]["success_receipts"])
assert state["domains"]["gosuslugi.app"]["quarantine_status"]=="ready_for_unregistered_exclusion"
usage=reconcile_receipts(base,state)
dry=json.loads((work/"dry-run/auto-promotion.json").read_text())
assert dry["dry_run"] is True and dry["base_main"]==base and dry["state_tip"]==tip
assert dry["promotions"]==dry["exclusions"]==[]
cycle="2026-12-10"
report=dict(schema_version=2,event="schedule",errors=[],skipped=[],utls_complete=1,targets=1,
    source_run="999999999999",source_sha=base,cycle_key=cycle,
    rows=[dict(host="gosuslugi.app",cohort="weekly_delta",rule_type="full",utls_complete=True,
        asn_verdicts={"12389":"UNKNOWN","8359":"UNKNOWN"},last_checked_at=cycle+"T01:00:00Z")])
root=Path.cwd()
seeds={h for _,h in load_seeds(root/"data/corporate_discovery_seeds.tsv")}
traffic=traffic_candidates(root)
def no_registration(host):
    raise AssertionError("legacy evicted candidate must not be rechecked")
new,changed=update(state,report,no_registration,seeds=seeds,traffic=traffic)
validate(new)
assert len(new["domains"])==250
assert set(changed)==ready|{"gosuslugi.app"}
assert all(new["domains"][h]["quarantine_status"]=="active" and new["domains"][h]["eligibility_reason"]=="verified_no_direct_reason" for h in ready)
assert new["domains"]["gosuslugi.app"]["quarantine_status"]=="evicted"
assert reconcile_receipts(base,new)==usage
for h,row in state["domains"].items():
    if h not in changed:
        assert new["domains"][h]==row
result=plan(new,parse_dat(work/"rolling.dat"),read_reviews(root/"data/v11-external-domain-review.tsv"),
    excluded_names(root),seeds,traffic,cycle,golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"],daily=True)
assert result["promotions"]==result["exclusions"]==[]
print("P03_FULL_STATE_REPLAY",json.dumps(dict(schema=2,tracked=250,reclassified=len(ready),evicted=1,
    unchanged=240,receipt_usage=usage,dry_run=True,promotions=0,exclusions=0),sort_keys=True))
