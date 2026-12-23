"""Read-only integration with real rolling DAT and endpoint artifacts, synthetic State."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace

from apply_auto_promotion import digest, plan
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); read_reviews = _w4_m.read_reviews
from locked_geosite_inputs import parse_dat
from domain_verification_codec import canonical, encode
from locked_geosite_inputs import maintenance_exclusions
from publish_maintenance_prs import load_bound_dossier, load_dossier, markdown, workflow_identity
from locked_geosite_inputs import load
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_evidence_contract'); VERSION = _w4_m.VERSION


def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("rolling","official","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--dat-decoder",type=Path)
    args=p.parse_args()
    decoder=args.dat_decoder.resolve() if args.dat_decoder is not None else None
    if os.environ.get("GITHUB_EVENT_NAME")!="pull_request":
        raise ValueError("rehearsal only in read-only PR")
    base,run,attempt,expected=workflow_identity()
    if sha256(args.rolling.read_bytes()).hexdigest()!=expected:
        raise ValueError("wrong rolling anchor")
    cycle=datetime.now(timezone.utc).date().isoformat()
    state={"schema_version":2,"domains":{},"daily_plan":{"cycle_key":cycle,"candidates":[]}}
    raw=canonical(encode(state))
    categories=parse_dat(args.rolling,go_binary=decoder)
    reviews=read_reviews(Path("data/v11-external-domain-review.tsv"))
    assertions=load(Path("tests/routing_assertions.yaml"))
    promotion=plan(state,categories,reviews,maintenance_exclusions(),set(),{},cycle,
                   golden=assertions["must_match_ru"],daily=True)
    promotion.update(base_main=base,source_sha=base,source_run=run,source_attempt=attempt,
                     state_tip=base,state_sha256=digest(state),rolling_sha256=expected,dry_run=True)
    receipt={"receipt_version":2,"evidence_contract":VERSION,"cycle_kind":"daily","event":"pull_request",
             "base":base,"run":run,"attempt":attempt,"cycle":cycle,"sha256":sha256(raw).hexdigest()}
    official=json.loads(args.official.read_text())
    with tempfile.TemporaryDirectory(prefix="maintenance-rehearsal-") as tmp:
        root=Path(tmp)
        q=root/"quarantine";q.mkdir()
        promo=root/"promotion";promo.mkdir()
        (q/"state.json").write_bytes(raw)
        write_json(q/"receipt.json",receipt)
        write_json(promo/"auto-promotion.json",promotion)
        shutil.copyfile(args.rolling,promo/"maintenance-rolling.dat")
        source=root/"official.json"
        write_json(source,official)
        inputs=SimpleNamespace(quarantine=q,promotion=promo,official=source)
        identity=dict(base=base,run=run,attempt=attempt,official_rolling_sha=expected,event="pull_request")
        def assemble():
            return load_bound_dossier(inputs,dat_decoder=decoder,**identity)
        result=assemble()
        if result["production_authorization"] is not False or result["input_provenance"]["mode"]!="read_only_pr_rehearsal":
            raise ValueError("rehearsal not report-only")
        if result["parking_candidates"] or result["service_closed"]["candidates"] or result["weekly_hold_confirmed"]:
            raise ValueError("synthetic empty State generated unsupported claims")
        def rejected(label,fn):
            try:
                fn()
            except (ValueError,KeyError,TypeError):
                print("Rejected",label)
            else:
                raise AssertionError("accepted invalid "+label)
        rejected("production entrypoint on PR",lambda:load_dossier(inputs))
        for key,bad in (("attempt","99999999"),("base","0"*40),("cycle","2000-01-01"),("sha256","0"*64)):
            write_json(q/"receipt.json",dict(receipt,**{key:bad}))
            rejected("quarantine "+key,assemble)
        write_json(q/"receipt.json",receipt)
        for key,bad in (("source_attempt","99999999"),("state_sha256","0"*64),("rolling_sha256","0"*64)):
            write_json(promo/"auto-promotion.json",dict(promotion,**{key:bad}))
            rejected("promotion "+key,assemble)
        write_json(promo/"auto-promotion.json",promotion)
        for key,bad in (("source_run","99999999"),("source_attempt","99999999"),("production_authorization",True)):
            write_json(source,dict(official,**{key:bad}))
            rejected("official "+key,assemble)
        write_json(source,official)
        if official["candidates"]:
            from copy import deepcopy
            bad=deepcopy(official)
            bad["candidates"][0]["provenance"][0]["content_sha256"]="0"*64
            write_json(source,bad)
            rejected("candidate provenance",assemble)
    args.output.mkdir(parents=True,exist_ok=False)
    write_json(args.output/"maintenance-rehearsal.json",result)
    (args.output/"maintenance-rehearsal.md").write_text(markdown(result))
    print("Read-only dossier rehearsal: sources",len(result["official_source_health"]),
          "endpoints",len(result["official_endpoint_candidates"]),"pending holds",len(result["weekly_hold_pending"]),
          "suffix proposals",len(result["suffix_proposals"]))
    for row in result["official_endpoint_candidates"]:
        print("Dossier research candidate:",row["rule"])


if __name__=="__main__":
    main()
