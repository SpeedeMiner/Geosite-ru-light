#!/usr/bin/env python3
"""Fail-closed stage-3 promotion planner and guarded two-ref transaction.

Default is dry-run. The state branch is data, never executable code.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); snapshot = _w4_m.snapshot; excluded_names = _w4_m.excluded_names; read_reviews = _w4_m.read_reviews; forbidden = _w4_m.forbidden; traffic_candidates = _w4_m.traffic_candidates
from locked_geosite_inputs import parse_dat
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('check_domain_registration'); registration_psl = _w4_m.registration_psl; registrable = _w4_m.registrable
from domain_verification_state import validate, public, _row_ips
from persist_domain_verification import git,remote_sha,REF,load_state,write_state_commit
from locked_geosite_inputs import matches,load,CATEGORIES
import promotion_transaction_journal as journal
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); read_retirement_registry = _w4_m.read; RETIREMENT_PATH = _w4_m.PATH; validate_retirement_registry = _w4_m.validate; unique_pairs = _w4_m.unique_pairs; restore_registry_entry = _w4_m.restored; retired_again = _w4_m.retired_again
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_retirement_plan'); shadow_plan = _w4_m.shadow_plan; sources_for = _w4_m.sources_for
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_recovery'); recovery_shadow_plan = _w4_m.shadow_plan
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_recovery_transaction'); RECOVERY_KIND = _w4_m.KIND; split_promotions = _w4_m.split_promotions; recovery_materialize = _w4_m.materialize; validate_recovery_operation = _w4_m.validate_operation
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_transaction'); split_operations = _w4_m.split_operations; materialize = _w4_m.materialize; validate_operation = _w4_m.validate_operation; PARKING_KIND = _w4_m.KIND

PROMOTE_CAP=50
EXCLUDE_CAP=20
SHA=re.compile(r"[0-9a-f]{64}")
OID=re.compile(r"[0-9a-f]{40}")
LOCAL="local/ru.txt"
APPROVED="data/v11-approved-effective-ru.txt"
UNREGISTERED="internal/ruunregistered/domains.go"
FULL_LOSSES="internal/ruunregistered/full_losses.go"
RECEIPT_DIR="data/auto-promotion-receipts"
MAIN="refs/heads/main"

def canonical(data):
    return json.dumps(data,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode()

def digest(data):
    return sha256(canonical(data)).hexdigest()

def write_promotion_receipt(path, receipt):
    path.write_bytes(journal.canonical(receipt))

def evidence_plan(row, week, seeds, traffic, *, daily=False):
    key = "success_receipts" if row["quarantine_status"] == "ready_for_promotion" else "failure_receipts"
    try:
        ips = set(_row_ips(row, key))
        if key == "failure_receipts":
            dns = (row.get("registration") or {}).get("dns") or {}
            ips.update(a["ip"] for a in dns.get("answers", []) if isinstance(a, dict)
                       and isinstance(a.get("ip"), str) and public(a["ip"]))
    except (TypeError, AttributeError):
        ips = set()
    return journal.journal_release("evidence-plan", row=row, week=week, daily=daily,
                                   seeds=sorted(seeds), traffic=sorted(traffic), public_ips=sorted(ips))

def overlaps(root,categories,reviews,banned):
    for cat,rules in categories.items():
        if cat=="RU":
            continue
        if matches(root,rules) or any(h.endswith("."+root) for v in rules.values() for h in v):
            return True
    return any(h==root or h.endswith("."+root) or root.endswith("."+h)
               for h in banned|{h for h,status in reviews.items() if status in {"hold","reject"}})

def proposals(full,categories,reviews,banned,root_for):
    groups={}
    for host in sorted(full):
        root=root_for(host)
        if root and root!=host:
            groups.setdefault(root,[]).append(host)
    return [{"rule":"domain:"+root,"full_hosts":hosts,"decision":"manual_review_only"}
            for root,hosts in sorted(groups.items())
            if len(hosts)>=5 and not overlaps(root,categories,reviews,banned)]

def plan(state,categories,reviews,banned,seeds,traffic,week,*,root_for=registrable,golden=(),daily=False):
    validate(state)
    if set(categories)!=CATEGORIES:
        raise ValueError("promotion requires 18-category published baseline")
    if not daily and date.fromisoformat(week).weekday()!=0:
        raise ValueError("invalid promotion week")
    full=set(categories["RU"].get("domain",[]))
    roots=set(categories["RU"].get("domain_suffix",[]))
    adds=[];removes=[];holds=[]
    for host,row in sorted(state["domains"].items()):
        status=row["quarantine_status"]
        if status not in {"ready_for_promotion","ready_for_unregistered_exclusion"}:
            continue
        if row.get("cycle_key" if daily else "last_week_key")!=week:
            holds.append({"host":host,"reason":"stale_cycle"});continue
        if forbidden(host,categories,reviews,banned):
            holds.append({"host":host,"reason":"policy_or_protected_conflict"});continue
        evidence=evidence_plan(row,week,seeds,traffic,daily=daily)
        if evidence["hold"]:
            holds.append({"host":host,"reason":evidence["hold"]});continue
        if status=="ready_for_promotion":
            if matches(host,categories["RU"]):
                holds.append({"host":host,"reason":"already_covered_or_pending_reconciliation"});continue
            adds.append({"host":host,"rule":"full:"+host,"reasons":evidence["reasons"],
                         "state_row_sha256":digest(row),"cycles":row["success_receipts"]})
        else:
            kind=row["rule_type"]
            if root_for(host)!=host:
                holds.append({"host":host,"reason":"missing_three_cycles_or_registry_proof"});continue
            cycles=row["failure_receipts"]
            if ((kind=="full:" and host not in full) or (kind=="domain:" and host not in roots) or
                    any(x!=host and x.endswith("."+host) for x in full|roots) or
                    any(host==x or (kind=="domain:" and x.endswith("."+host)) for x in golden)):
                holds.append({"host":host,"reason":"exclusion_not_exact_or_golden_conflict"});continue
            if any(host.endswith("."+x) for x in roots):
                holds.append({"host":host,"reason":"exclusion_has_covering_parent"});continue
            removes.append({"host":host,"rule":kind+host,"state_row_sha256":digest(row),
                            "cycles":cycles,"registration":row["registration"]})
    after=(full|{x["host"] for x in adds})-{x["host"] for x in removes}
    return {"schema_version":1,("cycle_key" if daily else "week_key"):week,"promotions":adds,"exclusions":removes,
            "holds":holds,"suffix_proposals":proposals(after,categories,reviews,banned,root_for),
            "blocked_by_cap":len(adds)>PROMOTE_CAP or len(removes)>EXCLUDE_CAP}

def report_text(receipt):
    lines=["# Auto-promotion review","",
           f"Safety cap exceeded: {receipt['blocked_by_cap']}",
           f"Exact additions: {len(receipt['promotions'])}; exclusions: {len(receipt['exclusions'])}","",
           "| Proposed operation | Rule | Evidence |","|---|---|---|"]
    for row in receipt["promotions"]:
        lines.append(f"| Add | {row['rule']} | {', '.join(row['reasons'])} |")
    for row in receipt["exclusions"]:
        evidence="Parking receipts + DNS/RDAP scope" if row.get("kind")==PARKING_KIND else "Independent cycles + DNS and registry"
        lines.append(f"| Exclude | {row['rule']} | {evidence} |")
    lines.extend(["","## Suffix proposals — never automatic"])
    for row in receipt["suffix_proposals"]:
        lines.append(f"- {row['rule']}: {len(row['full_hosts'])} full hosts")
    lines.extend(["","## Held"])
    for row in receipt["holds"]:
        lines.append(f"- {row['host']}: {row['reason']}")
    validation=receipt.get("parking_validation")
    if validation:
        lines.extend(["","## Parking validation mode",f"- Mode: {validation['mode']}",
                      f"- Current scheduled evidence: {validation['scheduled_evidence_ready']}",
                      "- Production parking authorization: false"])
        if validation["mode"]=="validate":
            lines.append("- All operations are dry-run during this validation cycle.")
    recovery=receipt.get("parking_recovery_shadow")
    if recovery is not None:
        lines.extend(["","## Parking recovery — shadow only (no authorization)"])
        for row in recovery["proposals"]:
            lines.append(f"- Candidate {row['rule']}: {row['decision']}")
        for row in recovery["holds"]:
            lines.append(f"- Held {row['host']}: {row['reason']}")
    shadow=receipt.get("parking_retirement_shadow")
    if shadow is not None:
        lines.extend(["","## Parking retirement — shadow only (no authorization)"])
        for row in shadow["proposals"]:
            lines.append(f"- Candidate {row['rule']}: {row['decision']}")
        for row in shadow["holds"]:
            lines.append(f"- Held {row['host']}: {row['reason']}")
    return "\n".join(lines)+"\n"

def mutation_paths(receipt):
    parking,unregistered=split_operations(receipt["exclusions"])
    paths={LOCAL,APPROVED}
    if unregistered: paths.update({UNREGISTERED,FULL_LOSSES})
    recoveries,_=split_promotions(receipt["promotions"])
    if parking or recoveries: paths.add(str(RETIREMENT_PATH))
    return paths

def apply_files(root,receipt):
    # The isolated worktree/replay caller retains authorization and exact
    # changed-path checks. Compute every replacement before writing any file.
    paths=mutation_paths(receipt)
    files={name:(root/name).read_text(encoding="utf-8") for name in sorted(paths)}
    registry=read_retirement_registry(root/RETIREMENT_PATH) if str(RETIREMENT_PATH) in paths else None
    updated=journal.journal_release("receipt-mutation",receipt=receipt,files=files,registry=registry)
    if not isinstance(updated,dict) or set(updated)!=paths or any(not isinstance(v,str) for v in updated.values()):
        raise ValueError("invalid native mutation file inventory")
    if registry is not None:
        validate_retirement_registry(json.loads(updated[str(RETIREMENT_PATH)],object_pairs_hook=unique_pairs))
    for name in sorted(paths):
        (root/name).write_text(updated[name],encoding="utf-8")

def trusted():
    return (os.environ.get("GITHUB_REF")=="refs/heads/main" and
            os.environ.get("GITHUB_EVENT_NAME") in {"schedule","workflow_dispatch"})

def parking_mode(value):
    mode=value or "shadow"
    if mode not in {"shadow","validate"}:
        raise ValueError("parking apply is not enabled; use shadow or validate")
    return mode

def effective_mode(value,event,ref,evidence_ready=True,*,parking="shadow"):
    # A validate cycle is an explicit all-operations dry-run. It cannot
    # publish ordinary promotions while validating parking in another tree.
    if parking_mode(parking)=="validate":
        return "dry-run"
    return ("apply" if value=="apply" and ref==MAIN and
            event in {"schedule","workflow_dispatch"} and evidence_ready else "dry-run")

def parking_validation_ready(mode,event,ref,evidence_ready):
    return parking_mode(mode)=="validate" and event=="schedule" and ref==MAIN and evidence_ready is True

def receipt_inventory(base,dat_decoder):
    from locked_geosite_inputs import locked_cli
    binary=dat_decoder or locked_cli()[1]
    rows=json.loads(subprocess.check_output(
        [str(binary),"promotion-receipts","list","--base",base,"--prefix",RECEIPT_DIR],
        text=True,encoding="utf-8"))
    if not isinstance(rows,list) or not all(isinstance(row,dict) and set(row)=={"path","commit","content"} for row in rows):
        raise ValueError("invalid receipt inventory")
    return rows

def reconcile_receipts(base,state,*,dat_decoder=None):
    """Check every committed receipt before choosing candidates, even no-op.

    A newer quarantine tip must not hide a partially committed older plan.
    Applied rows are terminal and retain their exact main commit identity.
    """
    records=[]
    from domain_verification_codec import parse
    seen=set()
    for row in receipt_inventory(base,dat_decoder):
        path,commit,content=row["path"],row["commit"],row["content"]
        if not isinstance(path,str) or not re.fullmatch(re.escape(RECEIPT_DIR)+r"/[0-9a-f]{40}\.json",path) or path in seen:
            raise ValueError("unexpected promotion receipt path; manual reconciliation required")
        if not isinstance(commit,str) or not OID.fullmatch(commit) or not isinstance(content,str):
            raise ValueError("invalid promotion receipt inventory")
        seen.add(path)
        records.append(dict(path=path,commit=commit,receipt=parse(content)))
    history=journal.journal_release("receipt-history",state=state,receipts=records)
    # Reuse the shared, independently validated retirement policy, including
    # generation ordering, overlap, exact scope and operation/event identity.
    expected=dict(schema_version=1,domains={})
    for host,entries in sorted(history["generations"].items()):
        for entry in entries:
            expected=retired_again(expected,host,entry)
            recovery=history["recoveries"].get(entry["operation_id"])
            if recovery is not None:
                expected=restore_registry_entry(expected,host,recovery["event"])
    if git("ls-tree",base,"--",str(RETIREMENT_PATH)):
        actual=validate_retirement_registry(json.loads(journal.regular_blob(base,str(RETIREMENT_PATH)),object_pairs_hook=unique_pairs))
        if actual!=expected:
            raise ValueError("retirement registry diverges from committed history")
    elif history["generations"]:
        raise ValueError("missing historical retirement registry")
    return history["usage"]

def state_commit(tip,state):
    load_state(tip,existing_branch=True)
    from domain_verification_codec import serialize_configured
    return write_state_commit(tip,serialize_configured(state))


def mark_applied(state,receipt,commit):
    stamps={item["host"]:datetime.now(timezone.utc).isoformat()
            for key in ("promotions","exclusions") for item in receipt[key]}
    return validate(journal.transition_state(state,receipt,commit,stamps))

def command(args,cwd,env,timeout=300):
    subprocess.run(args,cwd=cwd,env=env,check=True,timeout=timeout)

def reusable_delta(root,binary):
    if not binary or not Path(binary).is_file():
        return False
    # Only the workflow build step can supply the expected binary digest.
    # Matching source trees alone cannot identify a stale decoder.
    expected=os.environ.get("GEOSITE_PROMOTION_DELTA_SHA256")
    if not expected or sha256(Path(binary).read_bytes()).hexdigest()!=expected:
        return False
    paths=[":(glob)**/*.go", ":(glob)**/go.mod", ":(glob)**/go.sum", "go.mod", "go.sum",
           "data/retired-domains.json", ":(glob)tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.*",
           ":(glob)tools/utls-probe/certs/*"]
    try:
        head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip()
        if head!=os.environ.get("GITHUB_SHA"):
            return False
        for directory in (root,Path.cwd()):
            if subprocess.run(["git","diff","--quiet",head,"--",*paths],cwd=directory).returncode:
                return False
            if subprocess.check_output(["git","ls-files","--others","--",*paths],cwd=directory):
                return False
        return True
    except (OSError,subprocess.CalledProcessError):
        return False

def validate_build(root,rolling,floor,manifest,*,require_durable=False,dat_decoder=None):
    env=dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    binary=dat_decoder or os.environ.get("GEOSITE_INPUT_DELTA")
    if reusable_delta(root,binary):
        target=root/".promotion-delta"
        if target.is_symlink() or target.exists():
            raise ValueError("unexpected validation executable")
        shutil.copy2(binary,target)
        if sha256(target.read_bytes()).hexdigest()!=os.environ.get("GEOSITE_PROMOTION_DELTA_SHA256"):
            raise ValueError("validation executable changed during copy")
    else:
        command(["go","build","-o",".promotion-delta","./tools/geosite-delta"],root,env)
    args=["./.promotion-delta","promotion-validation",str(rolling),str(floor),str(manifest)]
    if require_durable:
        args.append("--require-durable")
    return subprocess.check_output(args,cwd=root,env=env,text=True,timeout=3700).strip()


def seal_bundle(root,output,expected):
    """Seal exact validated bytes using the trusted worktree's compiled delta."""
    return subprocess.check_output(["./.promotion-delta", "delivery", "stage",
                                    ".", str(output.resolve()), expected],
                                   cwd=root, text=True, timeout=60).strip()


def publish_validated(work,output,receipt,commit):
    """GITHUB_TOKEN pushes do not trigger push workflows. Publish here."""
    if not trusted() or remote_sha(MAIN)!=commit or remote_sha(REF)!=receipt["applied_state_commit"]:
        raise ValueError("refs changed before promotion publication")
    bundle=output/"validated-bundle"
    env=dict(os.environ,GITHUB_SHA=commit,CANDIDATE_SHA=receipt["validated_dat_sha256"],
             BUNDLE_SHA=receipt["validated_bundle_sha256"],ROLLING_SHA=receipt["rolling_sha256"],
             GEOSITE_ROLLING_ONLY="true",GEOSITE_PROMOTION_TRANSACTION=receipt["transaction_id"])
    command(["bash","tools/publish_geosite_release.sh",str(bundle)],work,env,timeout=900)

def validate_saved_state(state, tip, cycle):
    """Require a valid current daily snapshot for manual promotion."""
    if not tip or not OID.fullmatch(str(tip)):
        raise ValueError("manual promotion requires an existing state branch")
    if not isinstance(state, dict) or type(state.get("schema_version")) is not int or state["schema_version"] != 2:
        raise ValueError("manual promotion requires state schema_version 2")
    try:
        validate(state)
        lock = state["daily_plan"]
        key = lock["cycle_key"]
        if not isinstance(key, str) or date.fromisoformat(key).isoformat() != key:
            raise ValueError("invalid daily cycle")
        if key != cycle:
            raise ValueError("saved state is not from the current UTC cycle")
        for host, row in state["domains"].items():
            key = row.get("cycle_key")
            if key is not None:
                from domain_verification_state import utc_time
                day = date.fromisoformat(key)
                if (day.isoformat() != key or day > date.fromisoformat(cycle)
                        or utc_time(row["last_checked_at"]).date() != day):
                    raise ValueError("invalid saved cycle for " + host)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("invalid saved daily state") from exc


def execute(rolling,floor,output,apply=False,*,dat_decoder=None):
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_run'); manual_full = _w4_m.manual_full
    selected_parking_mode=parking_mode(os.getenv("AUTOPARKING_MODE"))
    if apply and selected_parking_mode=="validate":
        raise ValueError("parking validation requires an all-operations dry-run")
    if apply and not trusted():
        raise ValueError("PR and other refs are dry-run only")
    state,tip=snapshot()
    now=datetime.now(timezone.utc).date()
    week=os.environ.get("WEEKLY_CYCLE_DATE") or now.isoformat()
    if os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and (not manual_full() or apply):
        if week != now.isoformat():
            raise ValueError("manual promotion cannot override the current UTC cycle")
        validate_saved_state(state,tip,week)
    if apply and tip:
        load_state(tip,existing_branch=True)
    if apply:
        journal.require_idle()
    base=remote_sha(MAIN)
    if trusted() and base!=os.environ.get("GITHUB_SHA"):
        raise ValueError("main changed since workflow start")
    usage=reconcile_receipts(base,state,dat_decoder=dat_decoder)
    root=Path.cwd()
    from locked_geosite_inputs import load_seeds
    seeds={h for _,h in load_seeds(root/"data/corporate_discovery_seeds.tsv")}
    categories=parse_dat(rolling,go_binary=dat_decoder)
    psl_hosts=set(state["domains"])|set(categories["RU"].get("domain",[]))
    psl=registration_psl(sorted(psl_hosts))
    root_for=lambda host: psl.get(host,{}).get("root")
    receipt=plan(state,categories,read_reviews(root/"data/v11-external-domain-review.tsv"),
                 excluded_names(root),seeds,traffic_candidates(root),week,root_for=root_for,
                 golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"],daily=True)
    # Shadow report only: these proposals never enter receipt["exclusions"].
    if (root/RETIREMENT_PATH).is_file():
        registry=read_retirement_registry(root/RETIREMENT_PATH)
        receipt["parking_recovery_shadow"]=recovery_shadow_plan(registry,state,categories,
            read_reviews(root/"data/v11-external-domain-review.tsv"),excluded_names(root),week,
            seeds=seeds,traffic=traffic_candidates(root))
        receipt["parking_retirement_shadow"]=shadow_plan(state,categories,
            read_reviews(root/"data/v11-external-domain-review.tsv"),excluded_names(root),
            registry,week,
            golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"],
            root_for=root_for,sources=lambda host:sources_for(root,host))
    # Production activation intentionally prohibited until recovery and fault
    # acceptance. The new path can be tested using an isolated dry-run.
    ready=parking_validation_ready(selected_parking_mode,os.environ.get("GITHUB_EVENT_NAME"),
                                  os.environ.get("GITHUB_REF"),os.environ.get("PROMOTION_EVIDENCE_READY")=="true")
    receipt["parking_validation"]=dict(mode=selected_parking_mode,scheduled_evidence_ready=ready,
                                       production_authorization=False)
    if ready and not apply:
        for candidate in receipt.get("parking_retirement_shadow",{}).get("proposals",[]):
            op=materialize(candidate)
            validate_operation(op,state["domains"][op["host"]],week,base_main=base)
            receipt["exclusions"].append(op)
        for candidate in receipt.get("parking_recovery_shadow",{}).get("proposals",[]):
            op=recovery_materialize(candidate,state,registry["domains"][candidate["host"]])
            validate_recovery_operation(op,state,week,base_main=base,seeds=seeds,traffic=traffic_candidates(root))
            receipt["promotions"].append(op)
    consumed=usage.get(week,{"promotions":0,"exclusions":0})
    receipt["previous_cycle_usage"]=consumed
    receipt["blocked_by_cap"]=bool(receipt["blocked_by_cap"] or
        len(receipt["promotions"])+consumed["promotions"]>PROMOTE_CAP or
        len(receipt["exclusions"])+consumed["exclusions"]>EXCLUDE_CAP)
    receipt.update(base_main=base,state_tip=tip,state_sha256=digest(state),
                   rolling_sha256=sha256(rolling.read_bytes()).hexdigest(),dry_run=not apply)
    output.mkdir(parents=True,exist_ok=True)
    report=output/"auto-promotion.json"
    summary=output/"auto-promotion.md"
    def save():
        from locked_geosite_inputs import Counters
        from locked_geosite_inputs import shadow_candidates
        # Deliberately report-only: do not put shadow rows into the receipt
        # used for authorization, transaction hashes, caps or mutation paths.
        shadow = shadow_candidates(state, week, receipt["promotions"])
        report.write_text(json.dumps(dict(receipt,shadow_candidates=shadow,operation_counts=Counters().snapshot(),
                                          source_run=os.getenv("GITHUB_RUN_ID"),source_sha=os.getenv("GITHUB_SHA"),
                                          source_attempt=os.getenv("GITHUB_RUN_ATTEMPT")),sort_keys=True,indent=2)+"\n")
        summary.write_text(report_text(receipt))
    save()
    if receipt["blocked_by_cap"]:
        if apply:
            from publish_weekly_review import publish_promotion_cap
            publish_promotion_cap(summary,base)
        return
    if not receipt["promotions"] and not receipt["exclusions"]:
        from locked_geosite_inputs import diagnostic
        diagnostic(dict(name="promotion", revision=base), "promotion_plan", "no_eligible_promotion", mode="promotion")
        print("AUTO_PROMOTION no eligible changes; no refs written")
        return
    if not tip:
        from locked_geosite_inputs import diagnostic
        diagnostic(dict(name="promotion", revision=base), "promotion_validation",
                   "eligible_promotion_validation_failed", mode="promotion")
        raise ValueError("nonempty plan without state tip")
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-worktree-") as directory:
        work=Path(directory)/"checkout"
        git("worktree","add","--detach",str(work),base)
        try:
            try:
                apply_files(work,receipt)
                path=work/RECEIPT_DIR/(tip+".json")
                if path.exists():
                    raise ValueError("promotion receipt already exists; reconcile main and state before retry")
                path.parent.mkdir(parents=True,exist_ok=True)
                write_promotion_receipt(path,receipt)
                receipt["validated_dat_sha256"]=validate_build(work,rolling,floor,path,dat_decoder=dat_decoder)
                receipt["validated_bundle_sha256"]=seal_bundle(work,output,receipt["validated_dat_sha256"])
            except Exception:
                from locked_geosite_inputs import diagnostic
                diagnostic(dict(name="promotion", revision=base), "promotion_validation",
                           "eligible_promotion_validation_failed", mode="promotion")
                raise
            receipt["validation"]="full_build_and_semantic_gate_passed"
            write_promotion_receipt(path,receipt)
            save()
            if not apply:
                print("AUTO_PROMOTION dry-run validated; no refs written")
                return
            if not trusted() or remote_sha(MAIN)!=base or remote_sha(REF)!=tip:
                raise ValueError("refs changed before validated commit")
            expected=mutation_paths(receipt)|{str(path.relative_to(work))}
            commit=journal.journal_release("promotion-target",timeout=300,base=base,tip=tip,
                                           work=str(work.resolve()),paths=sorted(Path(p).as_posix() for p in expected))
            receipt["applied_commit"]=commit
            save()
            state_sha=state_commit(tip,mark_applied(state,receipt,commit))
            release_baseline=journal.orchestrator_capture_baseline(receipt["rolling_sha256"])
            descriptor=dict(schema_version=2,phase="PREPARED",base_main=base,base_state=tip,
                            release_baseline=release_baseline,
                            target_main=commit,target_state=state_sha,
                            bundle_sha256=receipt["validated_bundle_sha256"],
                            dat_sha256=receipt["validated_dat_sha256"],
                            rolling_sha256=receipt["rolling_sha256"],
                            floor_sha256=sha256(floor.read_bytes()).hexdigest(),
                            receipt_sha256=sha256(path.read_bytes()).hexdigest(),
                            cycle=receipt.get("cycle_key") or receipt.get("week_key"),
                            run_id=os.environ["GITHUB_RUN_ID"],
                            run_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                            event=os.environ["GITHUB_EVENT_NAME"])
            bundle=output/"validated-bundle"
            tx,journal_commit=journal.orchestrator_persist_prepared(descriptor,bundle,activate=True)
            receipt.update(transaction_id=tx,journal_commit=journal_commit,publication="pending")
            save()
            receipt["applied_commit"],receipt["applied_state_commit"]=journal.orchestrator_apply_active(tx)
            save()
            publish_validated(work,output,receipt,commit)
            receipt["completion_commit"]=journal.orchestrator_complete_active(tx,bundle)
            receipt["publication"]="verified"
            save()
            print("AUTO_PROMOTION applied and delivered "+commit)
        finally:
            git("worktree","remove","--force",str(work))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rolling",type=Path);p.add_argument("floor",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--dat-decoder",type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--dry-run",action="store_true");modes.add_argument("--apply",action="store_true")
    a=p.parse_args()
    mode=effective_mode(os.getenv("AUTOPROMOTION_MODE"),os.getenv("GITHUB_EVENT_NAME"),
                        os.getenv("GITHUB_REF"),os.getenv("PROMOTION_EVIDENCE_READY")=="true",
                        parking=os.getenv("AUTOPARKING_MODE"))
    if a.apply and mode!="apply":
        raise ValueError("explicit apply denied by repository variable, event, ref or evidence gate")
    print("AUTO_PROMOTION mode="+("dry-run" if a.dry_run else mode))
    execute(a.rolling.resolve(),a.floor.resolve(),a.output.resolve(),not a.dry_run and mode=="apply",
            dat_decoder=a.dat_decoder.resolve() if a.dat_decoder is not None else None)
