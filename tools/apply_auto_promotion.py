#!/usr/bin/env python3
"""Fail-closed stage-3 promotion planner and guarded two-ref transaction.

Default is dry-run. The state branch is data, never executable code.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from augment_weekly_vpn_plan import snapshot, excluded_names, read_reviews, forbidden, traffic_candidates
from build_geosite_srs import parse_dat
from check_domain_registration import registrable
from domain_verification_state import validate
from persist_domain_verification import git,remote_sha,REF,STATE,BOT,MESSAGE
from routing_assertions import matches,load,CATEGORIES
from weekly_vpn_classify import SUCCESS,FAILURE

PROMOTE_CAP=50
EXCLUDE_CAP=20
SHA=re.compile(r"[0-9a-f]{64}")
OID=re.compile(r"[0-9a-f]{40}")
LOCAL="local/ru.txt"
APPROVED="data/v11-approved-effective-ru.txt"
UNREGISTERED="internal/ruunregistered/domains.go"
RECEIPT_DIR="data/auto-promotion-receipts"
MAIN="refs/heads/main"

def canonical(data):
    return json.dumps(data,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode()

def digest(data):
    return sha256(canonical(data)).hexdigest()

def public(value):
    try:
        ip=ip_address(value)
        return ip.is_global and not ip.is_multicast and not ip.is_reserved
    except (ValueError,TypeError):
        return False

def verified_cycle(cycle, allowed, positive):
    if (not isinstance(cycle,dict) or cycle.get("verdict") not in allowed
            or not str(cycle.get("run_id","")).isdecimal()
            or not OID.fullmatch(str(cycle.get("source_sha","")))):
        return False
    asns=cycle.get("asns")
    if not isinstance(asns,dict) or len(asns)<2:
        return False
    if any(not str(a).isdecimal() or int(a)<=0 or not isinstance(x,dict) for a,x in asns.items()):
        return False
    if len({int(a) for a in asns})!=len(asns):
        return False
    if len({x.get("exit_ip") for x in asns.values()})<2:
        return False
    return all(x.get("verdict")==cycle["verdict"] and public(x.get("exit_ip"))
               and SHA.fullmatch(str(x.get("sha256",""))) and
               (not positive or (x.get("dns") is True and x.get("tls") is True and public(x.get("ip"))))
               for x in asns.values())

def streak(row,key,count,interval,allowed,positive):
    cycles=row.get(key,[])
    if not isinstance(cycles,list) or len(cycles)!=count or not all(verified_cycle(x,allowed,positive) for x in cycles):
        return None
    try:
        weeks=[date.fromisoformat(x["week_key"]) for x in cycles]
    except (KeyError,ValueError,TypeError):
        return None
    if (any(w.weekday()!=0 for w in weeks) or
            any(b-a!=timedelta(days=interval) for a,b in zip(weeks,weeks[1:])) or
            len({x["run_id"] for x in cycles})!=count or
            cycles[-1]["week_key"]!=row["last_week_key"] or
            str(cycles[-1]["run_id"])!=str(row["last_run_id"]) or
            set(map(str,row["last_asns"]))!=set(cycles[-1]["asns"])):
        return None
    return cycles

def reason_set(host,cycle,source,seeds,traffic):
    reasons=set(cycle.get("reasons",[]))
    allowed=set()
    core=cycle.get("core_snapshot")
    if ("ru_asn_ip" in reasons and isinstance(core,dict) and
            core.get("repository")=="SpeedeMiner/Geoip-ru-server" and
            all(a.get("ru_core") is True for a in cycle["asns"].values())):
        asset=core.get("assets",{}).get("geoip_RU_company_asn_core_bgp_prefixes.txt",{})
        if SHA.fullmatch(str(asset.get("sha256",""))):
            allowed.add("ru_asn_ip")
    research=cycle.get("research") or {}
    if ("corporate_san_or_seed" in reasons and source=="corporate_audit" and
            set(research.get("seeds",[]))&seeds and
            set(research.get("signals",[]))&{"TLS_SAN","CT_SAN"}):
        allowed.add("corporate_san_or_seed")
    if "trusted_external_ru_feed" in reasons and source=="external_candidate":
        allowed.add("trusted_external_ru_feed")
    if "direct_traffic_candidate" in reasons and host in traffic:
        allowed.add("direct_traffic_candidate")
    return allowed

def registration_proof(host,row,week):
    reg=row.get("registration") or {}
    if (row.get("registration_pending") or row.get("registration_checked_week")!=week or
            reg.get("status")!="unregistered" or reg.get("registrable_domain")!=host):
        return False
    dns=reg.get("dns") or {}
    answers=[x for x in dns.get("answers",[]) if x.get("aa") is True and x.get("parent_soa") is True
             and x.get("rcode")=="NXDOMAIN" and public(x.get("ip")) and x.get("ns")]
    if dns.get("status")!="absent" or len({a["ip"] for a in answers})<2 or len({a["ns"] for a in answers})<2:
        return False
    rdap=reg.get("rdap") or {}
    whois=reg.get("whois") or {}
    return ((rdap.get("status")=="absent" and rdap.get("http")==404 and str(rdap.get("url","")).startswith("https://"))
            or (rdap.get("status")=="no_bootstrap" and whois.get("status")=="absent" and bool(whois.get("server"))))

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

def plan(state,categories,reviews,banned,seeds,traffic,week,*,root_for=registrable,golden=()):
    validate(state)
    if set(categories)!=CATEGORIES:
        raise ValueError("promotion requires 18-category published baseline")
    if date.fromisoformat(week).weekday()!=0:
        raise ValueError("invalid promotion week")
    full=set(categories["RU"].get("domain",[]))
    roots=set(categories["RU"].get("domain_suffix",[]))
    adds=[];removes=[];holds=[]
    for host,row in sorted(state["domains"].items()):
        status=row["quarantine_status"]
        if status not in {"ready_for_promotion","ready_for_unregistered_exclusion"}:
            continue
        if row["last_week_key"]!=week:
            holds.append({"host":host,"reason":"stale_cycle"});continue
        if forbidden(host,categories,reviews,banned):
            holds.append({"host":host,"reason":"policy_or_protected_conflict"});continue
        if status=="ready_for_promotion":
            cycles=streak(row,"success_receipts",2,7,SUCCESS,True)
            if row["consecutive_success_cycles"]<2 or row["last_status"] not in SUCCESS or row["source"]=="unknown_rotation" or not cycles:
                holds.append({"host":host,"reason":"missing_two_verified_success_receipts"});continue
            reasons=reason_set(host,cycles[0],row["source"],seeds,traffic)&reason_set(host,cycles[1],row["source"],seeds,traffic)
            if not reasons:
                holds.append({"host":host,"reason":"no_consistent_DIRECT_reason"});continue
            if matches(host,categories["RU"]):
                holds.append({"host":host,"reason":"already_covered_or_pending_reconciliation"});continue
            adds.append({"host":host,"rule":"full:"+host,"reasons":sorted(reasons),
                         "state_row_sha256":digest(row),"cycles":cycles})
        else:
            cycles=streak(row,"failure_receipts",3,63,FAILURE,False)
            kind=row["rule_type"]
            if (row["source"]!="unknown_rotation" or row["consecutive_failure_cycles"]<3 or
                    row["last_status"]!="UNREGISTERED" or not cycles or not registration_proof(host,row,week)):
                holds.append({"host":host,"reason":"missing_three_cycles_or_registry_proof"});continue
            if ((kind=="full:" and host not in full) or (kind=="domain:" and host not in roots) or
                    any(x!=host and x.endswith("."+host) for x in full|roots) or
                    any(host==x or (kind=="domain:" and x.endswith("."+host)) for x in golden)):
                holds.append({"host":host,"reason":"exclusion_not_exact_or_golden_conflict"});continue
            if any(host.endswith("."+x) for x in roots):
                holds.append({"host":host,"reason":"exclusion_has_covering_parent"});continue
            removes.append({"host":host,"rule":kind+host,"state_row_sha256":digest(row),
                            "cycles":cycles,"registration":row["registration"]})
    after=(full|{x["host"] for x in adds})-{x["host"] for x in removes}
    return {"schema_version":1,"week_key":week,"promotions":adds,"exclusions":removes,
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
        lines.append(f"| Exclude | {row['rule']} | Three independent cycles + DNS and registry |")
    lines.extend(["","## Suffix proposals — never automatic"])
    for row in receipt["suffix_proposals"]:
        lines.append(f"- {row['rule']}: {len(row['full_hosts'])} full hosts")
    lines.extend(["","## Held"])
    for row in receipt["holds"]:
        lines.append(f"- {row['host']}: {row['reason']}")
    return "\n".join(lines)+"\n"

def edit_list(path,adds,removes):
    names={x["host"] for x in adds+removes}
    def host(line):
        value=line.split("#",1)[0].strip().lower()
        for prefix in ("domain:","full:","domain-suffix,","domain-full,"):
            if value.startswith(prefix):
                value=value[len(prefix):].strip();break
        return value
    old=path.read_text()
    lines=[l for l in old.splitlines() if host(l) not in names]
    if adds:
        lines+=["","# Verified automatic exact additions"]+[x["rule"] for x in adds]
    path.write_text("\n".join(lines).rstrip()+"\n")

def apply_files(root,receipt):
    if receipt["blocked_by_cap"]:
        raise ValueError("safety cap exceeded")
    adds,removes=receipt["promotions"],receipt["exclusions"]
    edit_list(root/LOCAL,adds,removes)
    edit_list(root/APPROVED,adds,removes)
    if removes:
        path=root/UNREGISTERED
        text=path.read_text()
        anchor="var domains = [...]string{\n"
        before,body=text.split(anchor,1)
        entries,after=body.split("}\n",1)
        old=re.findall(r'^\s*"([^"]+)",\s*$',entries,re.M)
        if len(old)!=len([l for l in entries.splitlines() if l.strip()]):
            raise ValueError("unexpected exclusion registry format")
        values=sorted(set(old)|{x["host"] for x in removes})
        text=before+anchor+"".join('\t"'+h+'",\n' for h in values)+"}\n"+after
        exact_anchor="var autoVerifiedFullLosses = [...]string{\n"
        before,body=text.split(exact_anchor,1)
        entries,after=body.split("}\n",1)
        old=re.findall(r'^\s*"([^"]+)",\s*

def trusted():
    return (os.environ.get("GITHUB_REF")=="refs/heads/main" and
            os.environ.get("GITHUB_EVENT_NAME") in {"schedule","workflow_dispatch"})

def state_commit(tip,state):
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-index-") as d:
        env=dict(os.environ,GIT_INDEX_FILE=str(Path(d)/"index"),
                 GIT_AUTHOR_NAME="github-actions[bot]",GIT_AUTHOR_EMAIL=BOT,
                 GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
        git("read-tree",tip,env=env)
        blob=git("hash-object","-w","--stdin",input_text=json.dumps(state,sort_keys=True,indent=2)+"\n",env=env)
        git("update-index","--add","--cacheinfo",f"100644,{blob},{STATE}",env=env)
        tree=git("write-tree",env=env)
        commit=git("commit-tree",tree,"-p",tip,"-m",MESSAGE,env=env)
    if git("diff","--name-only",tip,commit)!=STATE:
        raise ValueError("state update changed unexpected files")
    return commit

def mark_applied(state,receipt,commit):
    updated=json.loads(json.dumps(state))
    for key,status in (("promotions","promoted"),("exclusions","excluded")):
        for item in receipt[key]:
            row=updated["domains"][item["host"]]
            if digest(row)!=item["state_row_sha256"]:
                raise ValueError("state evidence changed before marking")
            row.update(quarantine_status=status,applied_commit=commit,
                       applied_at=datetime.now(timezone.utc).isoformat())
    return validate(updated)

def push_transaction(base,tip,commit,state,receipt,*,get_ref=remote_sha,push_git=git,make_state=state_commit):
    if not trusted():
        raise ValueError("writes permitted only on trusted main schedule/dispatch")
    if get_ref(MAIN)!=base or get_ref(REF)!=tip:
        raise ValueError("main or state moved before promotion")
    # Main first. A rejected main push never creates an applied state commit.
    push_git("push","origin",f"{commit}:{MAIN}",remote=True)
    if get_ref(MAIN)!=commit or get_ref(REF)!=tip:
        raise ValueError("main push unconfirmed or state moved; receipt in main permits manual reconciliation")
    new_state=mark_applied(state,receipt,commit)
    state_sha=make_state(tip,new_state)
    if get_ref(MAIN)!=commit or get_ref(REF)!=tip:
        raise ValueError("refs moved after main; state not marked")
    push_git("push","origin",f"{state_sha}:{REF}",remote=True)
    if get_ref(REF)!=state_sha:
        raise ValueError("state push not visible")
    return state_sha

def command(args,cwd,env,timeout=300):
    subprocess.run(args,cwd=cwd,env=env,check=True,timeout=timeout)

def validate_build(root,rolling,floor,manifest):
    env=dict(os.environ, GOWORK="off", GOTOOLCHAIN="local",
             RU_APPROVED_MANIFEST=str(root/APPROVED),RU_SUPPRESSED_ROOTS_REPORT="geosite_RU_suppressed_roots.tsv",
             GEOSITE_ROUTING_ASSERTIONS=str(root/"tests/routing_assertions.yaml"))
    # Relative output paths belong to the isolated worktree, never the runner's
    # production artifacts. Lock materialization uses the configured sources.
    env["OUTPUT_FILE"]="geosite_RU.dat"
    env["CATEGORY_FILE"]="geosite_RU_categories.txt"
    env["HYDRA_APPEND_FILE"]="geosite_RU_hydra_appended_categories.txt"
    env["NEW_SOURCES_REPORT_FILE"]="geosite_RU_new_sources.txt"
    revision=subprocess.check_output(["python3","tools/locked_geosite_inputs.py","ref"],cwd=root,text=True).strip()
    command(["git","clone","--no-checkout","--filter=blob:none","https://github.com/v2fly/domain-list-community.git","domain-list-community"],root,env,120)
    command(["git","-C","domain-list-community","checkout","--detach",revision],root,env,120)
    command(["python3","tools/locked_geosite_inputs.py","materialize"],root,env,240)
    command(["python3","-m","unittest","discover","-s","tools","-p","test_*.py"],root,env)
    command(["go","test","./..."],root,env)
    command(["go","test","-mod=readonly","./..."],root/"tools/utls-probe",env)
    command(["go","build","-o",".promotion-filter","./tools/ru-geosite-filter"],root,env)
    command(["go","build","-o",".promotion-delta","./tools/geosite-delta"],root,env)
    command(["bash","tools/build_geosite_dat.sh","./.promotion-filter"],root,env)
    command(["./.promotion-delta","release-check",str(rolling),str(floor),"geosite_RU.dat",
             "promotion-semantic.md",APPROVED,"data/v11-external-domain-review.tsv"],root,env)
    command(["./.promotion-delta","promotion-check",str(rolling),"geosite_RU.dat",str(manifest)],root,env)
    command(["python3","tools/routing_assertions.py","--dat","geosite_RU.dat"],root,env)
    command(["bash","tools/build_geosite_srs.sh","--dat","geosite_RU.dat"],root,env)
    command(["bash","tools/build_geosite_mrs.sh","--dat","geosite_RU.dat"],root,env)
    return sha256((root/"geosite_RU.dat").read_bytes()).hexdigest()

def execute(rolling,floor,output,apply=False):
    if apply and not trusted():
        raise ValueError("PR and other refs are dry-run only")
    state,tip=snapshot()
    base=remote_sha(MAIN)
    if trusted() and base!=os.environ.get("GITHUB_SHA"):
        raise ValueError("main changed since workflow start")
    root=Path.cwd()
    from discover_corporate_domains import load_seeds
    seeds={h for _,h in load_seeds(root/"data/corporate_discovery_seeds.tsv")}
    now=datetime.now(timezone.utc).date()
    week=(now-timedelta(days=now.weekday())).isoformat()
    receipt=plan(state,parse_dat(rolling),read_reviews(root/"data/v11-external-domain-review.tsv"),
                 excluded_names(root),seeds,traffic_candidates(root),week,
                 golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"])
    receipt.update(base_main=base,state_tip=tip,state_sha256=digest(state),
                   rolling_sha256=sha256(rolling.read_bytes()).hexdigest(),dry_run=not apply)
    output.mkdir(parents=True,exist_ok=True)
    report=output/"auto-promotion.json"
    summary=output/"auto-promotion.md"
    def save():
        report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        summary.write_text(report_text(receipt))
    save()
    if receipt["blocked_by_cap"]:
        if apply:
            from publish_weekly_review import publish_promotion_cap
            publish_promotion_cap(summary,base)
        return
    if not receipt["promotions"] and not receipt["exclusions"]:
        print("AUTO_PROMOTION no eligible changes; no refs written")
        return
    if not tip:
        raise ValueError("nonempty plan without state tip")
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-worktree-") as directory:
        work=Path(directory)/"checkout"
        git("worktree","add","--detach",str(work),base)
        try:
            apply_files(work,receipt)
            path=work/RECEIPT_DIR/(tip+".json")
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
            receipt["validated_dat_sha256"]=validate_build(work,rolling,floor,path)
            receipt["validation"]="full_build_and_semantic_gate_passed"
            path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
            save()
            if not apply:
                print("AUTO_PROMOTION dry-run validated; no refs written")
                return
            if not trusted() or remote_sha(MAIN)!=base or remote_sha(REF)!=tip:
                raise ValueError("refs changed before validated commit")
            expected={LOCAL,APPROVED,str(path.relative_to(work))}
            if receipt["exclusions"]: expected.add(UNREGISTERED)
            # Stage only known paths, then verify the complete staged diff.
            def wg(*args,env=None):
                return subprocess.check_output(["git","-C",str(work),*args],env=env,text=True).strip()
            wg("add","--",*sorted(expected))
            actual=set(wg("diff","--cached","--name-only").splitlines())
            if not actual<=expected or str(path.relative_to(work)) not in actual:
                raise ValueError("unexpected promotion staged diff")
            env=dict(os.environ,GIT_AUTHOR_NAME="github-actions[bot]",GIT_AUTHOR_EMAIL=BOT,
                     GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
            wg("commit","-m","chore: apply verified domain promotion "+tip[:12],env=env)
            commit=wg("rev-parse","HEAD")
            receipt["applied_commit"]=commit
            save()
            receipt["applied_state_commit"]=push_transaction(base,tip,commit,state,receipt)
            save()
            print("AUTO_PROMOTION applied "+commit)
        finally:
            git("worktree","remove","--force",str(work))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rolling",type=Path);p.add_argument("floor",type=Path);p.add_argument("output",type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--dry-run",action="store_true");modes.add_argument("--apply",action="store_true")
    a=p.parse_args()
    execute(a.rolling.resolve(),a.floor.resolve(),a.output.resolve(),a.apply)
,entries,re.M)
        if len(old)!=len([l for l in entries.splitlines() if l.strip()]):
            raise ValueError("unexpected typed loss registry format")
        values=sorted(set(old)|{x["host"] for x in removes if x["rule"].startswith("full:")})
        path.write_text(before+exact_anchor+"".join('\t"'+h+'",\n' for h in values)+"}\n"+after)

def trusted():
    return (os.environ.get("GITHUB_REF")=="refs/heads/main" and
            os.environ.get("GITHUB_EVENT_NAME") in {"schedule","workflow_dispatch"})

def state_commit(tip,state):
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-index-") as d:
        env=dict(os.environ,GIT_INDEX_FILE=str(Path(d)/"index"),
                 GIT_AUTHOR_NAME="github-actions[bot]",GIT_AUTHOR_EMAIL=BOT,
                 GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
        git("read-tree",tip,env=env)
        blob=git("hash-object","-w","--stdin",input_text=json.dumps(state,sort_keys=True,indent=2)+"\n",env=env)
        git("update-index","--add","--cacheinfo",f"100644,{blob},{STATE}",env=env)
        tree=git("write-tree",env=env)
        commit=git("commit-tree",tree,"-p",tip,"-m",MESSAGE,env=env)
    if git("diff","--name-only",tip,commit)!=STATE:
        raise ValueError("state update changed unexpected files")
    return commit

def mark_applied(state,receipt,commit):
    updated=json.loads(json.dumps(state))
    for key,status in (("promotions","promoted"),("exclusions","excluded")):
        for item in receipt[key]:
            row=updated["domains"][item["host"]]
            if digest(row)!=item["state_row_sha256"]:
                raise ValueError("state evidence changed before marking")
            row.update(quarantine_status=status,applied_commit=commit,
                       applied_at=datetime.now(timezone.utc).isoformat())
    return validate(updated)

def push_transaction(base,tip,commit,state,receipt,*,get_ref=remote_sha,push_git=git,make_state=state_commit):
    if not trusted():
        raise ValueError("writes permitted only on trusted main schedule/dispatch")
    if get_ref(MAIN)!=base or get_ref(REF)!=tip:
        raise ValueError("main or state moved before promotion")
    # Main first. A rejected main push never creates an applied state commit.
    push_git("push","origin",f"{commit}:{MAIN}",remote=True)
    if get_ref(MAIN)!=commit or get_ref(REF)!=tip:
        raise ValueError("main push unconfirmed or state moved; receipt in main permits manual reconciliation")
    new_state=mark_applied(state,receipt,commit)
    state_sha=make_state(tip,new_state)
    if get_ref(MAIN)!=commit or get_ref(REF)!=tip:
        raise ValueError("refs moved after main; state not marked")
    push_git("push","origin",f"{state_sha}:{REF}",remote=True)
    if get_ref(REF)!=state_sha:
        raise ValueError("state push not visible")
    return state_sha

def command(args,cwd,env,timeout=300):
    subprocess.run(args,cwd=cwd,env=env,check=True,timeout=timeout)

def validate_build(root,rolling,floor,manifest):
    env=dict(os.environ, GOWORK="off", GOTOOLCHAIN="local",
             RU_APPROVED_MANIFEST=str(root/APPROVED),RU_SUPPRESSED_ROOTS_REPORT="geosite_RU_suppressed_roots.tsv",
             GEOSITE_ROUTING_ASSERTIONS=str(root/"tests/routing_assertions.yaml"))
    # Relative output paths belong to the isolated worktree, never the runner's
    # production artifacts. Lock materialization uses the configured sources.
    env["OUTPUT_FILE"]="geosite_RU.dat"
    env["CATEGORY_FILE"]="geosite_RU_categories.txt"
    env["HYDRA_APPEND_FILE"]="geosite_RU_hydra_appended_categories.txt"
    env["NEW_SOURCES_REPORT_FILE"]="geosite_RU_new_sources.txt"
    revision=subprocess.check_output(["python3","tools/locked_geosite_inputs.py","ref"],cwd=root,text=True).strip()
    command(["git","clone","--no-checkout","--filter=blob:none","https://github.com/v2fly/domain-list-community.git","domain-list-community"],root,env,120)
    command(["git","-C","domain-list-community","checkout","--detach",revision],root,env,120)
    command(["python3","tools/locked_geosite_inputs.py","materialize"],root,env,240)
    command(["python3","-m","unittest","discover","-s","tools","-p","test_*.py"],root,env)
    command(["go","test","./..."],root,env)
    command(["go","test","-mod=readonly","./..."],root/"tools/utls-probe",env)
    command(["go","build","-o",".promotion-filter","./tools/ru-geosite-filter"],root,env)
    command(["go","build","-o",".promotion-delta","./tools/geosite-delta"],root,env)
    command(["bash","tools/build_geosite_dat.sh","./.promotion-filter"],root,env)
    command(["./.promotion-delta","release-check",str(rolling),str(floor),"geosite_RU.dat",
             "promotion-semantic.md",APPROVED,"data/v11-external-domain-review.tsv"],root,env)
    command(["./.promotion-delta","promotion-check",str(rolling),"geosite_RU.dat",str(manifest)],root,env)
    command(["python3","tools/routing_assertions.py","--dat","geosite_RU.dat"],root,env)
    command(["bash","tools/build_geosite_srs.sh","--dat","geosite_RU.dat"],root,env)
    command(["bash","tools/build_geosite_mrs.sh","--dat","geosite_RU.dat"],root,env)
    return sha256((root/"geosite_RU.dat").read_bytes()).hexdigest()

def execute(rolling,floor,output,apply=False):
    if apply and not trusted():
        raise ValueError("PR and other refs are dry-run only")
    state,tip=snapshot()
    base=remote_sha(MAIN)
    if trusted() and base!=os.environ.get("GITHUB_SHA"):
        raise ValueError("main changed since workflow start")
    root=Path.cwd()
    from discover_corporate_domains import load_seeds
    seeds={h for _,h in load_seeds(root/"data/corporate_discovery_seeds.tsv")}
    now=datetime.now(timezone.utc).date()
    week=(now-timedelta(days=now.weekday())).isoformat()
    receipt=plan(state,parse_dat(rolling),read_reviews(root/"data/v11-external-domain-review.tsv"),
                 excluded_names(root),seeds,traffic_candidates(root),week,
                 golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"])
    receipt.update(base_main=base,state_tip=tip,state_sha256=digest(state),
                   rolling_sha256=sha256(rolling.read_bytes()).hexdigest(),dry_run=not apply)
    output.mkdir(parents=True,exist_ok=True)
    report=output/"auto-promotion.json"
    summary=output/"auto-promotion.md"
    def save():
        report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        summary.write_text(report_text(receipt))
    save()
    if receipt["blocked_by_cap"]:
        if apply:
            from publish_weekly_review import publish_promotion_cap
            publish_promotion_cap(summary,base)
        return
    if not receipt["promotions"] and not receipt["exclusions"]:
        print("AUTO_PROMOTION no eligible changes; no refs written")
        return
    if not tip:
        raise ValueError("nonempty plan without state tip")
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-worktree-") as directory:
        work=Path(directory)/"checkout"
        git("worktree","add","--detach",str(work),base)
        try:
            apply_files(work,receipt)
            path=work/RECEIPT_DIR/(tip+".json")
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
            receipt["validated_dat_sha256"]=validate_build(work,rolling,floor,path)
            receipt["validation"]="full_build_and_semantic_gate_passed"
            path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
            save()
            if not apply:
                print("AUTO_PROMOTION dry-run validated; no refs written")
                return
            if not trusted() or remote_sha(MAIN)!=base or remote_sha(REF)!=tip:
                raise ValueError("refs changed before validated commit")
            expected={LOCAL,APPROVED,str(path.relative_to(work))}
            if receipt["exclusions"]: expected.add(UNREGISTERED)
            # Stage only known paths, then verify the complete staged diff.
            def wg(*args,env=None):
                return subprocess.check_output(["git","-C",str(work),*args],env=env,text=True).strip()
            wg("add","--",*sorted(expected))
            actual=set(wg("diff","--cached","--name-only").splitlines())
            if not actual<=expected or str(path.relative_to(work)) not in actual:
                raise ValueError("unexpected promotion staged diff")
            env=dict(os.environ,GIT_AUTHOR_NAME="github-actions[bot]",GIT_AUTHOR_EMAIL=BOT,
                     GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
            wg("commit","-m","chore: apply verified domain promotion "+tip[:12],env=env)
            commit=wg("rev-parse","HEAD")
            receipt["applied_commit"]=commit
            save()
            receipt["applied_state_commit"]=push_transaction(base,tip,commit,state,receipt)
            save()
            print("AUTO_PROMOTION applied "+commit)
        finally:
            git("worktree","remove","--force",str(work))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rolling",type=Path);p.add_argument("floor",type=Path);p.add_argument("output",type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--dry-run",action="store_true");modes.add_argument("--apply",action="store_true")
    a=p.parse_args()
    execute(a.rolling.resolve(),a.floor.resolve(),a.output.resolve(),a.apply)
