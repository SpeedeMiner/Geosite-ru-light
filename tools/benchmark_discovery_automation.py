#!/usr/bin/env python3
"""Paired offline replay and read-only network A/B protocol; no production writes."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import time

BASELINE="5045d1b149207f083cb146f4d67e0e6206b356d0"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

def read(path):
    return json.loads(Path(path).read_bytes())

def worker(root,fixture,arm):
    # Use the real planner at the requested checkout, not a reimplementation.
    import socket
    def forbidden(*a,**kw):
        raise RuntimeError("network forbidden during offline replay")
    socket.create_connection=socket.getaddrinfo=socket.socket.connect=socket.socket.connect_ex=forbidden
    sys.path.insert(0,str(root/"tools"))
    from augment_weekly_vpn_plan import augment
    from domain_verification_codec import serialize
    f=read(fixture)
    plan=augment(f["manifest"],f["categories"],f["reviews"],set(f["excluded"]),f["state"],f["new"],fresh=True)
    rows=plan["targets"]
    hosts=[r["host"] for r in rows]
    if len(hosts)!=len(set(hosts)) or any(h not in f["outcomes"] for h in hosts):
        raise ValueError("unlabeled or duplicate replay target")
    n=len(hosts)
    waste=sum(f["outcomes"][h]["waste"] for h in hosts)
    unknown=sum(f["outcomes"][h]["verdict"]=="UNKNOWN" for h in hosts)
    reasons=sum(bool(r.get("direct_reasons")) for r in rows)
    waste_total=sum(row["waste"] for row in f["outcomes"].values())
    return dict(hosts=hosts,targets=n,waste=waste,waste_ratio=waste/n if n else None,
                waste_total=waste_total,waste_filtered=waste_total-waste,
                reasons_nonempty=reasons,reasons_ratio=reasons/n if n else None,
                unknown=unknown,unknown_ratio=unknown/n if n else None,
                deferred=len(plan.get("deferred_candidates",[])),
                state_bytes=len(serialize(f["state"],version=2 if arm=="old" else 3)))

def revision(root):
    return subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()

def replay(old,new,fixture,repeats=5,*,require_baseline=True):
    if repeats<5:
        raise ValueError("at least five paired repetitions required")
    roots={"old":Path(old).resolve(),"new":Path(new).resolve()}
    fixture=Path(fixture).resolve()
    refs={a:revision(p) for a,p in roots.items()} if require_baseline else {}
    if require_baseline and refs["old"]!=BASELINE:
        raise ValueError("old checkout must be pinned P1.3 baseline")
    results={}; pairs=[]; elapsed={"old":[],"new":[]}
    for i in range(repeats):
        order=["old","new"] if i%2==0 else ["new","old"]
        pair=dict(order=order,seconds={})
        for arm in order:
            start=time.perf_counter()
            raw=subprocess.check_output([sys.executable,str(Path(__file__).resolve()),"_worker",
                   "--root",str(roots[arm]),"--fixture",str(fixture),"--arm",arm],
                   cwd=roots[arm],timeout=60)
            duration=time.perf_counter()-start
            row=json.loads(raw)
            if arm in results and row!=results[arm]:
                raise ValueError("non-reproducible offline result")
            results[arm]=row
            elapsed[arm].append(duration); pair["seconds"][arm]=duration
        pairs.append(pair)
    return dict(schema_version=1,mode="offline_replay",fixture_sha256=sha(fixture.read_bytes()),
                revisions=refs,repetitions=repeats,pairs=pairs,results=results,
                median_seconds={a:statistics.median(v) for a,v in elapsed.items()},
                network=False,production_writes=False)

def network_plan(inventory,seed,per_stratum):
    if not 1<=per_stratum<=20:
        raise ValueError("per-stratum cap must be 1..20")
    groups={}; seen=set()
    from weekly_vpn_plan import valid_host
    for row in inventory:
        h=row["host"]; stratum=row["stratum"]
        if not valid_host(h) or h in seen or type(row.get("parked")) is not bool or not stratum:
            raise ValueError("invalid labeled inventory")
        seen.add(h); groups.setdefault(stratum,[]).append(row)
    sample=[]
    for stratum,rows in sorted(groups.items()):
        sample.extend(sorted(rows,key=lambda r:sha(canonical([seed,stratum,r["host"]])))[:per_stratum])
    if not sample or len(sample)>80:
        raise ValueError("fixed sample must contain 1..80 hosts")
    return dict(mode="network_ab_plan",sample=sample,sample_sha256=sha(canonical(sample)),
                order=[["old","new"],["new","old"]],seed=seed,read_only=True,
                production_writes=False,execution="external controlled runner; no network calls here")

def network_evaluate(plan,observations):
    from locked_geosite_inputs import ratio,wilson
    from locked_geosite_inputs import combine
    sample=plan["sample"]
    if plan.get("read_only") is not True or plan["sample_sha256"]!=sha(canonical(sample)):
        raise ValueError("sample binding mismatch")
    labels={r["host"]:r["parked"] for r in sample}
    result={}
    for arm in ("old","new"):
        reports=observations[arm]
        if len(reports)!=2:
            raise ValueError("both alternating rounds required")
        tp=fp=fn=tn=unknown=0
        rounds=[]
        for report in reports:
            rt=rf=rn=rz=ru=0
            if report["sample_sha256"]!=plan["sample_sha256"]:
                raise ValueError("wrong sample")
            rows=report["rows"]
            if len(rows)!=len(labels) or {r["host"] for r in rows}!=set(labels):
                raise ValueError("sample membership mismatch")
            for row in rows:
                predicted=row.get("parked")
                if type(predicted) is not bool:
                    unknown+=1; ru+=1; continue
                truth=labels[row["host"]]
                tp+=predicted and truth; fp+=predicted and not truth
                fn+=not predicted and truth; tn+=not predicted and not truth
                rt+=predicted and truth; rf+=predicted and not truth
                rn+=not predicted and truth; rz+=not predicted and not truth
            rounds.append(dict(tp=rt,fp=rf,fn=rn,tn=rz,unknown=ru,
                precision=ratio(rt,rt+rf,ci95_wilson=wilson(rt,rt+rf)),recall=ratio(rt,rt+rn)))
        result[arm]=dict(tp=tp,fp=fp,fn=fn,tn=tn,unknown=unknown,rounds=rounds,
            precision=ratio(tp,tp+fp),
            recall=ratio(tp,tp+fn),operation_counts=combine([r.get("operation_counts") for r in reports]))
    return dict(mode="network_ab_report",sample_sha256=plan["sample_sha256"],results=result,
                production_writes=False,scope="conditional on classified observations; repeated hosts not independent")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest="mode",required=True)
    w=sp.add_parser("_worker"); w.add_argument("--root",type=Path,required=True); w.add_argument("--fixture",type=Path,required=True); w.add_argument("--arm",choices=("old","new"),required=True)
    a=sp.add_parser("replay"); a.add_argument("--old",required=True); a.add_argument("--new",required=True); a.add_argument("--fixture",required=True); a.add_argument("--repeats",type=int,default=5); a.add_argument("--output",type=Path,required=True)
    n=sp.add_parser("network-plan"); n.add_argument("--inventory",required=True); n.add_argument("--seed",default="p1-4-v1"); n.add_argument("--per-stratum",type=int,default=5); n.add_argument("--output",type=Path,required=True)
    e=sp.add_parser("network-evaluate"); e.add_argument("--plan",required=True); e.add_argument("--observations",required=True); e.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    if args.mode=="_worker":
        print(json.dumps(worker(args.root,args.fixture,args.arm),sort_keys=True)); return
    if args.mode=="replay": result=replay(args.old,args.new,args.fixture,args.repeats)
    elif args.mode=="network-plan": result=network_plan(read(args.inventory),args.seed,args.per_stratum)
    else: result=network_evaluate(read(args.plan),read(args.observations))
    with args.output.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2); stream.write("\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
