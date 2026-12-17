#!/usr/bin/env python3
"""Paired warm-input benchmark. Read-only PR diagnostics, never release authority."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

from locked_geosite_inputs import read_lock, verify_tree
from geosite_input_archive import data_digest
from fetch_geosite_sources import sources

POLICY_PATHS=("local/","internal/ruunregistered/","internal/ruretired/",
              "data/geosite-inputs.lock.json","data/v11-approved-effective-ru.txt",
              "data/v11-external-domain-review.tsv","tests/routing_assertions.yaml","go.mod","go.sum")
STAGES=("dat","projection","gate","srs","mrs","attribution")
OUTPUTS=("geosite_RU.dat","geosite_RU_categories.txt",
         "geosite_RU_hydra_appended_categories.txt","geosite_RU_new_sources.txt",
         "geosite_RU_suppressed_roots.tsv","v2fly-corporate-extra-domains.txt",
         "projected.dat","projection.md","semantic.md","attribution.json")
FLOOR="9e13ae5da4122ea9567bb99c5c108503079083ed3eb5d7c97ca0f940ac9e068f"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle,"sha256").hexdigest()


def summary(samples):
    require(len(samples)>=10 and all(math.isfinite(x) and x>0 for x in samples),
            "need ten positive finite observations")
    ordered=sorted(samples)
    return dict(n=len(samples),p50=statistics.median(samples),
                p95=ordered[math.ceil(.95*len(ordered))-1],min=ordered[0],max=ordered[-1])


def equal_outputs(expected,actual):
    require(expected==actual,"benchmark output mismatch: "+", ".join(
        sorted(k for k in expected.keys()|actual.keys() if expected.get(k)!=actual.get(k))))


def run(args,cwd,env,timeout=120):
    start=time.perf_counter()
    # Capture diagnostic output rather than time console rendering.
    p=subprocess.run(args,cwd=cwd,env=env,stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT,timeout=timeout,check=False)
    elapsed=time.perf_counter()-start
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed ({p.returncode}): "+
                           p.stdout[-4000:].decode(errors="replace"))
    return elapsed


def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True,timeout=60).strip()


def manifest(root):
    result={p:digest(root/p) for p in OUTPUTS}
    for fmt in ("srs","mrs"):
        directory=root/fmt
        names=sorted(p.name for p in directory.glob("geosite_*."+fmt))
        require(len(names)==18,"expected eighteen "+fmt+" categories")
        require({p.name for p in directory.iterdir()}==set(names)|{"geosite_"+fmt+".sha256sum"},
                "unexpected format output")
        for name in names+["geosite_"+fmt+".sha256sum"]:
            result[fmt+"/"+name]=digest(directory/name)
    return result


def one(work,env,filter_bin,delta_bin,rolling,floor,sing,mihomo):
    for name in OUTPUTS:
        (work/name).unlink(missing_ok=True)
    for name in ("srs","mrs"):
        if (work/name).exists():
            shutil.rmtree(work/name)
    dat="geosite_RU.dat"
    approved=env["RU_APPROVED_MANIFEST"]
    review="data/v11-external-domain-review.tsv"
    commands={
        "dat":["bash","tools/build_geosite_dat.sh",str(filter_bin)],
        "projection":[str(delta_bin),"project-release",str(rolling),dat,
                      "projected.dat","projection.md",approved,review],
        "gate":[str(delta_bin),"release-check",str(rolling),str(floor),dat,
                "semantic.md",approved,review],
        "srs":[sys.executable,"tools/build_geosite_srs.py","build","--dat",dat,
               "--sing-box",str(sing),"--output-dir","srs"],
        "mrs":[sys.executable,"tools/build_geosite_mrs.py","build","--dat",dat,
               "--mihomo",str(mihomo),"--output-dir","mrs"],
        "attribution":[sys.executable,"tools/audit_source_attribution.py",
                       str(filter_bin),str(delta_bin),dat,"locked","attribution.json"],
    }
    # Historical baseline worktrees still have the Python exporter. Time the
    # prebuilt Go exporter on migrated revisions, not compilation of the CLI.
    if (work / "tools/geosite-delta/srs.go").is_file():
        commands["srs"] = [str(delta_bin), "srs-build", "--dat", dat,
                           "--sing-box", str(sing), "--output-dir", "srs"]
    if (work / "tools/geosite-delta/mrs.go").is_file():
        commands["mrs"] = [str(delta_bin), "mrs-build", "--dat", dat,
                           "--mihomo", str(mihomo), "--output-dir", "mrs"]
    if (work / "tools/geosite-delta/attribution_cli.go").is_file() and 'attribution audit FILTER' in (work / "tools/geosite-delta/attribution_cli.go").read_text():
        commands["attribution"] = [str(delta_bin), "attribution", "audit", str(filter_bin),
                                   str(delta_bin), dat, "locked", "attribution.json"]
    if (work / "tools/geosite-delta/category_graph.go").is_file():
        env = dict(env, GEOSITE_CATEGORY_DELTA=str(delta_bin))
    times={stage:run(commands[stage],work,env,timeout=120 if stage=="attribution" else 60)
           for stage in STAGES}
    return times,manifest(work)


def validate_baseline(root,base,head):
    # Baseline is the exact first parent of the PR merge commit, not a
    # mutable branch name, previous optimization SHA or arbitrary ancestor.
    require(re.fullmatch(r"[0-9a-f]{40}",base) is not None,"invalid benchmark base SHA")
    require(git(root,"rev-parse",base+"^{commit}")==base,"benchmark base object mismatch")
    parents=git(root,"show","-s","--format=%P",head).split()
    require(len(parents)==2 and parents[0]==base,"benchmark base is not PR merge first parent")
    differences=git(root,"diff","--name-only",base,head,"--",*POLICY_PATHS)
    require(not differences,"benchmark policy inputs differ: "+differences)


def benchmark(root,rolling,floor,sing,mihomo,output,*,base):
    require(os.environ.get("GITHUB_EVENT_NAME")=="pull_request","PR only benchmark")
    require(not output.exists(),"benchmark output exists")
    lock=read_lock(root/"data/geosite-inputs.lock.json")
    tree=root/"domain-list-community"
    verify_tree(lock,tree)
    tree_hash=data_digest(tree)
    require(tree_hash==lock["domain_list_community"]["archive_tree_sha256"],"v2fly lock hash mismatch")
    require(digest(floor)==FLOOR,"floor hash mismatch")
    head=git(root,"rev-parse","HEAD")
    # Compare identical local rules, exclusions and assertions, not policy changes.
    validate_baseline(root,base,head)
    configured = {(s.name, s.output.as_posix()) for s in sources()}
    reviewed = {(row["name"], row["output"]) for row in lock["sources"]}
    require(len(configured) == len(reviewed) == len(lock["sources"]) == 9
            and configured == reviewed, "unexpected locked source inventory")
    pins={row["output"]:row["sha256"] for row in lock["sources"]}
    require(len(pins)==9,"unexpected locked source count")
    for name,sha in pins.items():
        require(digest(root/name)==sha,"source hash mismatch: "+name)
    context=dict(base=base,head=head,lock_sha256=digest(root/"data/geosite-inputs.lock.json"),
                 source_sha256=pins,v2fly_revision=lock["domain_list_community"]["revision"],
                 v2fly_tree_sha256=tree_hash,rolling_sha256=digest(rolling),floor_sha256=digest(floor),
                 sing_box_sha256=digest(sing),mihomo_sha256=digest(mihomo),
                 python=platform.python_version(),system=platform.platform(),cpus=os.cpu_count(),
                 go=subprocess.check_output(["go","version"],text=True,timeout=30).strip())
    with tempfile.TemporaryDirectory(prefix="geosite-paired-") as tmp:
        temp=Path(tmp)
        works={}
        bins={}
        envs={}
        try:
            for label,revision in (("baseline",base),("optimized",head)):
                work=temp/label
                git(root,"worktree","add","--detach",str(work),revision)
                works[label]=work
                for name in pins:
                    shutil.copyfile(root/name,work/name)
                (work/"domain-list-community").symlink_to(tree,target_is_directory=True)
                env=dict(os.environ,GOTOOLCHAIN="local",GOWORK="off",
                         GOPROXY="off",GOSUMDB="off",GIT_TERMINAL_PROMPT="0",
                         CATEGORY_FILE="geosite_RU_categories.txt",
                         HYDRA_APPEND_FILE="geosite_RU_hydra_appended_categories.txt",
                         RU_APPROVED_MANIFEST="data/v11-approved-effective-ru.txt",
                         RU_SUPPRESSED_ROOTS_REPORT="geosite_RU_suppressed_roots.tsv",
                         OUTPUT_FILE="geosite_RU.dat",NEW_SOURCES_REPORT_FILE="geosite_RU_new_sources.txt",
                         LOCAL_RU_INPUT_FILE="local/ru.txt",LOCAL_BLOCK_INPUT_FILE="local/block.txt",
                         GEOSITE_ROUTING_ASSERTIONS=str(work/"tests/routing_assertions.yaml"),
                         MIN_RU_RULES="800",PYTHONDONTWRITEBYTECODE="1")
                envs[label]=env
                pair=[]
                for tool in ("ru-geosite-filter","geosite-delta"):
                    binary=temp/(label+"-"+tool)
                    run(["go","build","-mod=readonly","-o",str(binary),"./tools/"+tool],work,env)
                    pair.append(binary)
                bins[label]=pair
            expected=None
            samples=[]
            # One unmeasured warm-up pair; ten measured pairs, balanced order.
            for index in range(-1,10):
                row={"pair":index+1}
                order=("baseline","optimized") if index%2==0 else ("optimized","baseline")
                for label in order:
                    times,actual=one(works[label],envs[label],*bins[label],rolling,floor,sing,mihomo)
                    if expected is None:
                        expected=actual
                    equal_outputs(expected,actual)
                    row[label]=times
                if index>=0:
                    samples.append(row)
                    print("PAIRED_BENCHMARK "+json.dumps(row,sort_keys=True),flush=True)
            for work in works.values():
                for name,sha in pins.items():
                    require(digest(work/name)==sha,"benchmark source mutated")
            verify_tree(lock,tree)
            require(data_digest(tree)==tree_hash,"v2fly mutated")
            for name,path in (("rolling",rolling),("floor",floor),("sing_box",sing),("mihomo",mihomo)):
                require(digest(path)==context[name+"_sha256"],"benchmark reference mutated: "+name)
            stats={}
            for stage in (*STAGES,"total"):
                def values(label):
                    return [sum(row[label].values()) if stage=="total" else row[label][stage]
                            for row in samples]
                before,after=summary(values("baseline")),summary(values("optimized"))
                stats[stage]=dict(baseline=before,optimized=after,
                    p50_speedup=before["p50"]/after["p50"],p95_speedup=before["p95"]/after["p95"])
            result=dict(schema_version=1,context=context,warmup_pairs=1,
                        samples=samples,statistics=stats,outputs=expected,
                        authorization=False,delivery_verified=False,
                        scope="warm locked inputs; excludes setup, network, VPN, publication and recovery")
            with output.open("x",encoding="utf-8") as out:
                json.dump(result,out,indent=2,sort_keys=True)
                out.write("\n")
            print("PAIRED_BENCHMARK_RESULT "+json.dumps(stats,sort_keys=True),flush=True)
        finally:
            for work in works.values():
                git(root,"worktree","remove","--force",str(work))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("rolling","floor","sing","mihomo","output"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--base",required=True,help="Exact first parent of the PR merge commit")
    a=p.parse_args()
    benchmark(Path.cwd(),*(getattr(a,name).resolve() for name in
                           ("rolling","floor","sing","mihomo","output")),base=a.base)


if __name__=="__main__":
    main()
