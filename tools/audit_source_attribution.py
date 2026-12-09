#!/usr/bin/env python3
"""Measure individual source ablations against the actual production builder.

Never modifies inputs or authorizes production removal. Hydra omission affects
only its positive RU inputs, not its sixteen protected output categories.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import time
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from build_geosite_srs import parse_dat
from fetch_geosite_sources import sources
from routing_assertions import CATEGORIES

DAT_NAMES=("runetfreedom","hydra","grimbird","mvrvntn","yularzhi","vpnyasha","kirill","digne")
TEXT_NAMES=("davoyan","w1zardz","kyoresuas")
NAMES=DAT_NAMES+TEXT_NAMES+("v2fly","local")
def digest(path):
    return sha256(path.read_bytes()).hexdigest()

def covered(host,rules,root=False):
    return (not root and host in rules.get("domain",())) or any(
        host==suffix or host.endswith("."+suffix) for suffix in rules.get("domain_suffix",()))

def delta(a,b):
    # Same exact/full and label-boundary RootDomain semantics as geosite-delta.
    return sorted(kind+":"+host for field,kind in (("domain","full"),("domain_suffix","domain"))
                  for host in a.get(field,()) if not covered(host,b,field=="domain_suffix"))

def varint(n):
    result=bytearray()
    while n>=128:
        result.append((n&127)|128)
        n>>=7
    result.append(n)
    return bytes(result)

def field(n,data):
    return varint(n*8+2)+varint(len(data))+data

def run(filter_bin,delta_bin,baseline,mode,*,workers=2,compare_sequential=False):
    if type(workers) is not int or not 1 <= workers <= 4:
        raise ValueError('attribution workers must be in 1..4')
    original=parse_dat(baseline)
    if set(original)!=CATEGORIES:
        raise ValueError("baseline category contract changed")
    inputs={s.name:s.output.resolve() for s in sources()}
    if set(inputs)!=set(DAT_NAMES+TEXT_NAMES)-{"digne"}:
        raise ValueError("unrecognized production source inventory")
    manifest=Path(os.environ["CATEGORY_FILE"]).resolve()
    hydra=Path(os.environ["HYDRA_APPEND_FILE"]).resolve()
    local=Path(os.environ["LOCAL_RU_INPUT_FILE"]).resolve()
    block=Path(os.environ["LOCAL_BLOCK_INPUT_FILE"]).resolve()
    v2fly=Path("v2fly-corporate-extra-domains.txt").resolve()
    env=dict(os.environ,MIN_RU_RULES="1")
    env["RU_APPROVED_MANIFEST"]=str(Path(env["RU_APPROVED_MANIFEST"]).resolve())
    baseline=baseline.resolve()
    baseline_bytes=baseline.read_bytes()
    with tempfile.TemporaryDirectory(prefix="geosite-attribution-") as temp:
        tmp=Path(temp)
        # The builder requires a category-ru record in runetfreedom and
        # nonempty text sources. A category with zero domains and a hostname
        # under the already-mandatory .ru compact root introduce no coverage.
        research_only=tmp/"research-only-placeholder.dat"
        research_only.touch()
        no_dat=tmp/"empty-category-ru.dat"
        no_dat.write_bytes(field(1,field(1,b"category-ru")))
        no_text=tmp/"empty-positive.txt"
        no_text.write_text("domain:attribution-placeholder.ru\n")
        def build(omit, directory):
            directory.mkdir()
            task_env=dict(env,RU_SUPPRESSED_ROOTS_REPORT=str(directory/"suppressed.tsv"))
            selected=directory/"manifest.txt"
            selected.write_text("".join(line+"\n" for line in manifest.read_text().splitlines()
                                        if omit not in DAT_NAMES[1:] or not line.startswith(omit+"|")))
            merged=directory/"local.txt"
            merged.write_bytes((b"" if omit=="local" else local.read_bytes())+b"\n"+
                               (b"" if omit=="v2fly" else v2fly.read_bytes()))
            output=directory/"candidate.dat"
            dats=[str(no_dat if omit==name=="runetfreedom" else research_only if name=="digne" else inputs[name]) for name in DAT_NAMES]
            texts=[str(no_text if omit==name else inputs[name]) for name in TEXT_NAMES]
            args=dats+[texts[0],str(selected),str(hydra),str(merged),str(block),
                       texts[1],texts[2],str(directory/"new-sources.txt"),str(output)]
            proc=subprocess.run([str(filter_bin),"build",*args],env=task_env,check=False,
                                capture_output=True,text=True,timeout=90)
            if proc.returncode:
                raise RuntimeError("ablation "+str(omit)+": "+proc.stderr[-1600:])
            return output
        control=build(None,tmp/"control")
        if control.read_bytes()!=baseline_bytes:
            raise ValueError("attribution control does not reproduce baseline bytes")
        total=sum(len(v) for v in original["RU"].values())
        def measure(name, directory):
            output=build(name,directory)
            categories=parse_dat(output)
            protected=all(categories.get(c)==original[c] for c in original if c!="RU") and set(categories)==set(original)
            lost=delta(original["RU"],categories["RU"])
            added=delta(categories["RU"],original["RU"])
            # Independently compare the same actual DATs with the Go tool.
            report=directory/"semantic.md"
            check=subprocess.run([str(delta_bin),str(baseline),str(output),str(report)],
                                 capture_output=True,text=True,timeout=30)
            match=re.search(r"DELTA RU: release=\d+ candidate=\d+ newly_covered=(\d+) lost=(\d+)",check.stdout)
            if not match or (int(match[1]),int(match[2]))!=(len(added),len(lost)):
                raise ValueError("Go/Python coverage disagreement: "+name)
            exact=categories==original
            if protected and not lost and not added and check.returncode!=0:
                raise ValueError("unexpected independent gate failure: "+name)
            row=dict(source=name,ru_lost=len(lost),ru_added=len(added),
                     unique_loss_pct=round(100*len(lost)/total,4),
                     protected_identical=protected,typed_identical=exact,
                     dat_identical=output.read_bytes()==baseline_bytes,
                     lost=lost,added=added)
            return row,digest(output)

        def batch(count, label):
            directory=tmp/label
            directory.mkdir()
            start=time.perf_counter()
            if count==1:
                result=[measure(name,directory/name) for name in NAMES]
            else:
                with ThreadPoolExecutor(max_workers=count) as pool:
                    result=list(pool.map(lambda name:measure(name,directory/name),NAMES))
            elapsed=time.perf_counter()-start
            print(f"ATTRIBUTION_TIMING {mode} {label} workers={count} ablations={len(result)} seconds={elapsed:.3f}",flush=True)
            return result,elapsed

        # Preserve report schema/order; compare all rows and exact DAT digests.
        result,parallel_time=batch(workers,"primary")
        if compare_sequential:
            serial,serial_time=batch(1,"reference")
            if result!=serial:
                raise ValueError("parallel attribution differs from sequential reference")
            print(f"ATTRIBUTION_EQUIVALENT {mode} {len(result)}/{len(NAMES)} report rows and DAT digests; speedup={serial_time/max(parallel_time,1e-9):.3f}",flush=True)
        rows=[row for row,_ in result]
        for row in rows:
            print(f"ATTRIBUTION {mode} {row['source']} lost={row['ru_lost']} added={row['ru_added']} typed_identical={str(row['typed_identical']).lower()} protected={str(row['protected_identical']).lower()}",flush=True)
    return dict(schema=1,mode=mode,baseline_sha256=digest(baseline),ru_rules=total,
                inputs={name:digest(path) for name,path in inputs.items()},
                v2fly_revision=subprocess.check_output(["git","-C","domain-list-community","rev-parse","HEAD"],text=True).strip(),
                manifest_sha256=digest(manifest),local_sha256=digest(local),rows=rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("filter",type=Path)
    p.add_argument("delta",type=Path)
    p.add_argument("baseline",type=Path)
    p.add_argument("mode",choices=["locked","live"])
    p.add_argument("output",type=Path)
    p.add_argument("--workers",type=int,choices=range(1,5),default=2)
    p.add_argument("--compare-sequential",action="store_true")
    a=p.parse_args()
    result=run(a.filter.resolve(),a.delta.resolve(),a.baseline.resolve(),a.mode,
               workers=a.workers,compare_sequential=a.compare_sequential)
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":
    main()
