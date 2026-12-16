#!/usr/bin/env python3
"""Measure individual source ablations against the actual production builder.

Never modifies inputs or authorizes production removal. Hydra omission affects
only its positive RU inputs, not its sixteen protected output categories.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from fetch_geosite_sources import sources
from locked_geosite_inputs import reviewed_tree_revision

DAT_NAMES=("runetfreedom","hydra","grimbird","mvrvntn","yularzhi","kirill","digne")
TEXT_NAMES=("davoyan","w1zardz","kyoresuas")
NAMES=DAT_NAMES+TEXT_NAMES+("v2fly","local")


def run(filter_bin,delta_bin,baseline,mode,*,workers=2,compare_sequential=False,reuse=True):
    if type(workers) is not int or not 1 <= workers <= 4:
        raise ValueError('attribution workers must be in 1..4')
    config=dict(Filter=str(filter_bin.resolve()), Delta=str(delta_bin.resolve()),
                Baseline=str(baseline.resolve()), Mode=mode, Workers=workers,
                CompareSequential=compare_sequential, Reuse=reuse,
                Inputs={s.name:str(s.output.resolve()) for s in sources()},
                V2fly=str(Path("v2fly-corporate-extra-domains.txt").resolve()))
    for field,key in (("Manifest","CATEGORY_FILE"),("Hydra","HYDRA_APPEND_FILE"),
                      ("Local","LOCAL_RU_INPUT_FILE"),("Block","LOCAL_BLOCK_INPUT_FILE"),
                      ("Approved","RU_APPROVED_MANIFEST")):
        config[field]=str(Path(os.environ[key]).resolve())
    with tempfile.TemporaryDirectory(prefix="geosite-attribution-result-") as tmp:
        output=Path(tmp)/"result.json"
        proc=subprocess.run([str(delta_bin),"attribution","batch",str(output)],
                            input=json.dumps(config),text=True,stderr=subprocess.PIPE)
        if proc.returncode:
            raise ValueError(proc.stderr.strip())
        result=json.loads(output.read_text())
    # Keep the legacy JSON representation and rounding exactly until all report
    # consumers migrate. Revision still uses the shared reviewed-tree adapter.
    result["v2fly_revision"]=reviewed_tree_revision(mode)
    for row in result["rows"]:
        row["unique_loss_pct"]=round(100*row["ru_lost"]/result["ru_rules"],4)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("filter",type=Path)
    p.add_argument("delta",type=Path)
    p.add_argument("baseline",type=Path)
    p.add_argument("mode",choices=["locked","live"])
    p.add_argument("output",type=Path)
    p.add_argument("--workers",type=int,choices=range(1,5),default=2)
    p.add_argument("--compare-sequential",action="store_true")
    p.add_argument("--no-reuse",action="store_true")
    a=p.parse_args()
    result=run(a.filter.resolve(),a.delta.resolve(),a.baseline.resolve(),a.mode,
               workers=a.workers,compare_sequential=a.compare_sequential,reuse=not a.no_reuse)
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":
    main()
