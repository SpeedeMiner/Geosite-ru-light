#!/usr/bin/env python3
"""Measure individual source ablations against the actual production builder.

Never modifies inputs or authorizes production removal. Hydra omission affects
only its positive RU inputs, not its sixteen protected output categories.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

DAT_NAMES=("runetfreedom","hydra","grimbird","mvrvntn","yularzhi","kirill","digne")
TEXT_NAMES=("davoyan","w1zardz","kyoresuas")
NAMES=DAT_NAMES+TEXT_NAMES+("v2fly","local")


def run(filter_bin,delta_bin,baseline,mode,*,workers=2,compare_sequential=False,reuse=True,report=None):
    if type(workers) is not int or not 1 <= workers <= 4:
        raise ValueError('attribution workers must be in 1..4')
    with tempfile.TemporaryDirectory(prefix="geosite-attribution-result-") as tmp:
        output=Path(tmp)/"result.json"
        args=[str(delta_bin.resolve()),"attribution","audit",str(filter_bin.resolve()),
              str(delta_bin.resolve()),str(baseline.resolve()),mode,str(output),"--workers",str(workers)]
        if compare_sequential:
            args.append("--compare-sequential")
        if not reuse:
            args.append("--no-reuse")
        proc=subprocess.run(args,text=True,stderr=subprocess.PIPE)
        if proc.returncode:
            raise ValueError(proc.stderr.strip())
        raw=output.read_bytes()
        result=json.loads(raw)
        if report is not None:
            report.write_bytes(raw)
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
    run(a.filter.resolve(),a.delta.resolve(),a.baseline.resolve(),a.mode,
        workers=a.workers,compare_sequential=a.compare_sequential,reuse=not a.no_reuse,report=a.output)

if __name__=="__main__":
    main()
