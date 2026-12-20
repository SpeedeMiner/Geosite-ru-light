"""Deterministic final-plan partition; never alters target membership."""
import csv
from pathlib import Path

from weekly_vpn_plan import BATCH_SIZE

POLICY="balanced-contiguous-v1"
FIELDS=("cohort","type","rule","host","url","markers","source")


def balanced_batches(targets, count=None):
    if not isinstance(targets,list):
        raise ValueError("invalid VPN targets")
    old_count=(len(targets)+BATCH_SIZE-1)//BATCH_SIZE
    new_count=max(old_count,min(6,len(targets)))
    if count is None:
        count=old_count
    if type(count) is not int or count not in (old_count,new_count):
        raise ValueError("invalid VPN batch count")
    if count>256:
        raise ValueError("VPN matrix exceeds limit")
    if not count:
        return []
    hosts=[r["host"] for r in targets]
    if len(hosts)!=len(set(hosts)):
        raise ValueError("duplicate VPN target")
    size,extra=divmod(len(targets),count)
    result=[]
    start=0
    for index in range(count):
        end=start+size+(index<extra)
        result.append(targets[start:end])
        start=end
    return result


def planned_batches(manifest):
    """Legacy manifests stay readable; unknown policies fail closed."""
    targets=manifest["targets"]
    policy=manifest.get("batch_policy")
    if policy==POLICY:
        result=balanced_batches(targets,manifest["batch_count"])
    elif policy is None:
        result=[targets[i:i+BATCH_SIZE] for i in range(0,len(targets),BATCH_SIZE)]
    else:
        raise ValueError("unknown VPN batch policy")
    if type(manifest["batch_count"]) is not int or manifest["batch_count"]!=len(result) or len(result)>256:
        raise ValueError("invalid VPN batch count")
    return result


def verify_batch(path, rows):
    with Path(path).open(newline="") as stream:
        reader=csv.DictReader(stream,delimiter="\t")
        actual=list(reader)
        if tuple(reader.fieldnames or ())!=FIELDS or actual!=[
            {k:r[k] for k in FIELDS} for r in rows
        ]:
            raise ValueError("batch TSV differs from effective manifest")
    return actual


if __name__=="__main__":
    import argparse
    import json
    import re
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("batch",type=Path)
    a=p.parse_args()
    match=re.fullmatch(r"batch-([0-9]{3})\.tsv",a.batch.name)
    if not match:
        raise ValueError("invalid batch filename")
    manifest=json.loads((a.batch.parent/"manifest.json").read_text())
    batches=planned_batches(manifest)
    index=int(match[1])
    if manifest.get("batch_policy")!=POLICY or not 0<=index<len(batches):
        raise ValueError("invalid effective partition")
    verify_batch(a.batch,batches[index])
    print(f"VPN batch {index}: verified {len(batches[index])} exact targets")
