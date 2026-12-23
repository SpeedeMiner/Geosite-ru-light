"""Bounded GET-only first-party documentation discovery. Never authorizes RU."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from discovery_graph import atomic_text

CAP = 2 * 1024 * 1024


def validate_registry(doc, *, go_binary=None):
    from discovery_cursor_artifact import native
    native("official-intake", "registry", raw=json.dumps(doc).encode(), go_binary=go_binary)
    return doc["sources"]


def validate_official_input(official,base,run,attempt,event,rolling_sha, *, go_binary=None):
    """Bind exact current-run candidates to the checked-in source inventory."""
    from discovery_cursor_artifact import native
    request = dict(registry="data/official-endpoint-sources.json", report=official,
                   source_sha=base, source_run=run, source_attempt=attempt,
                   event=event, rolling_sha256=rolling_sha)
    native("official-intake", "validate", raw=json.dumps(request).encode(), go_binary=go_binary)


def level0_many(hosts,categories,reviews,banned,weekly_holds=(), *, go_binary=None):
    from discovery_cursor_artifact import native
    hosts = list(hosts)
    if not hosts:
        return {}
    request = dict(hosts=hosts, categories=categories, reviews=reviews,
                   banned=sorted(banned), weekly_holds=sorted(weekly_holds))
    result = json.loads(native("official-intake", "level0", raw=json.dumps(request).encode(), go_binary=go_binary))
    return {host:reason or None for host,reason in result.items()}


def level0(host,categories,reviews,banned,weekly_holds=()):
    return level0_many([host],categories,reviews,banned,weekly_holds)[host]


def maintenance_exclusions():
    from augment_weekly_vpn_plan import excluded_names
    from retired_domains import read, PATH
    names=excluded_names()
    if PATH.is_file():
        names=names|{h for h,row in read()["domains"].items() if row["status"]=="retired"}
    return names|{h.encode("idna").decode("ascii") for h in names}


def main():
    from augment_weekly_vpn_plan import read_reviews
    from locked_geosite_inputs import parse_dat
    from locked_geosite_inputs import CATEGORIES
    from weekly_vpn_plan import reviewed_weekly_holds
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rolling",type=Path)
    p.add_argument("cache",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--dat-decoder",type=Path)
    args=p.parse_args()
    from discovery_cursor_artifact import native
    from locked_geosite_inputs import locked_cli
    binary=args.dat_decoder.resolve() if args.dat_decoder else locked_cli()[1]
    registry=json.loads(Path("data/official-endpoint-sources.json").read_text())
    cats=parse_dat(args.rolling,go_binary=binary)
    if set(cats)!=CATEGORIES:
        raise ValueError("unexpected rolling category inventory")
    banned=maintenance_exclusions()
    reviews=read_reviews(Path("data/v11-external-domain-review.tsv"))
    cache={}
    try:
        with args.cache.open("rb") as stream:
            data=stream.read(8*CAP+1)
        if len(data)<=8*CAP:
            cached=json.loads(data,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite cache")))
            if isinstance(cached,dict):
                cache=cached
    except (OSError,ValueError):
        pass
    weekly_holds=reviewed_weekly_holds()
    result=json.loads(native("official-intake", "collect", raw=json.dumps(dict(
        registry=registry, cache=cache, categories=cats, reviews=reviews,
        banned=sorted(banned), weekly_holds=sorted(weekly_holds))).encode(), go_binary=binary))
    report,updated=result["report"],result["cache"]
    report["rolling_sha256"]=sha256(args.rolling.read_bytes()).hexdigest()
    report.update(source_run=os.getenv("GITHUB_RUN_ID"),source_attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
                  source_sha=os.getenv("GITHUB_SHA"),event=os.getenv("GITHUB_EVENT_NAME"))
    args.cache.parent.mkdir(parents=True,exist_ok=True)
    atomic_text(args.cache, json.dumps(updated,sort_keys=True,indent=2)+"\n")
    atomic_text(args.output, json.dumps(report,sort_keys=True,indent=2)+"\n")
    for row in report["sources"]:
        print(row["id"],row["source_health"],row["candidates"],
              "extracted",row.get("extracted",0),"filtered",json.dumps(row["filtered"],sort_keys=True),
              "reason",row.get("reason","none"))
    for row in report["candidates"]:
        print("Official endpoint candidate:",row["rule"],"sources:",",".join(p["source_id"] for p in row["provenance"]))


if __name__=="__main__":
    main()
