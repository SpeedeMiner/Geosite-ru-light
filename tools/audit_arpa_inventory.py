"""Read-only typed .arpa inventory from verified RU and independent floor."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from build_geosite_srs import parse_dat, fields
from routing_assertions import matches, CATEGORIES

FIELDS={2:"domain_suffix",3:"domain"}


def private_rules(path):
    # Upstream protobuf may contain attributes and regex/plain rules. Only
    # typed exact/suffix rows in PRIVATE are attributable here.
    results={"domain":set(),"domain_suffix":set()}
    found=False
    for _,site in fields(path.read_bytes(),{1:2}):
        rows=list(fields(site,{1:2,2:2}))
        names=[value.decode("ascii").lower() for key,value in rows if key==1]
        if names!=["private"]:
            continue
        if found:
            raise ValueError("duplicate PRIVATE source category")
        found=True
        for key,value in rows:
            if key!=2:
                continue
            typed=list(fields(value,{1:0,2:2,3:2}))
            kind=[v for k,v in typed if k==1]
            host=[v.decode("utf-8").lower() for k,v in typed if k==2]
            if len(kind)==len(host)==1 and kind[0] in FIELDS:
                results[FIELDS[kind[0]]].add(host[0])
    if not found:
        raise ValueError("missing PRIVATE source category")
    return results


def covered(host,kind,rules):
    if kind=="domain":
        return matches(host,rules)
    return any(host==h or host.endswith("."+h) for h in rules.get("domain_suffix",[]))


def inventory(rolling,floor,hydra,yularzhi):
    sources={"hydra|private":hydra,"yularzhi|private":yularzhi}
    rows=[]
    for kind in ("domain","domain_suffix"):
        for host in sorted(rolling.get(kind,[])):
            if host!="arpa" and not host.endswith(".arpa"):
                continue
            rows.append({"rule":("full:" if kind=="domain" else "domain:")+host,
                "floor_exact_typed":host in floor.get(kind,[]),
                "floor_effective_coverage":covered(host,kind,floor),
                "source_exact_typed":[name for name,rules in sources.items() if host in rules[kind]],
                "source_same_name":[name for name,rules in sources.items() if any(host in v for v in rules.values())],
                "source_effective_coverage":[name for name,rules in sources.items() if covered(host,kind,rules)]})
    return {"schema_version":1,"production_authorization":False,"reference_count":96,
            "observed_count":len(rows),"floor_exact_typed":sum(r["floor_exact_typed"] for r in rows),
            "floor_effective_coverage":sum(r["floor_effective_coverage"] for r in rows),
            "rows":rows,"note":"Source membership from this build's upstream inputs, not historical attribution of the published bytes. No deletion proposed."}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("rolling","floor","hydra","yularzhi","output"):
        p.add_argument(arg,type=Path)
    a=p.parse_args()
    ru,floor=parse_dat(a.rolling),parse_dat(a.floor)
    if set(ru)!=CATEGORIES or set(floor)!=CATEGORIES:
        raise ValueError("unexpected DAT category inventory")
    report=inventory(ru["RU"],floor["RU"],private_rules(a.hydra),private_rules(a.yularzhi))
    report["inputs"]={k:sha256(getattr(a,k).read_bytes()).hexdigest() for k in ("rolling","floor","hydra","yularzhi")}
    a.output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("ARPA inventory:",report["observed_count"],"floor:",report["floor_effective_coverage"],
          "floor_exact:",report["floor_exact_typed"])
    for source in ("hydra|private","yularzhi|private"):
        print("ARPA source:",source,"typed:",sum(source in r["source_exact_typed"] for r in report["rows"]),
              "same_name:",sum(source in r["source_same_name"] for r in report["rows"]),
              "effective:",sum(source in r["source_effective_coverage"] for r in report["rows"]))


if __name__=="__main__":
    main()
