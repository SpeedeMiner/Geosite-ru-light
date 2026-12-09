#!/usr/bin/env python3
"""Same-run VPN build toolkit; never includes credentials, VPN configs or evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

FILES=("utls-probe","vpn-inventory","inventory.tsv")
PINS={
    ".vpn-pilot/research":"c84fc559733525194da3f899cc5b10bc8a1bdebf",
    ".vpn-pilot/upstream":"30e797f05ddb8e38ccc2c44938b64846b4fce2fb",
    ".vpn-pilot/geoip-release":"7eef1efcaafbdbe259f3aa4e56a07c38979afbfb",
}
GEOIP=Path(".vpn-pilot/geoip-release")
INPUTS=("geoip_RU.dat","geoip_RU.dat.sha256sum","geoip_RU_company_asn_core_bgp_prefixes.txt")
SHA=re.compile(r"[0-9a-f]{64}")
MAX_FILE=64*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()+b"\n"


def identity(path):
    require(path.is_file() and not path.is_symlink(),"invalid toolkit file: "+str(path))
    size=path.stat().st_size
    require(0<size<=MAX_FILE,"invalid toolkit file size")
    with path.open("rb") as f:
        digest=hashlib.file_digest(f,"sha256").hexdigest()
    require(path.stat().st_size==size,"toolkit file changed while hashing")
    return {"size":size,"sha256":digest}


def revision(path):
    return subprocess.check_output(["git","-C",str(path),"rev-parse","HEAD"],
                                   text=True,timeout=15).strip()


def context(env=None):
    env=os.environ if env is None else env
    result={k:env[k] for k in ("GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_EVENT_NAME")}
    require(re.fullmatch(r"[0-9a-f]{40}",result["GITHUB_SHA"]),"invalid source SHA")
    for k in ("GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT"):
        require(re.fullmatch(r"[1-9][0-9]*",result[k]),"invalid run identity")
    require(result["GITHUB_EVENT_NAME"] in ("pull_request","schedule","workflow_dispatch"),"unexpected event")
    require(revision(".")==result["GITHUB_SHA"],"toolkit checkout mismatch")
    require(all(revision(p)==sha for p,sha in PINS.items()),"pinned checkout mismatch")
    require(platform.system()=="Linux" and platform.machine()=="x86_64","unsupported toolkit platform")
    return dict(result,pins=PINS,platform="linux-amd64",go="1.26.10",
                inputs={name:identity(GEOIP/name) for name in INPUTS})


def create(directory):
    require(directory.is_dir() and not directory.is_symlink(),"invalid toolkit directory")
    require({p.name for p in directory.iterdir()}==set(FILES),"unexpected toolkit contents")
    record=dict(schema=1,context=context(),files={name:identity(directory/name) for name in FILES})
    raw=canonical(record)
    with (directory/"manifest.json").open("xb") as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest()


def verify(directory,expected):
    require(isinstance(expected,str) and SHA.fullmatch(expected),"missing independent toolkit manifest digest")
    require(directory.is_dir() and not directory.is_symlink(),"invalid toolkit directory")
    require({p.name for p in directory.iterdir()}==set(FILES)|{"manifest.json"},"unexpected toolkit contents")
    path=directory/"manifest.json"
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<65536,"invalid toolkit manifest")
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==expected,"toolkit manifest digest mismatch")
    record=json.loads(raw)
    require(canonical(record)==raw and set(record)=={"schema","context","files"}
            and type(record["schema"]) is int and record["schema"]==1,"invalid toolkit schema")
    require(record["context"]==context(),"toolkit run, platform or source mismatch")
    require(record["files"]=={name:identity(directory/name) for name in FILES},"toolkit bytes mismatch")
    # Do not change executable permissions until every input has passed.
    for name in FILES[:2]:
        (directory/name).chmod(0o700)
    print("VPN toolkit verified: same run, attempt, pinned inputs, all three files")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("create","verify"))
    p.add_argument("directory",type=Path)
    a=p.parse_args()
    if a.mode=="create":
        digest=create(a.directory)
        with open(os.environ["GITHUB_OUTPUT"],"a") as out:
            out.write("manifest_sha256="+digest+"\n")
        print("VPN toolkit manifest SHA-256: "+digest)
    else:
        verify(a.directory,os.environ.get("VPN_KIT_SHA256"))


if __name__=="__main__":
    main()
