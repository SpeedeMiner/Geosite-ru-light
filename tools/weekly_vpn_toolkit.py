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
import sysconfig

BINARIES=("utls-probe","vpn-inventory","geosite-delta")
FILES=BINARIES+("inventory.tsv",)
WHEEL=re.compile(r"[A-Za-z0-9_.+-]+[.]whl")
REQUIREMENTS=Path("tools/weekly_vpn_requirements.txt")
PSL_SNAPSHOT=Path("tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.manifest")
PSL_LICENSE=Path("tools/geosite-delta/PUBLIC_SUFFIX_LIST_MPL-2.0.txt")
PSL_SHA256="75aca956d1d450e93e268a7eca9c52a5f471fa6b6031cc121b952fcba18ea767"
PSL_LICENSE_SHA256="f30f5c760b3e3a062142a8f012443702a3a5cdd41d0afa6afed50b0cb1803e58"
MAX_WHEELS=64
MAX_WHEEL_BYTES=128*1024*1024
PINS={
    ".vpn-pilot/research":"c84fc559733525194da3f899cc5b10bc8a1bdebf",
    ".vpn-pilot/upstream":"30e797f05ddb8e38ccc2c44938b64846b4fce2fb",
    ".vpn-pilot/geoip-release":"7eef1efcaafbdbe259f3aa4e56a07c38979afbfb",
}
GEOIP=Path(".vpn-pilot/geoip-release")
INPUTS=("geoip_RU.dat","geoip_RU.dat.sha256sum","geoip_RU_company_asn_core_bgp_prefixes.txt",
        "geoip_RU_BY_KZ_asn_bgp_prefixes.txt")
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
    psl_snapshot=identity(PSL_SNAPSHOT)
    psl_license=identity(PSL_LICENSE)
    require(psl_snapshot["sha256"]==PSL_SHA256 and psl_license["sha256"]==PSL_LICENSE_SHA256,
            "pinned PSL snapshot or license digest mismatch")
    return dict(result,pins=PINS,platform="linux-amd64",go="1.26.10",
                inputs={name:identity(GEOIP/name) for name in INPUTS},
                python=dict(implementation=sys.implementation.name,version=list(sys.version_info[:3]),
                            abi=sys.implementation.cache_tag,platform=sysconfig.get_platform()),
                requirements=identity(REQUIREMENTS),
                psl_snapshot=psl_snapshot,
                psl_license=psl_license,
                parking_registry=identity(Path("data/parking-fingerprints.json")),
                parking_matcher=identity(Path("tools/parking_fingerprints.py")),
                parking_lifecycle=identity(Path("tools/parking_lifecycle.py")),
                retirement_registry=identity(Path("data/retired-domains.json")),
                retirement_monitor=identity(Path("tools/parking_monitor.py")),
                retirement_recovery=identity(Path("tools/parking_recovery.py")))


def inventory(directory, *, sealed):
    expected=set(FILES)|{"wheelhouse"}|({"manifest.json"} if sealed else set())
    require({p.name for p in directory.iterdir()}==expected,"unexpected toolkit contents")
    wheels=directory/"wheelhouse"
    require(wheels.is_dir() and not wheels.is_symlink(),"invalid wheelhouse directory")
    paths=sorted(wheels.iterdir())
    require(0<len(paths)<=MAX_WHEELS,"invalid wheel count")
    result={name:identity(directory/name) for name in FILES}
    total=0
    for path in paths:
        require(WHEEL.fullmatch(path.name),"unexpected wheelhouse file")
        item=identity(path)
        total+=item["size"]
        require(total<=MAX_WHEEL_BYTES,"wheelhouse exceeds size limit")
        result["wheelhouse/"+path.name]=item
    return result


def create(directory):
    require(directory.is_dir() and not directory.is_symlink(),"invalid toolkit directory")
    record=dict(schema=2,context=context(),files=inventory(directory,sealed=False))
    raw=canonical(record)
    with (directory/"manifest.json").open("xb") as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest()


def verify(directory,expected):
    require(isinstance(expected,str) and SHA.fullmatch(expected),"missing independent toolkit manifest digest")
    require(directory.is_dir() and not directory.is_symlink(),"invalid toolkit directory")
    path=directory/"manifest.json"
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<65536,"invalid toolkit manifest")
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==expected,"toolkit manifest digest mismatch")
    record=json.loads(raw)
    require(canonical(record)==raw and set(record)=={"schema","context","files"}
            and type(record["schema"]) is int and record["schema"]==2,"invalid toolkit schema")
    require(record["context"]==context(),"toolkit run, platform or source mismatch")
    require(record["files"]==inventory(directory,sealed=True),"toolkit bytes mismatch")
    # Do not change executable permissions until every input has passed.
    for name in BINARIES:
        (directory/name).chmod(0o700)
    print("VPN toolkit verified: same run, attempt, pinned inputs, binaries and Python wheels")


def verify_wheelhouse(directory,expected, *, execute_delta=False):
    """Verify the sealed same-run kit without upstream checkouts.

    Wheelhouse-only consumers remain non-executing. Quarantine explicitly
    admits only the exact native delta after all sealed bytes and context pass.
    """
    require(isinstance(expected,str) and SHA.fullmatch(expected),"missing independent toolkit manifest digest")
    require(directory.is_dir() and not directory.is_symlink(),"invalid toolkit directory")
    path=directory/"manifest.json"
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<65536,"invalid toolkit manifest")
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==expected,"toolkit manifest digest mismatch")
    record=json.loads(raw)
    require(canonical(record)==raw and set(record)=={"schema","context","files"}
            and type(record["schema"]) is int and record["schema"]==2,"invalid toolkit schema")
    ctx=record["context"]
    require(all(ctx[k]==os.environ[k] for k in ("GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_EVENT_NAME"))
            and revision(".")==ctx["GITHUB_SHA"] and ctx["pins"]==PINS,
            "toolkit run or source mismatch")
    snapshot=identity(PSL_SNAPSHOT)
    license_identity=identity(PSL_LICENSE)
    require(snapshot["sha256"]==PSL_SHA256 and license_identity["sha256"]==PSL_LICENSE_SHA256
            and ctx["psl_snapshot"]==snapshot and ctx["psl_license"]==license_identity,
            "toolkit pinned PSL snapshot or license mismatch")
    require(ctx["requirements"]==identity(REQUIREMENTS)
            and ctx["python"]==dict(implementation=sys.implementation.name,version=list(sys.version_info[:3]),
                       abi=sys.implementation.cache_tag,platform=sysconfig.get_platform()),
            "toolkit Python or requirements mismatch")
    require(record["files"]==inventory(directory,sealed=True),"toolkit bytes mismatch")
    if execute_delta:
        require(platform.system()=="Linux" and platform.machine()=="x86_64"
                and ctx["platform"]=="linux-amd64" and ctx["go"]=="1.26.10"
                and ctx["parking_registry"]==identity(Path("data/parking-fingerprints.json"))
                and ctx["parking_matcher"]==identity(Path("tools/parking_fingerprints.py")),
                "toolkit native classifier context mismatch")
        (directory/"geosite-delta").chmod(0o700)
    print("VPN wheelhouse verified; native delta admitted" if execute_delta else
          "VPN wheelhouse verified without executing toolkit binaries")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("create","verify","verify-wheelhouse"))
    p.add_argument("directory",type=Path)
    p.add_argument("--execute-delta", action="store_true")
    a=p.parse_args()
    if a.execute_delta and a.mode!="verify-wheelhouse":
        p.error("--execute-delta requires verify-wheelhouse")
    if a.mode=="create":
        digest=create(a.directory)
        with open(os.environ["GITHUB_OUTPUT"],"a") as out:
            out.write("manifest_sha256="+digest+"\n")
        print("VPN toolkit manifest SHA-256: "+digest)
    elif a.mode=="verify":
        verify(a.directory,os.environ.get("VPN_KIT_SHA256"))
    else:
        verify_wheelhouse(a.directory,os.environ.get("VPN_KIT_SHA256"),execute_delta=a.execute_delta)


if __name__=="__main__":
    main()
