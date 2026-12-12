"""Read-only source lock proposal; never writes the reviewed lock or publishes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import quote

from locked_geosite_inputs import read_lock, verify_tree, require, MAX_SIZE, SnapshotMissing
from fetch_geosite_sources import digest
from geosite_input_archive import data_digest, restore_store

RAW_REFS={
    "runetfreedom":"release","grimbird":"main","mvrvntn":"release",
    "davoyan":"main","w1zardz":"master","kyoresuas":"release",
}
RELEASES={"hydra","yularzhi","kirill"}
MAX_TOTAL=256*1024*1024
SHA=re.compile(r"[0-9a-f]{40}")
HASH=re.compile(r"[0-9a-f]{64}")
SAFE=re.compile(r"[A-Za-z0-9_.-]+")


def api(endpoint):
    raw=subprocess.check_output(["gh","api","--method","GET",endpoint],timeout=30)
    require(len(raw)<=4*1024*1024,"oversized GitHub metadata")
    return json.loads(raw)


def download(url,dest,limit):
    subprocess.run(["curl","-fsSL","--proto","=https","--proto-redir","=https",
                    "--connect-timeout","10","--max-time","60","--max-filesize",str(limit),
                    "-o",str(dest),"--",url],check=True,timeout=70)
    require(dest.is_file() and 0<dest.stat().st_size<=limit,"invalid downloaded size")


def commit(repo,ref,request=api):
    obj=request(f"repos/{repo}/commits/{quote(ref,safe='')}")
    sha=obj["sha"]
    require(isinstance(sha,str) and SHA.fullmatch(sha),"invalid source commit")
    return sha


def resolve_release(repo,filename,request=api):
    obj=request(f"repos/{repo}/releases/latest")
    tag=obj["tag_name"]
    require(isinstance(tag,str) and SAFE.fullmatch(tag) and tag not in {".","..","latest"}
            and obj["draft"] is False and obj["prerelease"] is False,"invalid release tag")
    assets=[a for a in obj["assets"] if a["name"]==filename]
    require(len(assets)==1,"missing or duplicate release asset")
    asset=assets[0]
    sha=asset["digest"]
    url=f"https://github.com/{repo}/releases/download/{tag}/{filename}"
    require(type(asset["id"]) is int and asset["id"]>0 and
            type(asset["size"]) is int and 0<asset["size"]<=MAX_SIZE and
            isinstance(sha,str) and sha.startswith("sha256:") and HASH.fullmatch(sha[7:]) and
            asset["state"]=="uploaded" and asset["browser_download_url"].lower()==url.lower(),
            "unverifiable release asset")
    return dict(revision=commit(repo,tag,request),url=url,sha256=sha[7:],size=asset["size"],
                asset=dict(id=asset["id"],digest=sha,size=asset["size"],tag=tag))


def propose_row(old,work,request=api,fetch=download):
    row=deepcopy(old)
    name,repo=old["name"],old["repository"]
    dest=work/old["output"]
    if name in RAW_REFS:
        require(old["asset"] is None,"raw source kind changed")
        prefix=f"https://raw.githubusercontent.com/{repo}/{old['revision']}/"
        require(old["url"].startswith(prefix),"unexpected old raw source URL")
        tail=old["url"].removeprefix(prefix)
        revision=commit(repo,RAW_REFS[name],request)
        url=f"https://raw.githubusercontent.com/{repo}/{revision}/{tail}"
        fetch(url,dest,MAX_SIZE)
        checksum=digest(dest)
        if name=="runetfreedom":
            sidecar=work/"runetfreedom.sha256"
            fetch(url+".sha256sum",sidecar,4096)
            fields=sidecar.read_text(encoding="ascii").split()
            require(fields and HASH.fullmatch(fields[0]) and fields[0]==checksum,
                    "pinned runetfreedom checksum mismatch")
        row.update(revision=revision,url=url,size=dest.stat().st_size,sha256=checksum)
    else:
        require(name in RELEASES and old["asset"] is not None,"unknown source kind")
        filename=old["url"].rsplit("/",1)[1]
        candidate=resolve_release(repo,filename,request)
        fetch(candidate["url"],dest,candidate["size"])
        require(dest.stat().st_size==candidate["size"] and digest(dest)==candidate["sha256"],
                "release bytes do not match asset metadata")
        require(resolve_release(repo,filename,request)==candidate,
                "release metadata moved during observation")
        row.update(candidate)
    require(0<row["size"]<=MAX_SIZE and HASH.fullmatch(row["sha256"]),
            "invalid proposed source identity")
    return row


def propose(lock,work,tree,request=api,fetch=download):
    names={r["name"] for r in lock["sources"]}
    require(names==set(RAW_REFS)|RELEASES and len(lock["sources"])==len(names),
            "source registry differs from reviewed lock")
    # The caller supplies an isolated v2fly checkout. Validate its exact
    # tracked bytes and record the actual commit, never a floating ref.
    revision=subprocess.check_output(["git","-C",str(tree),"rev-parse","HEAD"],
                                     text=True,timeout=30).strip()
    require(SHA.fullmatch(revision),"invalid v2fly revision")
    new=deepcopy(lock)
    new["domain_list_community"].update(revision=revision)
    verify_tree(new,tree)
    require(not subprocess.check_output(["git","-C",str(tree),"status","--porcelain",
                    "--untracked-files=all","--ignored","--","LICENSE","data"],
                    text=True,timeout=30).strip(),"dirty v2fly source")
    new["domain_list_community"]["archive_tree_sha256"]=data_digest(tree)
    with ThreadPoolExecutor(max_workers=3) as pool:
        new["sources"]=list(pool.map(lambda row:propose_row(row,work,request,fetch),lock["sources"]))
    require(sum(r["size"] for r in new["sources"])<=MAX_TOTAL,"proposal payload limit exceeded")
    verify_tree(new,tree)
    require(data_digest(tree)==new["domain_list_community"]["archive_tree_sha256"],
            "v2fly data changed during observation")
    return new


def report(old,new,old_sha,new_sha):
    changes=[]
    for a,b in zip(old["sources"],new["sources"]):
        require((a["name"],a["repository"],a["output"])==(b["name"],b["repository"],b["output"]),
                "unexpected source identity change")
        changes.append(dict(name=a["name"],changed=a!=b,bytes_changed=a["sha256"]!=b["sha256"],
                            old_revision=a["revision"],new_revision=b["revision"],
                            old_sha256=a["sha256"],new_sha256=b["sha256"],
                            old_size=a["size"],new_size=b["size"]))
    return dict(schema_version=1,observed_at=datetime.now(timezone.utc).isoformat(),
                reviewed_lock_sha256=old_sha,proposed_lock_sha256=new_sha,
                v2fly_before=old["domain_list_community"],v2fly_after=new["domain_list_community"],
                sources=changes,authorization=False,semantic_gate_verified=False,
                offline_recovery_verified=False,durable_snapshot_verified=False,
                baseline_change_requires_review=True,
                rolling_publication_gate_effect="none")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lock",type=Path,default=Path("data/geosite-inputs.lock.json"))
    p.add_argument("--tree",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    require(not a.output.exists(),"proposal output must not exist")
    old_sha=digest(a.lock)
    old=read_lock(a.lock)
    with tempfile.TemporaryDirectory(prefix="geosite-lock-proposal-") as tmp:
        work=Path(tmp)
        new=propose(old,work,a.tree)
        candidate=work/"proposed-lock.json"
        candidate.write_text(json.dumps(new,indent=2)+"\n")
        require(read_lock(candidate)==new,"proposed lock did not validate")
        require(digest(a.lock)==old_sha,"reviewed lock changed during observation")
        a.output.mkdir()
        (a.output/"proposed-lock.json").write_bytes(candidate.read_bytes())
        observation = report(old,new,old_sha,digest(candidate))
        store = os.getenv("GEOSITE_DURABLE_INPUT_DIR")
        if store or os.getenv("GEOSITE_RELEASE_CAS") == "true":
            try:
                if store:
                    restore_store(Path(store), work/"durable-readback", candidate)
                else:
                    from github_release_cas import restore_release
                    restore_release(work/"durable-readback", candidate)
            except SnapshotMissing:
                pass
            else:
                observation["durable_snapshot_verified"] = True
        (a.output/"proposal-report.json").write_text(json.dumps(
            observation,indent=2,sort_keys=True)+"\n")
    print("SOURCE_LOCK_PROPOSAL baseline_only=true rolling_gate_effect=none authorization=false")


if __name__=="__main__":
    main()
