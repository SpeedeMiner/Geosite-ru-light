#!/usr/bin/env python3
"""Measure mutable jsDelivr cache without touching production."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

REPO = "SpeedeMiner/Geosite-ru-light"
assert os.environ["GITHUB_REPOSITORY"] == REPO
assert os.environ["GITHUB_REF"] == "refs/heads/r10-9-lab/cdn-diagnosis"
run = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
assert re.fullmatch(r"[0-9]+-[0-9]+", run)
branch = "r10-9-lab-cdn-" + run
ref = "refs/heads/" + branch
name = "geosite_RU.dat"
old_bytes = ("R10.9 SYNTHETIC OLD " + run).encode()
new_bytes = ("R10.9 SYNTHETIC NEW " + run).encode()
sha = lambda data: hashlib.sha256(data).hexdigest()
def git(*args, data=None):
    return subprocess.check_output(["git", *args], input=data, timeout=30).decode().strip()
def observe():
    return git("ls-remote", "--refs", "origin", ref).split("\t")[0]
def commit(raw, parent=None):
    blob = git("hash-object", "-w", "--stdin", data=raw)
    tree = git("mktree", data=f"100644 blob {blob}\t{name}\n".encode())
    return git("commit-tree", tree, "-m", "synthetic CDN diagnostic", *([] if parent is None else ["-p", parent]))
def get(url, *, purge=False):
    with tempfile.TemporaryDirectory() as d:
        body, headers = Path(d)/"body", Path(d)/"headers"
        p = subprocess.run(["curl","-sS","--proto","=https","--connect-timeout","6","--max-time","15",
                            "--max-filesize","65536","-D",str(headers),"-o",str(body),
                            "-w","%{http_code}","--",url],capture_output=True,text=True,timeout=20)
        raw=body.read_bytes() if body.exists() else b""
        h={}
        for line in headers.read_text(errors="replace").splitlines() if headers.exists() else []:
            k,sep,v=line.partition(":")
            if sep and k.lower() in {"age","cache-control","x-cache","x-served-by","x-jsd-version","x-jsd-version-type","etag","retry-after","cf-cache-status"}:
                h[k.lower()]=v.strip()
        result={"url":url,"exit":p.returncode,"http":p.stdout,"headers":h,"sha256":sha(raw)}
        if purge:
            result["response"]=raw[:4096].decode("utf-8",errors="replace")
        else:
            result["content"]="new" if raw==new_bytes else "old" if raw==old_bytes else "other"
        print("CDN_DIAG "+json.dumps(result,sort_keys=True),flush=True)
        return result
def main():
    assert not observe()
    old=commit(old_bytes)
    new=commit(new_bytes,old)
    floating=f"https://cdn.jsdelivr.net/gh/{REPO}@{branch}/{name}"
    pinned=f"https://cdn.jsdelivr.net/gh/{REPO}@{new}/{name}"
    raw=f"https://raw.githubusercontent.com/{REPO}/{new}/{name}"
    try:
        git("push","--force-with-lease="+ref+":","origin",old+":"+ref)
        assert observe()==old
        for delay in (0,15,30,60):
            time.sleep(delay)
            if get(floating)["content"]=="old":
                break
        else:
            raise AssertionError("could not warm scratch CDN")
        git("push","--force-with-lease="+ref+":"+old,"origin",new+":"+ref)
        assert observe()==new
        assert get(raw)["content"]=="new"
        assert get(pinned)["content"]=="new"
        get(floating)
        get(f"https://purge.jsdelivr.net/gh/{REPO}@{branch}/{name}",purge=True)
        for delay in (0,15,30,60):
            time.sleep(delay)
            if get(floating)["content"]=="new":
                print("CDN_DIAG_RESULT mutable_converged",flush=True)
                break
        else:
            print("CDN_DIAG_RESULT mutable_still_stale; immutable origin verified",flush=True)
    finally:
        current=observe()
        if current:
            assert current in (old,new)
            git("push","--force-with-lease="+ref+":"+current,"origin",":"+ref)
        assert not observe()
        print("PASS: scratch CDN diagnostic ref removed",flush=True)
if __name__=="__main__":
    main()
