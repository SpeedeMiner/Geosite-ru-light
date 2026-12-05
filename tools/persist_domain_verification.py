#!/usr/bin/env python3
"""Persist only state in a bot-owned fast-forward branch, from main schedule."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys
from domain_verification_state import update, validate, report_text, empty, REGISTRATION_DOMAIN_TIMEOUT
from weekly_run import weekly_context, manual_full

REF="refs/heads/automation/domain-verification-state"
STATE="data/domain-verification-state.json"
MESSAGE="chore: record weekly domain verification state"
BOT="41898282+github-actions[bot]@users.noreply.github.com"

def git(*args,env=None,input_text=None,remote=False,missing=False):
    command=["git"]
    if remote:
        command+=["-c","credential.helper=","-c","credential.helper=!gh auth git-credential"]
    result=subprocess.run(command+list(args),env=env,input=input_text,text=True,capture_output=True,timeout=30)
    if missing and result.returncode==2:
        return ""
    if result.returncode:
        raise RuntimeError("git "+args[0]+" failed ("+str(result.returncode)+")")
    return result.stdout.strip()

def remote_sha(ref):
    value=git("ls-remote","--exit-code","--refs","origin",ref,remote=True,missing=True)
    if not value:
        return None
    sha,actual=value.split("\t")
    if actual!=ref or not re.fullmatch("[a-f0-9]{40}",sha):
        raise ValueError("invalid remote ref")
    return sha

def context(report):
    if (not weekly_context() or report.get("event")!=os.environ.get("GITHUB_EVENT_NAME")
            or bool(report.get("full_weekly_run"))!=manual_full()):
        raise ValueError("state writes restricted to trusted main schedule")
    for key,env in (("source_run","GITHUB_RUN_ID"),("source_sha","GITHUB_SHA"),("source_attempt","GITHUB_RUN_ATTEMPT")):
        if str(report.get(key))!=os.environ.get(env):
            raise ValueError("state report provenance mismatch")
    base=os.environ["GITHUB_SHA"]
    if not re.fullmatch("[a-f0-9]{40}",base):
        raise ValueError("invalid main SHA")
    return base

def bounded_check(host):
    # An individual registry cannot hold the state update hostage or access
    # GitHub credentials. The caller still has the overall job deadline.
    env={k:v for k,v in os.environ.items() if k not in ("GH_TOKEN","GITHUB_TOKEN","GH_ENTERPRISE_TOKEN","GITHUB_ENTERPRISE_TOKEN")}
    try:
        result=subprocess.run([sys.executable,str(Path(__file__).with_name("check_domain_registration.py")),host],
                              capture_output=True,text=True,check=True,timeout=REGISTRATION_DOMAIN_TIMEOUT,env=env)
        data=json.loads(result.stdout)
        if not isinstance(data,dict) or data.get("status") not in ("registered","unregistered","inconclusive"):
            raise ValueError("invalid registration report")
        return data
    except (OSError,ValueError,subprocess.SubprocessError):
        return {"status":"inconclusive","reason":"registration_deadline_or_error"}

def load_state(revision, *, existing_branch=False):
    # Distinguish a missing blob from a broken Git read or malformed JSON.
    # A new branch may start from a main without the seed file. Never erase
    # historical state if a previously initialized branch lost its file.
    entry=git("ls-tree",revision,"--",STATE)
    if not entry:
        if existing_branch and git("log","-1","--format=%H",revision,"--",STATE):
            raise ValueError("existing state branch lost historical state")
        return empty()
    if not re.fullmatch(r"100644 blob [0-9a-f]{40}\t"+re.escape(STATE),entry):
        raise ValueError("unexpected state file type")
    return validate(json.loads(git("show",revision+":"+STATE)))

def prepare(report_path,out,summary,receipt):
    report=json.loads(report_path.read_text())
    base=context(report)
    if remote_sha("refs/heads/main")!=base:
        raise ValueError("main advanced during run")
    tip=remote_sha(REF)
    if "state_tip" in report and report["state_tip"]!=tip:
        raise ValueError("state changed after effective VPN planning")
    if tip:
        git("fetch","--no-tags","origin",REF,remote=True)
        if git("rev-parse","FETCH_HEAD")!=tip:
            raise ValueError("state ref changed")
        if git("show","-s","--format=%ae%n%s",tip)!=BOT+"\n"+MESSAGE:
            raise ValueError("state branch has a non-bot commit")
        if git("diff","--name-only",tip+"^",tip)!=STATE:
            raise ValueError("state branch changed other files")
    prior=tip or base
    previous=load_state(prior,existing_branch=bool(tip))
    next_state,changed=update(previous,report,bounded_check)
    data=json.dumps(next_state,indent=2,sort_keys=True)+"\n"
    out.write_text(data)
    summary.write_text(report_text(next_state,changed))
    receipt.write_text(json.dumps(dict(base=base,tip=tip,sha256=hashlib.sha256(data.encode()).hexdigest(),
                                       changed=max(len(changed),int(next_state!=previous)),run=report["source_run"])))
    print(f"Quarantine: {len(changed)} newly recorded cycles; {len(next_state['domains'])} tracked")

def push(report_path,out,receipt):
    report=json.loads(report_path.read_text())
    base=context(report)
    proof=json.loads(receipt.read_text())
    data=out.read_text()
    validate(json.loads(data))
    tip=proof["tip"]
    if (proof["base"]!=base or proof["run"]!=report["source_run"] or
            proof["sha256"]!=hashlib.sha256(data.encode()).hexdigest() or
            remote_sha("refs/heads/main")!=base or remote_sha(REF)!=tip):
        raise ValueError("state changed before push")
    if not proof["changed"]:
        return
    parent=tip or base
    with tempfile.TemporaryDirectory(prefix="geosite-state-index-") as tmp:
        env=dict(os.environ,GIT_INDEX_FILE=str(Path(tmp)/"index"),GIT_AUTHOR_NAME="github-actions[bot]",
                 GIT_AUTHOR_EMAIL=BOT,GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
        git("read-tree",parent,env=env)
        blob=git("hash-object","-w","--stdin",input_text=data,env=env)
        git("update-index","--add","--cacheinfo",f"100644,{blob},{STATE}",env=env)
        tree=git("write-tree",env=env)
        commit=git("commit-tree",tree,"-p",parent,"-m",MESSAGE,env=env)
    if git("diff","--name-only",parent,commit)!=STATE:
        raise ValueError("refusing to change files other than quarantine state")
    if remote_sha("refs/heads/main")!=base or remote_sha(REF)!=tip:
        raise ValueError("ref moved before push")
    git("push","origin",f"{commit}:{REF}",remote=True)
    if remote_sha(REF)!=commit:
        raise ValueError("state push not visible")
    print("Persisted quarantine commit "+commit)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=["prepare","push"])
    p.add_argument("report",type=Path)
    p.add_argument("state",type=Path)
    p.add_argument("receipt",type=Path)
    p.add_argument("--summary",type=Path)
    a=p.parse_args()
    if a.mode=="prepare":
        if not a.summary: p.error("prepare requires --summary")
        prepare(a.report,a.state,a.summary,a.receipt)
    else:
        push(a.report,a.state,a.receipt)
