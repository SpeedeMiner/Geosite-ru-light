#!/usr/bin/env python3
"""Read-only replay of run 48548118254, never emit a production-shaped receipt."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile
import zipfile
from collections import Counter

from weekly_vpn_collect import collect
from weekly_vpn_evidence_contract import omitted_targets, validate_identity
from weekly_vpn_jsonl import lines, encode

ARCHIVES = {
    16408206181: ("plan", "8c1984f5f3e15fb30c4f9098a582589dbe212a672a6d9b2af83b2c0f5cbb991e"),
    16406832187: ("old", "49d3ed2e7d18c6dd2c1028f57b1493eb95992d708cdfed3b924296ae8edb1b0a"),
    16407773000: ("results/weekly-vpn-shard-0", "f8998ad9bdcca01db15c78732a4c0aef67c600b099809719153d2a8085c3df4f"),
    16407102248: ("results/weekly-vpn-shard-1", "cd003673fd4ab5c74f4e1bd1dc27b3207df7200e9c90f2f406ada686b308ca8a"),
    16408331802: ("results/weekly-vpn-shard-2", "99a5cebdf0b73a036e335f0a543d491fa9cbe9fca4dbbab20cdbfb89a8145383"),
    16407126666: ("results/weekly-vpn-shard-3", "5db2adfab55973d90a7a01e3287c9014e819d6ac348d2358d97823400c937ed2"),
}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def unpack(source, destination, digest):
    require(source.stat().st_size <= 2*1024*1024, "archive exceeds limit")
    require(hashlib.sha256(source.read_bytes()).hexdigest()==digest, "archive digest mismatch")
    with zipfile.ZipFile(source) as archive:
        members=archive.infolist()
        require(len(members)<=64 and sum(m.file_size for m in members)<=16*1024*1024, "archive expansion limit")
        seen=set()
        for member in members:
            name=PurePosixPath(member.filename)
            require(not name.is_absolute() and ".." not in name.parts and "\\" not in member.filename
                    and name not in seen and not member.is_dir(), "unexpected archive member")
            seen.add(name)
            target=destination.joinpath(*name.parts)
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as out:
                out.write(archive.read(member))

def replay(archives):
    require(os.environ.get("GITHUB_EVENT_NAME")=="pull_request", "PR replay only")
    with tempfile.TemporaryDirectory(prefix="vpn-jsonl-replay-") as work:
        root=Path(work)
        for aid,(dest,digest) in ARCHIVES.items():
            unpack(archives/f"{aid}.zip",root/dest,digest)
        plan,results=root/"plan",root/"results"
        manifest=json.loads((plan/"manifest.json").read_text())
        require(manifest["source_run"]=="48548118254" and manifest["source_attempt"]=="1"
                and manifest["source_sha"]=="e14e21a8a2d7e5ffde6a2a1b8c291a3069194f07"
                and manifest["event"]=="schedule","wrong incident identity")
        # Historical receipts are not accepted as current production evidence.
        try:
            validate_identity(manifest,os.environ)
        except ValueError:
            pass
        else:
            raise ValueError("historical plan admitted as current")
        old=json.loads((root/"old/weekly-vpn-report.json").read_text())
        require(old["status"]=="error" and old["complete"]==32 and old["targets"]==65,"wrong baseline report")
        record_path=results/"weekly-vpn-shard-0/reports/main/vpnobratno-observations.jsonl"
        original=record_path.read_bytes()
        raw=original.decode("utf-8")
        rows=[json.loads(line) for line in lines(raw)]
        require(len(rows)==34 and raw.count("\u2028")==6 and len(raw.splitlines())==40,"incident framing changed")
        require(rows==[json.loads(line) for line in "".join(encode(r) for r in rows).splitlines()],"lossy encoding")

        # No environment forgery: collect() enforces evidence_contract even
        # in historical mode. No current-run CLI or production report writer.
        report=collect(plan,results,require_current=False)
        omitted=omitted_targets(report)
        require(report["status"]=="warning" and report["errors"]==[] and report["complete"]==49
                and report["utls_complete"]==49 and report["targets"]==65 and len(omitted)==16
                and [s["batch_index"] for s in report["incomplete_shards"]]==[2],"unexpected replay result")
        old_rows={r["host"]:r for r in old["rows"] if r["utls_complete"]}
        new_rows={r["host"]:r for r in report["rows"]}
        require(len(old_rows)==32 and all(new_rows.get(h)==r for h,r in old_rows.items()),
                "previously accepted evidence changed")
        strict=collect(plan,results,strict_all_shards=True)
        require(strict["status"]=="error" and strict["errors"],"one-ASN shard passed strict mode")
        # Tamper only a temporary copy of an originally valid record.
        rows[0]["batch_sha256"]="0"*64
        record_path.write_text("".join(encode(r) for r in rows),encoding="utf-8")
        tampered=collect(plan,results)
        require(tampered["status"]=="error" and tampered["errors"] and tampered["complete"]<=32,
                "tampered batch received credit")
        record_path.write_bytes(original)
        # Summary only: cannot be consumed as quarantine input.
        print("VPN_JSONL_REPLAY "+json.dumps(dict(historical_run="48548118254",
            original_complete=old["complete"],complete=report["complete"],targets=report["targets"],
            omitted=len(omitted),omitted_batches=[2],integrity_errors=len(report["errors"]),
            verdicts=dict(Counter(r["verdict"] for r in report["rows"])),
            unchanged_previous=32,strict_rejected=True,tamper_rejected=True,
            production_authorization=False),sort_keys=True))

if __name__=="__main__":
    replay(Path(sys.argv[1]))
