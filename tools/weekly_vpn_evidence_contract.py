"""Versioned evidence binding for current VPN plans (not a signature).

The legacy collector remains available for historical fixtures. Production
must require the current contract and verify the actual CI run identity.
"""
import hashlib
import json
import os
import re
from ipaddress import ip_address
from pathlib import Path
from datetime import datetime

VERSION = 2
IDENTITY = (("source_run", "GITHUB_RUN_ID"), ("source_sha", "GITHUB_SHA"),
            ("source_attempt", "GITHUB_RUN_ATTEMPT"), ("event", "GITHUB_EVENT_NAME"))
FIELDS = ("cohort", "type", "rule", "host", "url", "markers", "source")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_identity(manifest, env=None):
    if manifest.get("evidence_contract") != VERSION or type(manifest.get("evidence_contract")) is not int:
        raise ValueError("current VPN evidence contract required")
    for key, pattern in (("source_run", r"[1-9][0-9]*"),
                         ("source_attempt", r"[1-9][0-9]*"),
                         ("source_sha", r"[0-9a-f]{40}")):
        if not isinstance(manifest.get(key), str) or not re.fullmatch(pattern, manifest[key]):
            raise ValueError("invalid plan provenance: " + key)
    if manifest.get("event") not in ("schedule", "workflow_dispatch", "pull_request"):
        raise ValueError("invalid VPN plan event")
    if env is not None and any(manifest.get(key) != env.get(var) for key, var in IDENTITY):
        raise ValueError("plan does not belong to current CI run/attempt/event")
    if manifest.get("canary_required") is not True or manifest.get("tls_trust_store_required") is not True:
        raise ValueError("current plan must require canary and TLS trust evidence")


def binding(plan, batch_index):
    return {"evidence_contract": VERSION, "batch_index": batch_index,
            "plan_sha256": sha256(plan / "manifest.json"),
            "batch_sha256": sha256(plan / f"batch-{batch_index:03d}.tsv")}


def producer_binding(batch_path, env=None):
    batch_path = Path(batch_path)
    match = re.fullmatch(r"batch-([0-9]{3})\.tsv", batch_path.name)
    if not match:
        raise ValueError("invalid VPN batch filename")
    plan = batch_path.parent
    manifest = json.loads((plan / "manifest.json").read_text())
    validate_identity(manifest, os.environ if env is None else env)
    index = int(match[1])
    if not 0 <= index < manifest["batch_count"]:
        raise ValueError("batch outside effective plan")
    return binding(plan, index)


def validate_record(record, target, expected_binding):
    if any(type(record.get(k)) is not type(v) or record.get(k) != v
           for k, v in expected_binding.items()):
        raise ValueError("VPN evidence plan/batch binding mismatch")
    if record.get("engine") != "utls-chrome" or record.get("rule") != target["rule"]:
        raise ValueError("unexpected evidence engine or exact rule")
    asn = record.get("vpn_asn")
    if type(asn) is not int or not 0 < asn <= 4294967295:
        raise ValueError("invalid canonical ASN")
    address = ip_address(record["vpn_exit_ip"])
    if address.version != 4 or not address.is_global or address.is_multicast or str(address) != record["vpn_exit_ip"]:
        raise ValueError("invalid canonical public IPv4 exit")
    if type(record.get("verified_by_sources")) is not int or record["verified_by_sources"] < 2:
        raise ValueError("invalid exit verification count")
    stamp = record.get("observed_at")
    if not isinstance(stamp, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp):
        raise ValueError("invalid observation timestamp")
    datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return asn, str(address)


def omitted_targets(report):
    """Validate partial report accounting; legacy full reports remain readable.

    The collector's independently passed SHA binds this partition to the
    effective plan. Omitted targets contain membership only, never verdicts.
    """
    shards=report.get("incomplete_shards", [])
    if not isinstance(shards,list):
        raise ValueError("invalid incomplete shards")
    if not shards:
        return []
    from weekly_vpn_plan import BATCH_SIZE, valid_host, compacted
    count=report.get("batch_count")
    total=report.get("targets")
    rows=report.get("rows")
    if (type(report.get("evidence_contract")) is not int or report["evidence_contract"]!=VERSION
            or not re.fullmatch(r"[0-9a-f]{64}",str(report.get("plan_sha256","")))
            or report.get("status")!="warning" or report.get("errors")!=[] or report.get("skipped")!=[]
            or type(total) is not int or total<=0 or type(count) is not int
            or count!=(total+BATCH_SIZE-1)//BATCH_SIZE or not 0<len(shards)<count
            or not isinstance(rows,list) or not rows):
        raise ValueError("invalid partial VPN report")
    indices=set()
    missing=[]
    for shard in shards:
        if (not isinstance(shard,dict) or set(shard)!={"batch_index","targets"}
                or type(shard["batch_index"]) is not int or not 0<=shard["batch_index"]<count
                or shard["batch_index"] in indices or not isinstance(shard["targets"],list)
                or not 1<=len(shard["targets"])<=BATCH_SIZE):
            raise ValueError("invalid omitted shard partition")
        indices.add(shard["batch_index"])
        for row in shard["targets"]:
            if (not isinstance(row,dict) or set(row)!={"host","cohort","type"}
                    or not isinstance(row["host"],str) or not valid_host(row["host"])
                    or compacted(row["host"]) or not isinstance(row["cohort"],str) or row["type"] not in ("full","domain")):
                raise ValueError("invalid omitted target")
            missing.append(row)
    names=[r["host"] for r in rows+missing]
    if (len(names)!=total or len(set(names))!=total
            or report.get("complete")!=len(rows) or report.get("utls_complete")!=len(rows)):
        raise ValueError("invalid partial VPN target accounting")
    return missing
