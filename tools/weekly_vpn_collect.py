#!/usr/bin/env python3
"""Validate per-host VPN evidence. Never authorize routing changes."""
import argparse
import csv
import json
import hashlib
from weekly_vpn_evidence_contract import (VERSION, FIELDS, read_collector_plan,
                                          validate_records, collector_omitted_targets)
from weekly_vpn_partition import planned_batches
from weekly_vpn_exit_receipt import read_receipt
from ipaddress import ip_address
from weekly_vpn_classify import classify, valid_tls_trust, reason_code
from pathlib import Path
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_lifecycle'); observation = _w4_m.observation
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('maintenance_closure'); closure_observation = _w4_m.observation
from weekly_vpn_jsonl import lines as jsonl_lines

def aggregate_rows(evidence, expected, omitted, core, core_ips, strict, event):
    """Aggregate validated observations in bounded native batches."""
    from locked_geosite_inputs import native
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_fingerprints'); REGISTRY_PATH = _w4_m.REGISTRY_PATH
    from collections import Counter
    rows, protocols, stores = [], Counter(), Counter()
    header = json.dumps(dict(core=core, core_ips=sorted(core_ips), strict=strict, event=event),
                        ensure_ascii=True, allow_nan=False).encode()
    prefix = header[:-1] + b', "rows":['
    pending, size = [], len(prefix) + 2

    def flush():
        nonlocal pending, size
        if not pending:
            return
        result = json.loads(native("vpn-evidence", "collect", REGISTRY_PATH,
                                   raw=prefix + b','.join(pending) + b']}'))
        rows.extend(result["rows"])
        protocols.update(result["protocols"])
        stores.update(result["stores"])
        pending, size = [], len(prefix) + 2

    for host, by_asn in sorted(evidence.items()):
        if host in omitted:
            continue
        records = [dict(asn=a, record=r, sha256=hashlib.sha256(
                   json.dumps(r, sort_keys=True).encode()).hexdigest()) for a, r in by_asn.items()]
        item = json.dumps(dict(target=expected[host], records=records), ensure_ascii=True,
                          allow_nan=False, separators=(',', ':')).encode()
        if pending and (len(pending) == 32 or size + len(item) + 1 > 16 * 1024 * 1024):
            flush()
        if size + len(item) + 1 > 16 * 1024 * 1024:
            raise ValueError("collector row exceeds native input limit")
        pending.append(item)
        size += len(item) + 1
    flush()
    # Parking and closure evidence remain independently bound to the strict
    # plan and scheduled event. They never grant routing authority here.
    for row in rows:
        host = row["host"]
        if not strict or not row["utls_complete"]:
            continue
        verdicts = set(row["asn_verdicts"].values())
        for asn, proof in row["cycle_evidence"].items():
            obs = evidence[host][asn]["evidence"]
            if not row["contradictory"] and verdicts == {"PARKED"}:
                parking = observation(obs)
                if parking is not None:
                    proof["parking"] = parking
            if (event == "schedule" and not row["contradictory"] and verdicts == {"UNKNOWN"}
                    and expected[host].get("published_rule") is True):
                closure = closure_observation(obs)
                if closure is not None:
                    proof["service_closed"] = closure
    return rows, protocols, stores

def collect(plan, results, *, require_current=False, strict_all_shards=False):
    manifest_raw = (plan / "manifest.json").read_bytes()
    manifest = json.loads(manifest_raw)
    strict = require_current or "evidence_contract" in manifest
    verified_plan = read_collector_plan(plan, require_current=require_current) if strict else None
    if strict and verified_plan["plan_sha256"] != hashlib.sha256(manifest_raw).hexdigest():
        raise ValueError("effective manifest changed during verification")
    expected = {r["host"]: r for r in manifest["targets"]}
    if len(expected) != len(manifest["targets"]):
        raise ValueError("duplicate target")
    evidence = {host: {} for host in expected}
    errors, partition = [], set()
    incomplete_shards = []
    omitted = set()
    redirect_rules=verified_plan["redirect_rules"] if strict else {}
    if not strict and manifest.get("redirect_rules_sha256"):
        raw=(plan/"redirect-rules.txt").read_bytes()
        if hashlib.sha256(raw).hexdigest()!=manifest["redirect_rules_sha256"]:
            raise ValueError("redirect rule snapshot digest mismatch")
        redirect_rules={"domain":[],"domain_suffix":[]}
        for line in raw.decode().splitlines():
            kind,host=line.split(":",1)
            if kind not in {"full","domain"} or not host:raise ValueError("invalid redirect snapshot")
            redirect_rules["domain" if kind=="full" else "domain_suffix"].append(host)
    flat_batch = None
    if strict and results.exists():
        allowed = {f"weekly-vpn-shard-{i}" for i in range(manifest["batch_count"])}
        entries = list(results.iterdir())
        if any(p.name not in allowed or not p.is_dir() for p in entries):
            # download-artifact v7 flattens a pattern match when only one
            # artifact exists, even with merge-multiple disabled. Attribute it
            # only using agreeing, content-addressed receipt batch identities;
            # the ordinary plan and record checks below still verify them.
            if entries and all(p.name in {"reports", "metrics"} and p.is_dir() and not p.is_symlink() for p in entries):
                try:
                    paths = list(results.rglob("vpn-exit-*.json"))
                    indices = {read_receipt(p)[1]["batch_index"] for p in paths}
                    if not paths or len(indices) != 1:
                        raise ValueError("ambiguous flattened shard")
                    index = next(iter(indices))
                    if type(index) is not int or not 0 <= index < manifest["batch_count"]:
                        raise ValueError("invalid flattened shard index")
                    flat_batch = index
                except (OSError, ValueError, TypeError, KeyError, AttributeError):
                    errors.append("unexpected VPN shard artifact")
            else:
                errors.append("unexpected VPN shard artifact")
    batches=planned_batches(manifest) if not strict and "batch_policy" in manifest else None
    for i in range(manifest["batch_count"]):
        if strict:
            checked_batch = verified_plan["batches"][i]
            batch_rows = checked_batch["rows"]
            batch_binding = checked_batch["binding"]
        else:
            with (plan / f"batch-{i:03d}.tsv").open(newline="") as f:
                reader = csv.DictReader(f, delimiter="\t")
                batch_rows = list(reader)
                if batches is not None and (tuple(reader.fieldnames or ()) != FIELDS or batch_rows != [
                        {key: row[key] for key in FIELDS} for row in batches[i]]):
                    raise ValueError("batch TSV differs from effective manifest")
            batch_binding = None
        names = [r["host"] for r in batch_rows]
        candidates = []
        error_start = len(errors)
        batch = set(names)
        if len(names) != len(batch) or partition & batch:
            raise ValueError("overlapping batches")
        partition |= batch
        shard = results if i == flat_batch else results / f"weekly-vpn-shard-{i}"
        files = list(shard.rglob("vpnobratno-observations.jsonl"))
        receipts = {}
        if strict:
            receipt_paths = list(shard.rglob("vpn-exit-*.json"))
            # A missing shard or a single fully validated exit is a transport
            # availability failure, not a host verdict. Any supplied evidence
            # must still pass every integrity check.
            if len(receipt_paths) > 2 or (strict_all_shards and len(receipt_paths) != 2):
                errors.append(f"batch {i}: expected exactly two exit receipt files")
            else:
                for receipt_path in receipt_paths:
                    try:
                        digest, receipt = read_receipt(receipt_path)
                        if digest in receipts:
                            raise ValueError("duplicate exit receipt")
                        receipts[digest] = receipt
                    except (OSError, ValueError, TypeError, AttributeError) as e:
                        errors.append(f"batch {i}: {e}")
        if (strict and not strict_all_shards and not receipts and len(errors)==error_start
                and (not files or (len(files)==1 and files[0].is_file()
                                   and not files[0].is_symlink() and files[0].stat().st_size==0))):
            incomplete_shards.append(dict(batch_index=i, targets=[
                dict(host=h, cohort=expected[h]["cohort"], type=expected[h]["type"]) for h in sorted(batch)]))
            omitted.update(batch)
            continue
        if not files:
            errors.append(f"batch {i}: missing observations")
        elif strict and len(files) != 1:
            errors.append(f"batch {i}: multiple observation files")
        for path in files:
            if path.is_symlink() or not path.is_file():
                errors.append(f"batch {i}: invalid observation file")
                continue
            parsed = []
            for line in jsonl_lines(path.read_bytes().decode('utf-8')):
                try:
                    parsed.append((json.loads(line), None))
                except ValueError as exc:
                    parsed.append((None, exc))
            envelope_errors = (validate_records([r for r, _ in parsed], batch_rows, batch_binding, manifest, receipts)
                               if strict and parsed else [None] * len(parsed))
            for (r, parse_error), envelope_error in zip(parsed, envelope_errors):
                try:
                    if parse_error is not None:
                        raise parse_error
                    if strict:
                        if envelope_error:
                            raise ValueError(envelope_error)
                        host, exit_asn, address = r["host"], r["vpn_asn"], r["vpn_exit_ip"]
                        asn = str(exit_asn)
                    else:
                        host, asn = r["host"], str(r["vpn_asn"])
                        if (host not in batch or host not in expected or not asn.isdecimal() or int(asn) <= 0
                            or r.get("vpn_country") != "RU" or r.get("asn_conflict") is not False
                            or r.get("verified_by_sources", 0) < 2 or not r.get("vpn_exit_ip")
                            or any(r.get(k) != manifest.get(k) for k in ("source_run","source_sha","source_attempt"))
                            or r.get("url") != expected[host]["url"] or r.get("type") != expected[host]["type"]):
                            raise ValueError("unverified/off-plan observation")
                    if r.get("engine") == "utls-chrome":
                        if manifest.get("canary_required") and not strict:
                            from weekly_vpn_canary import valid_receipt
                            if not valid_receipt(r.get("canary")):
                                raise ValueError("VPN_EXIT_DEGRADED or missing canary proof")
                        obs = r.get("evidence")
                        if manifest.get("tls_trust_store_required"):
                            if not isinstance(obs,dict) or not all(isinstance(h,dict) and valid_tls_trust(h,required=True) for h in obs.get("hops",[])):
                                raise ValueError("missing or invalid TLS trust store")
                            final=(obs.get("hops") or [{}])[-1]
                            if r.get("tls_trust_store")!=final.get("tls_trust_store"):
                                raise ValueError("TLS trust store receipt mismatch")
                        if (not isinstance(obs,dict) or obs.get("host") != host or
                                classify(obs)[0] != r.get("verdict") or
                                r.get("observed_at") != obs.get("observed_at") or
                                not ip_address(r["vpn_exit_ip"]).is_global or
                                ip_address(r["vpn_exit_ip"]).is_multicast):
                            raise ValueError("invalid uTLS evidence")
                    if r.get("engine")=="utls-chrome" and obs.get("redirect_verified"):
                        from urllib.parse import urlsplit
                        from locked_geosite_inputs import matches
                        target=urlsplit(obs.get("final_url","")).hostname
                        if not target or not matches(target,redirect_rules):
                            raise ValueError("unapproved final redirect target")
                    if strict:
                        last = (obs.get("hops") or [{}])[-1]
                        verdict, reason = classify(obs)
                        if (r.get("reason") != reason or ("reason_code" in r and r["reason_code"]!=reason_code(obs)) or r.get("http") != last.get("http")
                                or r.get("tls_verify_result") != (0 if last.get("tls_verified") is True else None)
                                or r.get("state") != ("available" if verdict == "ALIVE_RU" else verdict)):
                            raise ValueError("derived evidence fields mismatch")
                    candidates.append((host, asn, r))
                except (KeyError, ValueError, TypeError, AttributeError) as e:
                    errors.append(f"batch {i}: {e}")
        # Individual records have passed the independent plan, receipt and
        # classification checks. Reconcile identities across the entire shard.
        from locked_geosite_inputs import native
        identities = [dict(host=h, asn=a, ip=r["vpn_exit_ip"] if strict else "",
                           receipt=r.get("exit_receipt_sha256") or "" if strict else "")
                      for h, a, r in candidates]
        result = json.loads(native("vpn-evidence", "shard", raw=json.dumps(dict(
            records=identities, hosts=sorted(batch), receipts=list(receipts),
            strict=strict, strict_all=strict_all_shards,
            had_errors=len(errors) != error_start), allow_nan=False).encode()))
        accepted = result.get("accepted")
        if (not isinstance(accepted, list) or any(type(n) is not int or not 0 <= n < len(candidates)
                for n in accepted) or accepted != sorted(set(accepted))
                or result.get("status") not in ("complete", "incomplete", "invalid")
                or not isinstance(result.get("errors"), list)):
            raise ValueError("invalid native VPN shard result")
        errors.extend(f"batch {i}: {error}" for error in result["errors"])
        if result["status"] == "incomplete":
            incomplete_shards.append(dict(batch_index=i, targets=[
                dict(host=h, cohort=expected[h]["cohort"], type=expected[h]["type"]) for h in sorted(batch)]))
            omitted.update(batch)
        else:
            for index in accepted:
                host, asn, record = candidates[index]
                evidence[host][asn] = record
    if partition != set(expected):
        raise ValueError("batch partition mismatch")
    if strict and len(incomplete_shards)==manifest["batch_count"]:
        errors.append("no complete VPN shards")
    rows = []
    from collections import Counter
    protocols=Counter()
    trust_stores=Counter()
    core=None
    core_ips=set()
    if manifest.get("core_snapshot"):
        from locked_geosite_inputs import core_inventory, core_matches_many
        inventory=core_inventory(plan)
        if inventory is None or inventory[0]!=manifest["core_snapshot"]:
            raise ValueError("plan core receipt mismatch")
        core, policy, prefixes=inventory
        # Match all eligible first-hop addresses in a single native request.
        addresses=set()
        for host, by_asn in evidence.items():
            new=[r for r in by_asn.values() if r.get("engine")=="utls-chrome"]
            if host in omitted or len(new)<2 or len({r["vpn_exit_ip"] for r in new})<2:
                continue
            for record in new:
                obs=record["evidence"]
                first=obs["hops"][0] if obs.get("hops") else {}
                ip=first.get("ip")
                if ip and first.get("tls_verified") is True and ip in (first.get("ipv4") or [])+(first.get("ipv6") or []):
                    addresses.add(ip)
        core_ips={ip for ip,(asns,_) in core_matches_many({ip:[ip] for ip in addresses},prefixes,policy).items() if asns}
    rows, protocols, trust_stores = aggregate_rows(
        evidence, expected, omitted, core, core_ips, strict, manifest.get("event"))
    contract = dict(evidence_contract=VERSION, plan_sha256=verified_plan["plan_sha256"]) if strict else {}
    if "scheduler_seen" in manifest:
        contract["scheduler_seen"]=manifest["scheduler_seen"]
    if "scheduler_first_observation" in manifest:
        contract["scheduler_first_observation"]=manifest["scheduler_first_observation"]
    from locked_geosite_inputs import combine, shard_operation_counts
    counts=combine([shard_operation_counts(results if i == flat_batch else results/f"weekly-vpn-shard-{i}",manifest) for i in range(manifest["batch_count"])] or [None])
    previous=manifest.get("previously_credited_this_cycle")
    repeated=sum(r["host"] in previous for r in rows if r["utls_complete"]) if isinstance(previous,list) else None
    work=sum(r["utls_complete"] for r in rows)
    return dict(**contract, operation_counts=counts, repeated_work=repeated, work_items=work, schema_version=2,event=manifest.get("event"),cycle_key=manifest.get("cycle_key"),week_key=manifest.get("week_key"),
                full_weekly_run=manifest.get("full_weekly_run",False),
                research_queue=manifest.get("research_queue",{}),state_tip=manifest.get("state_tip"),
                deferred_queue_age_days=manifest.get("deferred_queue_age_days"),
                deferred_queue_age_missing=manifest.get("deferred_queue_age_missing"),
                tls_verified_hop_alpn=dict(protocols),tls_verified_hop_trust_store=dict(trust_stores),
                utls_complete=sum(r["utls_complete"] for r in rows),
                source_run=manifest["source_run"], source_sha=manifest["source_sha"],
                source_attempt=manifest["source_attempt"], targets=len(expected),
                complete=sum(len(r["distinct_asns"]) >= 2 for r in rows),
                skipped=manifest["skipped"], pilot_omitted=manifest.get("pilot_omitted",[]), errors=errors, rows=rows,
                batch_count=manifest["batch_count"], incomplete_shards=incomplete_shards,
                status="error" if errors else "warning" if incomplete_shards else "complete",
                policy="Network evidence only; no automatic RU approval or ownership inference.")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("plan", type=Path)
    p.add_argument("results", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--strict-all-shards", action="store_true", help="Require every planned shard")
    a = p.parse_args()
    report = collect(a.plan, a.results, require_current=True, strict_all_shards=a.strict_all_shards)
    a.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f'VPN evidence: {report["complete"]}/{report["targets"]} hosts with two verified distinct RU ASNs; skipped={len(report["skipped"])} integrity_errors={len(report["errors"])}')
    print("VPN_PROTOCOLS "+json.dumps(report["tls_verified_hop_alpn"],sort_keys=True))
    print("VPN_TLS_TRUST_STORES "+json.dumps(report["tls_verified_hop_trust_store"],sort_keys=True))
    if report["event"]=="pull_request" and {r["host"] for r in report["rows"]}=={"online-service-account.com","nspk.com","ok.games"}:
        for row in report["rows"]:
            print("VPN_TLS_PILOT "+json.dumps({k:row[k] for k in ("host","verdict","asn_verdicts","tls_trust_store")},sort_keys=True))
        print("VPN_TLS_EXPECTATIONS "+json.dumps({"online-service-account.com":"INFRA_EXPECTED","nspk.com":"ALIVE_RU","ok.games":"HTTPS_INVALID"},sort_keys=True))
    from collections import Counter
    for cohort in sorted({r["cohort"] for r in report["rows"]}):
        rows=[r for r in report["rows"] if r["cohort"]==cohort]
        print("VPN_COHORT "+json.dumps(dict(cohort=cohort,count=len(rows),
              verdicts=dict(Counter(r["verdict"] for r in rows)),
              asns=sorted({a for r in rows for a in r["distinct_asns"]})),sort_keys=True))
    if report["incomplete_shards"]:
        print("::warning::Incomplete VPN shards: "+",".join(str(s["batch_index"]) for s in report["incomplete_shards"]))
    try:
        missing=collector_omitted_targets(report)
    except ValueError:
        raise SystemExit(1)
    if (report["complete"] != report["targets"]-len(missing) or
            report["utls_complete"] != report["targets"]-len(missing) or
            not report["complete"] or report["errors"] or report["skipped"]):
        raise SystemExit(1)
if __name__ == "__main__":
    main()
