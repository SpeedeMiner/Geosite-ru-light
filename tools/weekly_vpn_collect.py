#!/usr/bin/env python3
"""Validate per-host VPN evidence. Never authorize routing changes."""
import argparse
import csv
import json
import hashlib
from weekly_vpn_evidence_contract import (VERSION, FIELDS, read_collector_plan,
                                          validate_records, collector_omitted_targets)
from weekly_vpn_partition import planned_batches
from weekly_vpn_exit_receipt import read_receipt, verify_receipt_canary
from weekly_vpn_classify import SUCCESS, PROHIBITED, DEGRADED
from ipaddress import ip_address
from weekly_vpn_classify import classify, valid_tls_trust, TLS_TRUST_STORES, reason_code
from weekly_vpn_plan import valid_host
from urllib.parse import urlsplit
from pathlib import Path
from parking_lifecycle import observation
from maintenance_closure import observation as closure_observation
from weekly_vpn_jsonl import lines as jsonl_lines

# Only known machine codes, not arbitrary remote error text, URLs or bodies.
ERROR_CODES=set("""dns_timeout dns_nxdomain dns_no_answer dns_error dns_no_public_address
tls_timeout tls_not_tls tls_cert_invalid tls_handshake_failed tls_error
tcp_timeout tcp_reset tcp_refused tcp_error http_timeout http_error unsupported_alpn
invalid_target redirect_limit redirect_loop redirect_invalid redirect_unverified
https_to_http_downgrade""".split())
REASON_CODES=ERROR_CODES|set("""missing_evidence missing_hops malformed_hop invalid_tls_trust_store
malformed_headers invalid_redirect_location explicit_block_or_challenge parking_or_default
redirect_target_tls_cert_invalid http_upgrade_without_working_https plaintext_http_without_https
tls_not_verified missing_http_status uninspected_encoded_body corporate_https_redirect
protocol_service_identity verified_nonempty_content ambiguous_http""".split())

def diagnostic(obs):
    last=(obs.get("hops") or [{}])[-1]
    reason=classify(obs)[1]
    error=obs.get("error") or last.get("error")
    http=last.get("http")
    store=last.get("tls_trust_store")
    try:
        host=urlsplit(obs.get("final_url") or last.get("url") or "").hostname
    except (ValueError,TypeError):
        host=None
    return dict(reason=reason if isinstance(reason,str) and reason in REASON_CODES else "other",
                http=http if type(http) is int and 100<=http<=599 else None,
                error=error if isinstance(error,str) and error in ERROR_CODES else ("other" if error else None),
                tls_trust_store=store if isinstance(store,str) and store in TLS_TRUST_STORES else None,
                final_host=host if host and len(host)<=253 and valid_host(host) else None)

def inconsistent_infra(records):
    """A matching label is insufficient if protocol or redirect targets differ."""
    from urllib.parse import urlsplit
    signatures=[]
    for record in records:
        obs=record["evidence"]
        verdict,reason=classify(obs)
        if verdict!="INFRA_EXPECTED":
            return False
        target=urlsplit(obs.get("final_url","")).hostname if reason=="corporate_https_redirect" else None
        signatures.append((reason,obs["hops"][-1].get("http"),target))
    return bool(signatures) and (len(set(signatures))>1 or
        any(reason=="corporate_https_redirect" and not target for reason,_,target in signatures))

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
    if strict and results.exists():
        allowed = {f"weekly-vpn-shard-{i}" for i in range(manifest["batch_count"])}
        if any(p.name not in allowed or not p.is_dir() for p in results.iterdir()):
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
        exits = {}
        canaries = {}
        error_start = len(errors)
        batch = set(names)
        if len(names) != len(batch) or partition & batch:
            raise ValueError("overlapping batches")
        partition |= batch
        shard = results / f"weekly-vpn-shard-{i}"
        files = list(shard.rglob("vpnobratno-observations.jsonl"))
        receipts, checked_receipts = {}, set()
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
                    if strict:
                        if exit_asn in exits and exits[exit_asn] != address:
                            raise ValueError("ASN maps to different exit IPs within batch")
                        if any(a != exit_asn and ip == address for a, ip in exits.items()):
                            raise ValueError("exit IP shared by distinct ASNs")
                        if exit_asn not in exits and len(exits) >= 2:
                            raise ValueError("more than two exits in batch")
                        digest = r.get("exit_receipt_sha256")
                        if exit_asn in canaries and canaries[exit_asn] != digest:
                            raise ValueError("inconsistent canary receipt within exit")
                        if digest not in checked_receipts:
                            verify_receipt_canary(receipts[digest])
                            checked_receipts.add(digest)
                    if asn in evidence[host]:
                        raise ValueError("duplicate host/ASN observation")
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
                        from routing_assertions import matches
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
                        exits[exit_asn] = address
                        canaries[exit_asn] = digest
                    evidence[host][asn] = r
                except (KeyError, ValueError, TypeError, AttributeError) as e:
                    errors.append(f"batch {i}: {e}")
        if strict:
            consistent = (set(canaries.values()) == set(receipts)
                          and all(set(evidence[h]) == {str(a) for a in exits} for h in batch))
            if (not strict_all_shards and len(errors)==error_start and
                    len(exits)==1 and consistent):
                incomplete_shards.append(dict(batch_index=i, targets=[
                    dict(host=h, cohort=expected[h]["cohort"], type=expected[h]["type"]) for h in sorted(batch)]))
                omitted.update(batch)
                continue
            if len(exits)!=2 or not consistent:
                errors.append(f"batch {i}: incomplete or inconsistent exit pair")
        if strict and len(errors) != error_start:
            # Never credit a modern shard with any integrity error.
            for host in batch:
                evidence[host].clear()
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
        from corporate_core import core_inventory, core_matches_many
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
    for host, by_asn in sorted(evidence.items()):
        if host in omitted:
            continue
        replies = [a for a,r in by_asn.items() if r.get("tls_verify_result") == 0 and isinstance(r.get("http"), int) and 100 <= r["http"] <= 599]
        available = [a for a,r in by_asn.items() if a in replies and r.get("state") == "available" and 200 <= r["http"] < 300]
        status = ("INCOMPLETE" if len(by_asn) < 2 else "TWO_RU_2XX" if len(available) >= 2 else
                  "TWO_RU_HTTP_RESPONSES" if len(replies) >= 2 else "REVIEW_NETWORK_OR_TLS")
        new = {a:r for a,r in by_asn.items() if r.get("engine") == "utls-chrome"}
        for record in new.values():
            for hop in record["evidence"].get("hops",[]):
                if hop.get("tls_verified") is True:
                    protocols[hop.get("alpn") or "not_negotiated"]+=1
                    if hop.get("tls_trust_store"):
                        trust_stores[hop["tls_trust_store"]]+=1
        verdicts = {a:classify(r["evidence"])[0] for a,r in new.items()}
        complete = len(new)>=2 and len({r["vpn_exit_ip"] for r in new.values()})>=2
        values = set(verdicts.values())
        inconsistent=complete and inconsistent_infra(new.values())
        if inconsistent:
            values.add("UNKNOWN")
        verdict = next(iter(values)) if complete and len(values)==1 else next((v for v in ("PARKED","HTTPS_INVALID","HTTP_ONLY","HTTPS_DOWNGRADE","GEO_OR_WAF_BLOCKED") if complete and v in values),"UNKNOWN")
        proof={}
        if complete:
            for asn,record in new.items():
                obs=record["evidence"]
                first=obs["hops"][0] if obs.get("hops") else {}
                ip=first.get("ip")
                dns=bool(ip and ip in (first.get("ipv4") or [])+(first.get("ipv6") or []))
                tls=first.get("tls_verified") is True
                core_ip=bool(dns and tls and ip in core_ips)
                proof[asn]={**diagnostic(obs),"verdict":verdicts[asn],"dns":dns,"tls":tls,"ip":ip,"ru_core":core_ip,
                            "exit_ip":record["vpn_exit_ip"],"sha256":hashlib.sha256(json.dumps(record,sort_keys=True).encode()).hexdigest()}
                # Report-only marker for the original target, never inferred
                # from a redirected host or from the trust label alone.
                if (strict and manifest.get("tls_trust_store_required") is True
                        and tls and valid_tls_trust(first, required=True)):
                    proof[asn]["first_tls_trust_store"] = first["tls_trust_store"]
                if strict and not inconsistent and values=={"PARKED"}:
                    parking=observation(obs)
                    if parking is not None:
                        proof[asn]["parking"]=parking
                if (strict and manifest.get("event")=="schedule" and not inconsistent
                        and values=={"UNKNOWN"} and expected[host].get("published_rule") is True):
                    closure=closure_observation(obs)
                    if closure is not None:
                        proof[asn]["service_closed"]=closure
        reasons=list(expected[host].get("direct_reasons",[]))
        if expected[host].get("source")=="manual hold review only":
            # Manual liveness observations cannot become DIRECT evidence.
            reasons=[]
        elif proof and all(x["ru_core"] for x in proof.values()):
            reasons.append("ru_asn_ip")
        if not (complete and len(values)==1 and values<=SUCCESS and all(x["dns"] and x["tls"] for x in proof.values())):
            reasons=[]
        manual_hold=(strict and manifest.get("event")=="schedule" and expected[host]["cohort"]=="weekly_hold"
                     and expected[host].get("source")=="manual hold review only")
        rows.append(dict(host=host, cohort=expected[host]["cohort"], status=status,
                         **({"manual_hold":True} if manual_hold else {}),
                         cycle_evidence=proof,direct_reasons=sorted(set(reasons)),
                         published_rule=expected[host].get("published_rule") is True,
                         research=expected[host].get("research"),core_snapshot=core,
                         distinct_asns=sorted(by_asn), valid_http_asns=replies, available_asns=available,
                         tls_trust_store={a:[{"url":h.get("url"),"tls_trust_store":h.get("tls_trust_store"),"tls_verified":h.get("tls_verified"),"error":h.get("error")} for h in r["evidence"].get("hops",[])] for a,r in new.items()},
                         rule_type=expected[host]["type"], verdict=verdict,
                         asn_reason_codes={a:reason_code(record["evidence"]) for a,record in new.items()},
                         legacy_verdict="UNKNOWN" if verdict in PROHIBITED else {"INFRA_EXPECTED":"INFRASTRUCTURE"}.get(verdict,verdict), asn_verdicts=verdicts,
                         utls_complete=complete, contradictory=complete and (len(values)>1 or inconsistent),
                         last_checked_at=max((r.get('observed_at','') for r in new.values()), default='')))
        if expected[host]["cohort"]=="retired_recovery":
            rows[-1]["retirement_operation_id"]=expected[host]["retirement_operation_id"]
    contract = dict(evidence_contract=VERSION, plan_sha256=verified_plan["plan_sha256"]) if strict else {}
    if "scheduler_seen" in manifest:
        contract["scheduler_seen"]=manifest["scheduler_seen"]
    if "scheduler_first_observation" in manifest:
        contract["scheduler_first_observation"]=manifest["scheduler_first_observation"]
    from pipeline_telemetry import combine, shard_operation_counts
    counts=combine([shard_operation_counts(results/f"weekly-vpn-shard-{i}",manifest) for i in range(manifest["batch_count"])] or [None])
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
