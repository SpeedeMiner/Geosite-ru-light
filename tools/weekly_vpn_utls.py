#!/usr/bin/env python3
"""Invoke the Go probe only during a verified RU OpenVPN tunnel callback."""
import json
import os
from pathlib import Path
import subprocess
import itertools
from threading import Lock
from locked_geosite_inputs import combine
import sys
from ipaddress import ip_address
from weekly_vpn_exit_receipt import capture as check, make_receipt, write_receipt
from weekly_vpn_admission import install_admission_gate, ExitAdmission
from weekly_vpn_plan import valid_host, compacted, BATCH_SIZE
from weekly_vpn_jsonl import lines as jsonl_lines, encode as jsonl_encode

def observation_records(rows, observations, *, binding, identity, asn, address, sources, receipt):
    """Classify and assemble bounded producer envelopes using the native registry."""
    from locked_geosite_inputs import native
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_fingerprints'); REGISTRY_PATH = _w4_m.REGISTRY_PATH
    records=[]
    answered=0
    batch=[]
    size=0
    def flush():
        nonlocal batch,size,answered
        if not batch:
            return
        request=dict(targets=[{k:r[k] for k in ("host","url","rule","type")} for r in batch],
                     observations=[observations[r["host"]] for r in batch],
                     binding=binding,identity=identity,asn=asn,address=address,sources=sources,receipt=receipt)
        raw=json.dumps(request,allow_nan=False).encode()
        result=json.loads(native("vpn-evidence","observation-records",REGISTRY_PATH,raw=raw))
        produced=result.get("records") if isinstance(result,dict) else None
        count=result.get("answered") if isinstance(result,dict) else None
        if (not isinstance(produced,list) or len(produced)!=len(batch) or type(count) is not int
                or not 0<=count<=len(batch)
                or any(not isinstance(record,dict) or record.get("host")!=row["host"]
                       for record,row in zip(produced,batch))):
            raise ValueError("invalid native VPN observation records")
        records.extend(produced)
        answered+=count
        batch=[]
        size=0
    for row in rows:
        length=len(json.dumps(observations[row["host"]],allow_nan=False).encode())
        # Reserve space for target and identity metadata within the native limit.
        if batch and (size+length>15*1024*1024 or len(batch)==128):
            flush()
        batch.append(row)
        size+=length
    flush()
    return records,answered

def measure(rows, binary, prefixes, tun):
    names = [row["host"] for row in rows]
    if (not 1 <= len(names) <= BATCH_SIZE or len(set(names)) != len(names)
            or any(not valid_host(h) or compacted(h) for h in names)
            or any(row["url"] != "https://"+row["host"]+"/" for row in rows)):
        raise ValueError("invalid measurement shard")
    return probe_names(names,binary,prefixes,tun)

_metrics_ids=itertools.count()
_metrics_lock=Lock()

def metrics_event(event, **fields):
    path=os.environ.get("VPN_OPERATION_METRICS")
    if path:
        with _metrics_lock, open(path,"a",encoding="utf-8") as stream:
            stream.write(json.dumps(dict(event=event,**fields),sort_keys=True)+"\n")

def probe_names(names,binary,prefixes,tun,canary=False):
    args=[str(binary), "--interface", tun, "--timeout", "6s" if canary else "15s",
          "--concurrency", "20", "--ru-prefixes", str(prefixes)]
    if canary:
        args.append("--canary")
    elif os.environ.get("UTLS_REDIRECT_RULES"):
        args.extend(["--redirect-rules",os.environ["UTLS_REDIRECT_RULES"]])
    ident=next(_metrics_ids); counts=None
    metrics_event("start",id=ident)
    try:
        run = subprocess.run(args,
                             input=json.dumps(names), text=True, capture_output=True, timeout=26, check=True)
        obs = [json.loads(line) for line in jsonl_lines(run.stdout)]
        if len(obs)!=len(names) or {o["host"] for o in obs}!=set(names):
            raise ValueError("Go probe result partition mismatch")
        counts=combine([o.pop("operation_counts",None) for o in obs])
        return {o["host"]:o for o in obs}
    finally:
        metrics_event("finish",id=ident,operation_counts=counts)

def shard_health(binary, tun):
    """Run the fixed, interface-bound checks before admitting a shard."""
    try:
        result = subprocess.run(
            [str(binary), "--interface", tun, "--timeout", "6s", "--canary-health"],
            capture_output=True, text=True, timeout=12, check=False)
        report = json.loads(result.stdout)
        healthy = (result.returncode == 0 and report.get("healthy") is True
                   and all(report.get(k) is True for k in ("ru_https", "global_https", "doh")))
    except (OSError, ValueError, subprocess.SubprocessError):
        report, healthy = {}, False
    print("VPN_SHARD_CANARY", json.dumps(dict(report=report, healthy=healthy), sort_keys=True), flush=True)
    return healthy


def finish_evidence_code(upstream_status, summary, requested_exits, requested_urls):
    """A completed negative probe is evidence, not an adapter failure."""
    if upstream_status:
        return upstream_status
    # Keep independent public-address classification at the producer boundary.
    try:
        exits = []
        for row in summary.get("verified_exits", []):
            address = ip_address(row["ip"])
            if address.version != 4 or not address.is_global or address.is_multicast:
                return 2
            exits.append(dict(asn=int(row["asn"]), ip=str(address), urls=row["urls"]))
        request = dict(state=summary.get("upstream_state"), measurements=summary.get("measurements"),
                       attempted=summary.get("attempted_urls"), exits_wanted=requested_exits,
                       urls_wanted=requested_urls, exits=exits)
        from locked_geosite_inputs import native
        result = json.loads(native("vpn-tunnel", "complete", raw=json.dumps(request).encode()))
        return 0 if result is True else 2
    except (KeyError, TypeError, ValueError):
        return 2

def main():
    from weekly_vpn_evidence_contract import producer_binding
    plan_path=Path(sys.argv[2]).resolve()
    provenance = producer_binding(plan_path)
    manifest=json.loads((plan_path.parent/"manifest.json").read_text())
    if manifest["event"] in ("schedule","workflow_dispatch"):
        from weekly_vpn_daily_budget import check_window, SHA, match
        if (not match(SHA,os.environ.get("VPN_RESERVED_STATE_TIP"))
                or provenance["plan_sha256"]!=os.environ.get("VPN_PLAN_SHA256")):
            raise ValueError("VPN measurement requires same-attempt durable plan binding")
        check_window(manifest["cycle_key"])
    adapter_path = Path(sys.argv[1]).resolve()
    binary = Path(os.environ["UTLS_PROBE"]).resolve()
    prefixes = Path(os.environ["UTLS_RU_PREFIXES"]).resolve()
    if not binary.is_file() or not os.access(binary,os.X_OK) or not prefixes.is_file():
        raise ValueError("probe binary or prefix snapshot unavailable")
    sys.path.insert(0,str(adapter_path.parent))
    import vpnobratno_get as adapter
    adapter.MAX_TARGETS=BATCH_SIZE
    original_catalogue=adapter.catalogue
    def one_control(rows):
        catalogue=original_catalogue(rows)
        catalogue["targets"]=catalogue["targets"][:1]
        return catalogue
    def attach(transport,rows,observations_path,exclude_asns=(),tls_compare=None,primary_timeout=None):
        # Do not install the research adapter's early ASN reservation.
        # Its pinned main still validates the upstream hashes and namespace.
        from weekly_vpn_transport_guards import install
        install(transport)
        admission=ExitAdmission(exclude_asns)
        from weekly_vpn_budget import ASN_HINTS_PATH
        admission.cycle_date=manifest.get("cycle_key")
        admission.batch_index=provenance["batch_index"]
        # PR pilots have no cycle_key, but must exercise the same pinned hints.
        admission.hints_path=ASN_HINTS_PATH
        wait=transport.wait_for_tunnel
        active={"tun":None,"batch":None}
        def capture(*args,**kwargs):
            active.update(tun=None,batch=None)
            active["tun"]=adapter.tunnel_interface(wait(*args,**kwargs))
            return active["tun"]
        transport.wait_for_tunnel=capture

        def admit(exit_info):
            # The upstream has reconciled metadata and RIPEstat origins
            # before this hook. Reject invalid metadata and duplicates
            # here, not during network_info (which is too early).
            if not active["tun"]:
                raise transport.ProbeError("VPN exit verification failed")
            try:
                def guarded_check(probe, asn, phase):
                    if phase == "pre" and not shard_health(binary, active["tun"]):
                        raise ValueError("VPN_EXIT_DEGRADED pre")
                    return check(probe, asn, phase)
                active["batch"]=admission.measure(
                    exit_info,lambda names:probe_names(names,binary,prefixes,active["tun"],canary=True),
                    lambda:measure(rows,binary,prefixes,active["tun"]),guarded_check)
            except (KeyError,TypeError,ValueError,OSError,subprocess.SubprocessError) as exc:
                raise transport.ProbeError(str(exc)) from exc

        install_admission_gate(transport,admit,admission)
        upstream_run=transport.run
        def budget(config):
            config.request_timeout=30
            return upstream_run(config)
        transport.run=budget
        def batch_target(target,exit_info,_networks,timeout):
            asn=int(exit_info.get("asn") or 0)
            address=ip_address(exit_info["ip"])
            batch=active["batch"]
            if batch is None or batch[:2]!=(asn,str(address)):
                raise transport.ProbeError("missing admitted uTLS batch")
            _,_,observations,pre,post=batch
            active["batch"]=None
            identity = dict(source_run=os.environ["GITHUB_RUN_ID"],
                            source_sha=os.environ["GITHUB_SHA"],
                            source_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                            event=os.environ["GITHUB_EVENT_NAME"])
            receipt = make_receipt(provenance, identity, asn, str(address),
                                   exit_info["verified_by_sources"], pre, post)
            receipt_sha = write_receipt(observations_path.parent, receipt)
            records,answered=observation_records(rows,observations,binding=provenance,
                identity={k:identity[k] for k in ("source_run","source_sha","source_attempt")},
                asn=asn,address=str(address),sources=exit_info["verified_by_sources"],receipt=receipt_sha)
            with observations_path.open("a",encoding="utf-8") as stream:
                for record in records:
                    stream.write(jsonl_encode(record))
            print("UTLS_BATCH",json.dumps({"requested":len(rows),"completed":len(observations),"http":answered,"asn":asn}),flush=True)
            return {"SOURCE":"vpn_gate","OBSERVED_AT":transport.utc_now(),"TARGET_ID":target["id"],
                "TARGET_DOMAIN":target["domain"],"DNS_A_RESULT":"BATCH","DNS_A_ADDRESSES":"",
                "DNS_AAAA_RESULT":"BATCH","DNS_AAAA_ADDRESSES":"",
                "HTTPS_RESULT":"HTTP_RESPONSE" if answered else "INCONCLUSIVE","HTTP_STATUS":"",
                "EXIT_IP":str(address),"EXIT_COUNTRY":"RU","EXIT_ASN":asn,"EXIT_ORG":exit_info.get("org","")}
        transport.test_target=batch_target
        return admission.skipped
    adapter.finish_code=finish_evidence_code
    adapter.catalogue=one_control
    adapter.attach=attach
    sys.argv=[str(adapter_path),*sys.argv[2:]]
    metrics_event("begin",source_run=os.environ.get("GITHUB_RUN_ID"),source_sha=os.environ.get("GITHUB_SHA"),source_attempt=os.environ.get("GITHUB_RUN_ATTEMPT"))
    try:
        return adapter.main()
    finally:
        metrics_event("end")

if __name__=="__main__":
    raise SystemExit(main())
