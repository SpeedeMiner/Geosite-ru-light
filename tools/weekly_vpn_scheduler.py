"""Deterministic VPN scheduling hints, never evidence or routing authority."""
from datetime import date,timedelta
import json
import subprocess
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from weekly_vpn_plan import valid_host,compacted

STABLE={"UNKNOWN","DEAD","HTTPS_INVALID","GEO_OR_WAF_BLOCKED"}
STABLE_DAYS=(3,7,14,30,60)
TEMP_DAYS=(2,4)
SEEN_CAP=4000
HEALTH_LIMIT=12
PUBLISHED_LIMIT=10


def failure_kind(verdict,proof):
    if verdict not in STABLE:
        return None
    if any((type(p.get("http")) is int and 500<=p["http"]<=599)
           or "timeout" in str(p.get("error") or p.get("reason") or "")
           for p in proof.values()):
        return "temporary"
    return "stable"


def backoff(row,previous,day,proof,*,published):
    kind=failure_kind(row["last_status"],proof)
    if not kind:
        return
    old=previous or {}
    count=1
    if (old.get("last_status")==row["last_status"] and old.get("vpn_failure_kind")==kind
            and old.get("source")==row["source"] and old.get("rule_type")==row["rule_type"]):
        count=min(5,old.get("vpn_stability",0)+1)
    delays=TEMP_DAYS if kind=="temporary" else STABLE_DAYS
    row.update(vpn_failure_kind=kind,vpn_stability=count,
               next_check_after=(day+timedelta(days=delays[min(count-1,len(delays)-1)])).isoformat())
    # This is a scheduling suspension, not the terminal registry eviction.
    if kind=="stable" and count>=3 and not published:
        row["vpn_suspended"]=True


def validate_backoff(row):
    if not any(k in row for k in ("next_check_after","vpn_stability","vpn_failure_kind","vpn_suspended")):
        return
    kind=row.get("vpn_failure_kind")
    count=row.get("vpn_stability")
    if kind not in {"temporary","stable"} or type(count) is not int or not 1<=count<=5:
        raise ValueError("invalid VPN backoff")
    day=date.fromisoformat(row["cycle_key"])
    delays=TEMP_DAYS if kind=="temporary" else STABLE_DAYS
    if date.fromisoformat(row["next_check_after"])!=day+timedelta(days=delays[min(count-1,len(delays)-1)]):
        raise ValueError("invalid VPN backoff date")
    if "vpn_suspended" in row and (row["vpn_suspended"] is not True or kind!="stable" or count<3
                                  or row.get("published_rule") or row.get("source")=="unknown_rotation"):
        raise ValueError("invalid VPN suspension")


def scheduler_request(command, targets, domains, seen, day, *, go_binary=None, **extra):
    from discovery_cursor_artifact import native
    # Transfer only scheduling fields, not the State evidence history.
    target_fields = ("direct_reasons", "scheduler_degradation")
    prior_fields = ("cycle_key", "last_week_key", "next_check_after", "last_checked_at")
    request = dict(
        targets={h: {**{k: row[k] for k in target_fields if k in row},
                     "research": {"first_seen_at": (row.get("research") or {}).get("first_seen_at")}}
                 for h, row in targets.items()},
        domains={h: {**{k: domains[h][k] for k in prior_fields if k in domains[h]},
                     "parking_receipts": [True] if domains[h].get("parking_receipts") else []}
                 for h in targets if h in domains},
        seen={h: seen[h] for h in targets if h in seen}, day=day.isoformat(), **extra)
    return json.loads(native("vpn-effective-plan", command,
        raw=json.dumps(request).encode(), go_binary=go_binary))


def oldest_dates(targets, domains, seen, day, *, go_binary=None):
    return scheduler_request("oldest", targets, domains, seen, day, go_binary=go_binary)


def schedule_candidates(targets, archived, domains, seen, day, pending, confirm, recovery, monitor, cap, *, go_binary=None):
    return scheduler_request("select", targets, domains, seen, day, go_binary=go_binary,
        archived=sorted(archived), pending={h: {"since": pending[h]["since"]} for h in targets if h in pending},
        confirm=sorted(confirm), recovery=sorted(recovery), monitor=sorted(monitor), cap=cap)


def select_candidates(*args, **kwargs):
    result = schedule_candidates(*args, **kwargs)
    return set(result["keep"]), {int(k): v for k, v in result["lanes"].items()}


def prior_proof(prior):
    for key in ("failure_receipts","prohibited_receipts","success_receipts"):
        receipts=prior.get(key,[])
        if receipts and str(receipts[-1].get("run_id"))==str(prior.get("last_run_id")):
            return receipts[-1].get("asns",{})
    return (prior.get("last_cycle_evidence") or {}).get("asns",{})


def revived(prior,health):
    """U1 DNS recovered or U2 independently verified TLS recovered."""
    proof=prior_proof(prior)
    return bool((health.get("dns") is True and proof and not any(p.get("dns") for p in proof.values()))
                or (health.get("tls") is True and
                    (prior.get("last_status") in {"DEAD","HTTPS_INVALID"}
                     or (proof and not any(p.get("tls") for p in proof.values())))))


def degradation(health):
    code=health.get("http")
    return (health.get("dns") is False or health.get("tls") is False
            or (type(code) is int and (code in {403,451} or 500<=code<=599)))


def rotating_slice(names,day,limit):
    names=sorted(set(names))
    if len(names)<=limit:
        return names
    start=(day.toordinal()*limit)%len(names)
    return (names+names)[start:start+limit]


def probe(host):
    """Bounded, exact public DNS/TLS/HEAD; no redirects, credentials or body."""
    import socket,ssl,http.client
    from pipeline_telemetry import COUNTERS
    from discover_corporate_domains import public_dns_ips
    if not valid_host(host) or compacted(host):
        raise ValueError("invalid cheap-probe host")
    ips=public_dns_ips(host)
    result={"dns":bool(ips),"tls":False,"http":None}
    if not ips:
        result["operation_counts"]=COUNTERS.snapshot()
        return result
    try:
        context=ssl.create_default_context()
        context.hostname_checks_common_name=False
        COUNTERS.add("tcp")
        with socket.create_connection((ips[0],443),timeout=2) as tcp:
            COUNTERS.add("tls")
            with context.wrap_socket(tcp,server_hostname=host) as conn:
                result["tls"]=True
                conn.settimeout(2)
                COUNTERS.add("http")
                conn.sendall(("HEAD / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").encode("ascii"))
                response=http.client.HTTPResponse(conn)
                response.begin()
                result["http"]=response.status
    except (OSError,http.client.HTTPException):
        pass
    result["operation_counts"]=COUNTERS.snapshot()
    return result


def cheap_health(hosts, *, counters=None):
    def one(host):
        try:
            run=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),host],
                               capture_output=True,text=True,timeout=5,check=True)
            value=json.loads(run.stdout)
            if counters is not None:
                counters.merge(value.pop("operation_counts",None))
            return host,value
        except (OSError,ValueError,subprocess.SubprocessError):
            # A killed/failed probe is unknown, not negative DNS/TLS evidence.
            if counters is not None:
                counters.incomplete()
            return host,{}
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(one,hosts))


if __name__=="__main__":
    print(json.dumps(probe(sys.argv[1]),sort_keys=True))
