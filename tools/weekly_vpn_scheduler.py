"""Deterministic VPN scheduling hints, never evidence or routing authority."""
from datetime import date,timedelta
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from weekly_vpn_plan import valid_host,compacted

STABLE={"UNKNOWN","DEAD","HTTPS_INVALID","GEO_OR_WAF_BLOCKED"}
STABLE_DAYS=(3,7,14,30,60)
TEMP_DAYS=(2,4)
WEIGHTS={"direct_traffic_candidate":40,"trusted_external_ru_feed":35,
         "corporate_san_or_seed":30,"ru_asn_ip":25}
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


def day_value(value,default):
    if not value:
        return default
    return date.fromisoformat(value[:10])


def oldest_date(host,row,prior,seen,day):
    research=row.get("research") or {}
    dates=[day_value(v,day) for v in (seen.get(host),research.get("first_seen_at"),
                                    prior.get("cycle_key"),prior.get("last_week_key")) if v]
    return min(dates or [day])


def due_date(host,row,prior,seen,day,pending):
    if host in pending:
        return date.fromisoformat(pending[host]["since"])
    if prior.get("next_check_after"):
        return date.fromisoformat(prior["next_check_after"])
    if prior.get("cycle_key"):
        return date.fromisoformat(prior["cycle_key"])+timedelta(days=1)
    return oldest_date(host,row,prior,seen,day)


def priority_key(host,row,prior,seen,day,pending,tier):
    first=oldest_date(host,row,prior,seen,day)
    due=due_date(host,row,prior,seen,day,pending)
    ageing_boost=min(40,10*(max(0,(day-due).days)//7))
    reasons=set(row.get("direct_reasons",[]))
    priority=sum(WEIGHTS.get(reason,0) for reason in reasons)+ageing_boost
    if tier==1: priority+=10
    if row.get("scheduler_degradation"): priority+=10
    return (tier,due,-priority,first,hashlib.sha256(host.encode("ascii")).hexdigest())


def select_candidates(targets,archived,domains,seen,day,pending,confirm,recovery,monitor,cap):
    """Five lanes: immutable archive, day-2, high-value, published/recovery, tail."""
    remaining=set(targets)-set(archived)
    recovery=set(recovery)&remaining
    monitor=set(monitor)&remaining
    confirm=set(confirm)&remaining-recovery-monitor
    tail_quota=(cap+9)//10
    fresh_min=(cap+4)//5
    lanes={1:[],2:[],3:[],4:sorted(archived),5:[]}
    def ordered(names,tier):
        return sorted(names,key=lambda h:priority_key(h,targets[h],domains.get(h,{}),seen,day,pending,tier))
    def take(names,tier,n):
        chosen=ordered(set(names)&remaining,tier)[:max(0,n)]
        lanes[tier].extend(chosen)
        remaining.difference_update(chosen)
    # Allocate the protected tail first, so fresh/high-value selection
    # cannot remove its oldest eligible members. No fresh-only spillover.
    tail={h for h in remaining-recovery-monitor-confirm
          if h in pending or not targets[h].get("direct_reasons")
          or oldest_date(h,targets[h],domains.get(h,{}),seen,day)<day}
    take(tail,5,tail_quota)
    # Day-2 can use half the candidate cap, never the tail reserve.
    take(confirm,1,min(cap//2,cap-tail_quota))
    high={h for h in remaining-recovery-monitor-confirm if targets[h].get("direct_reasons")}
    fresh={h for h in high if not domains.get(h,{}).get("last_checked_at")}
    left=cap-tail_quota-len(lanes[1])
    take(fresh,2,min(fresh_min,left))
    take(high,2,min(fresh_min-len(lanes[2]),left-len(lanes[2])))
    left-=len(lanes[2])
    # Preserve the existing retirement generation and parking-monitor lanes.
    # Their selected order is deterministic; incomplete capacity is deferred.
    special=ordered(recovery|monitor,3)
    # Parking/recovery streaks precede ordinary monitoring within this lane.
    special.sort(key=lambda h:not (domains.get(h,{}).get("parking_receipts") or h in recovery))
    chosen=special[:max(0,left)]
    lanes[3].extend(chosen)
    remaining.difference_update(chosen)
    left-=len(chosen)
    # Omitted targets are a retry backlog, not new DIRECT evidence.
    # They may use spare non-reserved slots after fresh and critical work.
    take(set(pending)-recovery-monitor-confirm,2,left)
    left=cap-tail_quota-len(lanes[1])-len(lanes[2])-len(lanes[3])
    take(high,2,left)
    # The protected tail quota is a minimum, not a ceiling. Only after
    # all higher-priority allocations, use spare capacity for eligible tail.
    left=cap-sum(len(lanes[i]) for i in (1,2,3,5))
    take(tail,5,left)
    # The tail reserve is non-transferable even when no tail is eligible.
    return set().union(*map(set,lanes.values())),lanes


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
