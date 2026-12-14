"""Bounded prefix-aware selection for the pinned, hash-validated VPN transport.

Server prefixes are scheduling hints only: the actual tunnel exit is still
independently corroborated and must pass both canaries. No new network lookups.
"""
from collections import Counter
from ipaddress import IPv4Address, IPv4Network
import inspect
import hashlib
import re
from datetime import date
from pathlib import Path
import textwrap
import time

SKIP_CAP = 10
POOL_CAP = 6 + SKIP_CAP


def prefixes(server):
    ip = IPv4Address(server["server_ip"])
    return tuple(IPv4Network((ip, bits), strict=False) for bits in (16, 20))


ASN_HINTS_PATH=Path(".vpn-pilot/geoip-release/geoip_RU_BY_KZ_asn_bgp_prefixes.txt")


def load_asn_hints(path):
    """Longest-prefix server-origin hints from the pinned BGP snapshot.

    Never use this lookup as evidence of the actual VPN egress ASN.
    Ambiguous origins are intentionally unknown.
    """
    hints={}
    for raw in path.read_text().splitlines():
        line=raw.strip()
        if not line or line.startswith("#"):
            continue
        prefix,_,comment=line.partition("#")
        if ":" in prefix:
            continue
        net=IPv4Network(prefix.strip())
        origins={int(a) for a in re.findall(r"\bAS([1-9][0-9]*)\b",comment)}
        hints.setdefault(net.prefixlen,{}).setdefault(int(net.network_address),set()).update(origins or {0})
    return hints


def server_asn_hint(ip, hints):
    value=int(IPv4Address(ip))
    for bits in sorted(hints,reverse=True):
        prefix=(value>>(32-bits))<<(32-bits)
        if prefix in hints[bits]:
            origins=hints[bits][prefix]
            return next(iter(origins)) if len(origins)==1 else 0
    return 0


def rotation_key(cycle_date,batch_index,group):
    return hashlib.sha256(f"{cycle_date}|{batch_index}|{group}".encode("ascii")).hexdigest()


def canonical_host(server):
    host = server["hostname"].rstrip(".").lower()
    return host + ".opengw.net" if re.fullmatch(r"vpn[0-9]+", host) else host


def discover_combined(catalogs, *, recoverable=(OSError, ValueError)):
    """Merge validated candidates, keeping catalog failures independent."""
    servers, ips, hosts = [], set(), set()
    metadata = {}
    for name, discover in catalogs:
        try:
            rows, details = discover()
        except recoverable as exc:
            metadata[name] = {"status": "unavailable", "error_type": type(exc).__name__}
            continue
        metadata[name] = {"status": "ok" if rows else "empty", "details": details,
                          "usable_profiles": len(rows)}
        for row in rows:
            ip = IPv4Address(row["server_ip"])
            host = canonical_host(row)
            if not ip.is_global or ip.is_multicast or ip in ips or host in hosts:
                continue
            ips.add(ip)
            hosts.add(host)
            servers.append(row)
    return servers, {"catalogs": metadata, "usable_profiles": len(servers)}


def catalog_group(server):
    # The pinned transport defaults API rows to VPN_GATE.
    return server.get("source", "VPN_GATE")


def origin_group(server):
    return server.get("_origin_asn_hint") or prefixes(server)[0]


def sanitize_openvpn(raw):
    markers = {
        b"Initialization Sequence Completed": "TUN_INITIALIZED",
        b"VERIFY ERROR": "CERTIFICATE_REJECTED",
        b"AUTH_FAILED": "AUTH_REJECTED",
        b"TLS Error": "TLS_ERROR",
        b"TLS handshake failed": "TLS_ERROR",
        b"TLS key negotiation failed": "TLS_ERROR",
        b"Connection reset": "TRANSPORT_RESET",
        b"SIGTERM": "TERMINATED",
    }
    return sorted({label for marker, label in markers.items() if marker in raw[-65536:]})


def select_pool(servers, max_servers, *, max_attempts, cycle_date=None, batch_index=0, asn_hints=None):
    if not 1 <= max_servers <= max_attempts <= 6:
        raise ValueError("invalid VPN real-attempt budget")
    if cycle_date is not None:
        date.fromisoformat(cycle_date)
    if type(batch_index) is not int or not 0<=batch_index<256:
        raise ValueError("invalid ASN rotation batch")
    selected, ips, hosts = [], set(), set()
    candidates=[]
    for server in sorted(servers, key=lambda s: (-s["score"], s["hostname"],s["server_ip"])):
        ip = IPv4Address(server["server_ip"])
        host = canonical_host(server)
        if ip in ips or host in hosts:
            continue
        prefixes(server)
        ips.add(ip)
        hosts.add(host)
        server["_network_info"] = {"prefix": "", "asn": 0}
        server["_selection_asn"] = 0
        # This hint is intentionally separate from the upstream verified ASN.
        server["_origin_asn_hint"] = server_asn_hint(ip,asn_hints or {})
        candidates.append(server)
    seen_prefix,seen_group,seen_catalog=Counter(),Counter(),Counter()
    def group(server):
        asn=server["_origin_asn_hint"]
        return f"AS{asn}" if asn else str(prefixes(server)[0])
    def rank(server):
        broad,narrow=prefixes(server)
        g=group(server)
        catalog=catalog_group(server)
        # Catalog scores are not comparable (VPNObratno supplies zero).
        # Preserve ASN diversity and spread equally fresh groups across sources.
        return (seen_group[g],seen_catalog[catalog],seen_prefix[broad],
                seen_prefix[narrow],catalog!="VPNOBRATNO",
                -server["score"],rotation_key(cycle_date,batch_index,g),
                rotation_key(cycle_date,batch_index,server["hostname"]))
    while candidates and len(selected)<max_attempts+SKIP_CAP:
        server=min(candidates,key=rank)
        candidates.remove(server)
        selected.append(server)
        seen_group[group(server)]+=1
        seen_catalog[catalog_group(server)]+=1
        seen_prefix.update(prefixes(server))
    origins=sorted({s["_origin_asn_hint"] for s in selected if s["_origin_asn_hint"]})
    return selected, {
        "distinct_candidate_server_hosts": len(selected),
        "candidate_servers_inspected": len(servers),
        "attempt_candidates_selected": len(selected),
        "max_connection_attempts": max_attempts,
        "server_asn_lookups": 0,
        "distinct_candidate_asns": 0,
        "selected_distinct_asns": 0,
        "selected_asns": [],
        "selected_server_hosts": [s["hostname"] for s in selected],
        "unverified_asn_candidates": len(selected),
        "origin_asn_hints": origins,
        "origin_asn_hint_candidates": sum(bool(s["_origin_asn_hint"]) for s in selected),
        "selection_policy": "distinct_host_and_ip; dynamic /16,/20 diversity; pinned server-origin rotation; verified exit ASN only",
    }


class AttemptBudget:
    def __init__(self, admission, limit, required, *, clock=time.monotonic):
        self.admission = admission
        self.limit = limit
        self.required = required
        self.clock = clock
        self.charged = 0
        self.failed = 0
        self.used_skips = 0
        self.degraded_skips = 0
        self.healthy = 0
        self.known = set()
        self.seen = Counter()
        self.seen_origins = Counter()
        self.seen_catalogs = Counter()
        self.catalog_failures = Counter()
        self.degraded_origins = set()
        self.stop_reason = "candidate_pool_exhausted"

    def order(self, selected, deadline):
        pending = list(selected)
        while pending:
            if self.healthy >= self.required:
                self.stop_reason = "complete"
                return
            if self.clock() >= deadline:
                self.stop_reason = "wall_clock_exhausted"
                return
            if self.charged >= self.limit:
                self.stop_reason = "real_attempt_cap"
                return
            if self.used_skips + self.degraded_skips >= SKIP_CAP:
                self.stop_reason = "asn_skip_cap"
                return

            def rank(server):
                broad, narrow = prefixes(server)
                hint = server.get("_origin_asn_hint")
                group = origin_group(server)
                catalog = catalog_group(server)
                # Scheduling only: a hint never charges an ASN skip or admits an exit.
                return (hint in self.admission.degraded or group in self.degraded_origins,
                        hint in self.admission.asns or hint in self.admission.excluded,
                        self.catalog_failures[catalog], self.seen_origins[group],
                        self.seen_catalogs[catalog], broad in self.known, narrow in self.known,
                        self.seen[broad], self.seen[narrow], catalog!="VPNOBRATNO", -server["score"])

            index = min(range(len(pending)), key=lambda i: rank(pending[i]))
            server = pending.pop(index)
            self.seen.update(prefixes(server))
            self.seen_origins[origin_group(server)] += 1
            self.seen_catalogs[catalog_group(server)] += 1
            self.admission.outcome = None
            yield server
        if self.healthy >= self.required:
            self.stop_reason = "complete"

    def finish(self, server, provider, targets):
        outcome = self.admission.outcome
        if outcome is None and provider["CONNECTION_RESULT"] != "CONNECTED_RU_EGRESS":
            self.catalog_failures[catalog_group(server)] += 1
        if outcome in {"degraded", "degraded_asn"}:
            self.degraded_origins.add(origin_group(server))
        if outcome in {"healthy", "degraded", "already_used_asn", "degraded_asn"}:
            self.known.update(prefixes(server))
        if outcome == "already_used_asn":
            self.used_skips += 1
        elif outcome == "degraded_asn":
            self.degraded_skips += 1
        else:
            self.charged += 1
            if (outcome == "healthy" and
                    provider["CONNECTION_RESULT"] == "CONNECTED_RU_EGRESS" and
                    provider["TARGETS_TESTED"] == targets):
                self.healthy += 1
            else:
                self.failed += 1

    def summary(self):
        return dict(attempts_failed=self.failed, real_attempts_charged=self.charged,
                    already_used_asn_skips=self.used_skips,
                    degraded_asn_skips=self.degraded_skips,
                    distinct_healthy_asns=self.healthy,
                    real_attempt_cap=self.limit, asn_skip_cap=SKIP_CAP,
                    catalog_attempts=dict(self.seen_catalogs),
                    catalog_pre_admission_failures=dict(self.catalog_failures),
                    selection_stop_reason=self.stop_reason)


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("pinned VPN budget layout changed: " + old[:80])
    return source.replace(old, new, 1)


def inject_discovery(source):
    source = replace_once(source, "if not 1 <= max_unique_hosts <= 6:",
                          "if not 1 <= max_unique_hosts <= _geosite_pool_cap:")
    source = replace_once(source, 'raise ValueError("max_unique_hosts must be between 1 and 6")',
                          'raise ValueError("invalid bounded discovery host target")')
    return source


def inject_budget(source):
    changes = [
        ("max_unique_hosts=args.max_attempts,",
         "max_unique_hosts=min(_geosite_pool_cap, args.max_attempts + _geosite_skip_cap),\n"
         "                deadline=run_deadline,"), 
        ("servers, discovery_meta = discover_vpnobratno_servers(",
         "servers, discovery_meta = _geosite_discover_combined("),
        ('"vpnobratno.info Russian server list and linked OpenVPN profiles"',
         '"VPNObratno and VPN Gate official CSV API"'),
        ('"source": "vpnobratno_profile_discovery",',
         '"source": "combined_profile_discovery",'),
        ('"url": VPNOBRATNO_LIST_URL,',
         '"url": VPNOBRATNO_LIST_URL, "catalog_urls": [VPNOBRATNO_LIST_URL, VPN_GATE_API],'),
        ('tail = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-60:]',
         'tail = _geosite_sanitize_openvpn(log_path.read_bytes())'),
        ('"lines": tail,', '"categories": tail,'),
        ("selected, selection_meta = select_server_host_diverse_candidates(",
         "selected, selection_meta = _geosite_select_pool("),
        ("        for attempt_index, server in enumerate(selected, start=1):",
         "        for attempt_index, server in enumerate(_geosite_budget.order(selected, run_deadline), start=1):"),
        ("    except BaseException as exc:\n        interrupted_reason =",
         "            _geosite_budget.finish(server, provider, len(targets))\n"
         "    except BaseException as exc:\n        interrupted_reason ="),
        ("        persist_vpn_gate_reports(\n",
         "        summary.update(_geosite_budget.summary())\n        persist_vpn_gate_reports(\n"),
    ]
    for old, new in changes:
        source = replace_once(source, old, new)
    return source


def install_budget(transport, admission, source):
    # Called only after adapter.validate_upstream; compile the exact pinned
    # discovery and run functions in memory. Keep the original namespace,
    # guards, signal handling, per-attempt deadline and outer job timeouts.
    original = transport.run
    ns = original.__globals__
    if "_geosite_budget" in ns:
        raise ValueError("duplicate VPN budget hook")
    discovery = transport.discover_vpnobratno_servers
    discovery_code = compile(inject_discovery(textwrap.dedent(inspect.getsource(discovery))),
                             inspect.getsourcefile(discovery), "exec")
    run_code = compile(inject_budget(source), inspect.getsourcefile(original), "exec")
    ns.update(_geosite_pool_cap=POOL_CAP, _geosite_skip_cap=SKIP_CAP,
              _geosite_select_pool=lambda servers,max_servers,**kwargs: select_pool(
                  servers,max_servers,cycle_date=getattr(admission,"cycle_date",None),
                  batch_index=getattr(admission,"batch_index",0),
                  asn_hints=getattr(admission,"asn_hints",None),**kwargs))
    local = {}
    exec(discovery_code, ns, local)
    obratno = local["discover_vpnobratno_servers"]

    def combined(*, max_unique_hosts, progress_path, deadline):
        # Keep original listing/profile/CSV timeouts. Bound discovery as a whole
        # so a slow catalog cannot consume the entire shared 360-second run.
        timeout = ns["call_with_wall_clock_timeout"]
        def from_obratno():
            return timeout(lambda: obratno(max_unique_hosts=max_unique_hosts,
                                           progress_path=progress_path),
                           ns["_bounded_remaining_seconds"](deadline - 160, 80))
        def from_gate():
            def read():
                rows = ns["parse_vpngate_csv"](
                    ns["fetch_bytes"](ns["VPN_GATE_API"], timeout=40).decode("utf-8", "replace"))
                return rows, {"source": ns["VPN_GATE_API"]}
            return timeout(read, ns["_bounded_remaining_seconds"](deadline - 120, 40))
        rows, meta = discover_combined(
            (("vpnobratno", from_obratno), ("vpngate", from_gate)),
            recoverable=(OSError, ValueError, ns["ProbeError"]))
        print("VPN_CATALOG_DISCOVERY", meta["catalogs"], flush=True)
        if not rows:
            raise ns["ProbeError"]("no usable RU VPN profiles from either catalog")
        return rows, meta

    ns["_geosite_discover_combined"] = combined
    ns["_geosite_sanitize_openvpn"] = sanitize_openvpn
    local = {}
    exec(run_code, ns, local)
    run = local["run"]

    def bounded(config):
        ns["_geosite_budget"] = AttemptBudget(admission, config.max_attempts, config.max_servers)
        try:
            code = run(config)
            # Defense in depth: a completed upstream scan must also have
            # passed the local complete/healthy quota.
            return code or (0 if ns["_geosite_budget"].healthy == config.max_servers else 2)
        finally:
            print("VPN_SELECTION_BUDGET", ns["_geosite_budget"].summary(), flush=True)

    transport.run = bounded
