"""Bounded prefix-aware selection for the pinned, hash-validated VPN transport.

Server prefixes are scheduling hints only: the actual tunnel exit is still
independently corroborated and must pass both canaries. No new network lookups.
"""
from collections import Counter
from ipaddress import IPv4Address, IPv4Network
import inspect
import textwrap
import time

SKIP_CAP = 10
POOL_CAP = 6 + SKIP_CAP


def prefixes(server):
    ip = IPv4Address(server["server_ip"])
    return tuple(IPv4Network((ip, bits), strict=False) for bits in (16, 20))


def select_pool(servers, max_servers, *, max_attempts):
    if not 1 <= max_servers <= max_attempts <= 6:
        raise ValueError("invalid VPN real-attempt budget")
    selected, ips, hosts = [], set(), set()
    for server in sorted(servers, key=lambda s: (-s["score"], s["hostname"])):
        ip = IPv4Address(server["server_ip"])
        host = server["hostname"].rstrip(".").lower()
        if ip in ips or host in hosts:
            continue
        prefixes(server)
        ips.add(ip)
        hosts.add(host)
        server["_network_info"] = {"prefix": "", "asn": 0}
        server["_selection_asn"] = 0
        selected.append(server)
        if len(selected) == max_attempts + SKIP_CAP:
            break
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
        "selection_policy": "distinct_host_and_ip; dynamic /16,/20 diversity; verified exit ASN only",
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
                # Known prefixes are fallback only. Among fresh prefixes,
                # cycle through /16 first, then /20 before repeating.
                return (broad in self.known, narrow in self.known,
                        self.seen[broad], self.seen[narrow])

            index = min(range(len(pending)), key=lambda i: rank(pending[i]))
            server = pending.pop(index)
            self.seen.update(prefixes(server))
            self.admission.outcome = None
            yield server
        if self.healthy >= self.required:
            self.stop_reason = "complete"

    def finish(self, server, provider, targets):
        outcome = self.admission.outcome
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
         "max_unique_hosts=min(_geosite_pool_cap, args.max_attempts + _geosite_skip_cap),"),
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
              _geosite_select_pool=select_pool)
    local = {}
    exec(discovery_code, ns, local)
    ns["discover_vpnobratno_servers"] = local["discover_vpnobratno_servers"]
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
