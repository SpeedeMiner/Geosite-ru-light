"""Bounded prefix-aware selection for the pinned, hash-validated VPN transport.

Server prefixes are scheduling hints only: the actual tunnel exit is still
independently corroborated and must pass both canaries. No new network lookups.
"""
import inspect
import json
from pathlib import Path
import textwrap
import time

SKIP_CAP = 10
PRE_ADMISSION_CAP = 16
POOL_CAP = 6 + SKIP_CAP
RUN_WALL_CLOCK_BUDGET_SECONDS = 720


ASN_HINTS_PATH=Path(".vpn-pilot/geoip-release/geoip_RU_BY_KZ_asn_bgp_prefixes.txt")


def discover_combined(catalogs, *, recoverable=(OSError, ValueError)):
    """Merge validated candidates, keeping catalog failures independent."""
    from discovery_cursor_artifact import native
    servers = []
    metadata = {}
    for name, discover in catalogs:
        try:
            rows, details = discover()
        except recoverable as exc:
            metadata[name] = {"status": "unavailable", "error_type": type(exc).__name__}
            continue
        metadata[name] = {"status": "ok" if rows else "empty", "details": details,
                          "usable_profiles": len(rows)}
        servers.extend(rows)
    identities = [dict(ip=row["server_ip"], host=row["hostname"]) for row in servers]
    indices = json.loads(native("vpn-tunnel", "merge", raw=json.dumps(identities).encode()))
    if (not isinstance(indices, list) or any(type(i) is not int or not 0 <= i < len(servers)
            for i in indices) or indices != sorted(set(indices))):
        raise ValueError("invalid native VPN catalog selection")
    servers = [servers[i] for i in indices]
    return servers, {"catalogs": metadata, "usable_profiles": len(servers)}


def catalog_group(server):
    # The pinned transport defaults API rows to VPN_GATE.
    return server.get("source", "VPN_GATE")


def sanitize_openvpn(raw):
    from discovery_cursor_artifact import native
    return json.loads(native("vpn-tunnel", "diagnostics", raw=raw[-65536:]))


def sanitize_openvpn_file(path):
    with path.open("rb") as stream:
        stream.seek(0, 2)
        stream.seek(max(0, stream.tell() - 65536))
        return sanitize_openvpn(stream.read(65536))


def select_pool(servers, max_servers, *, max_attempts, cycle_date=None, batch_index=0, hints_path=None):
    # Pass only scheduling metadata. VPN profiles and credentials stay in
    # the pinned transport process. Hints never establish an exit identity.
    from discovery_cursor_artifact import native
    request=dict(servers=[dict(server_ip=s["server_ip"],hostname=s["hostname"],
                               score=s["score"],source=s.get("source","VPN_GATE")) for s in servers],
                 max_servers=max_servers,max_attempts=max_attempts,day=cycle_date,batch=batch_index,
                 hints_path=str(hints_path) if hints_path is not None else "")
    result=json.loads(native("vpn-effective-plan","pool",raw=json.dumps(request,allow_nan=False).encode()))
    selected=result.get("selected")
    if not isinstance(selected,list) or len(selected)>max_attempts+SKIP_CAP:
        raise ValueError("invalid native VPN pool")
    pool=[]
    seen=set()
    for entry in selected:
        index,hint=entry.get("index"),entry.get("hint")
        if (type(index) is not int or not 0<=index<len(servers) or index in seen
                or type(hint) is not int or hint<0):
            raise ValueError("invalid native VPN candidate")
        seen.add(index)
        server=servers[index]
        server.update(_network_info={"prefix":"","asn":0},_selection_asn=0,_origin_asn_hint=hint)
        pool.append(server)
    return pool,result["metadata"]


class AttemptBudget:
    """Bridge native scheduling decisions to the pinned transport callbacks."""

    def __init__(self, admission, limit, required, *, clock=time.monotonic):
        self.admission=admission
        self.limit=limit
        self.required=required
        self.clock=clock
        self.state={"stop":"candidate_pool_exhausted"}

    def step(self, operation, servers, **fields):
        from discovery_cursor_artifact import native
        projected=[dict(ip=s["server_ip"],hint=s.get("_origin_asn_hint") or 0,
                        catalog=catalog_group(s),score=s["score"]) for s in servers]
        request=dict(operation=operation,state=self.state,servers=projected,limit=self.limit,
                     required=self.required,excluded=sorted(self.admission.excluded),
                     accepted=sorted(self.admission.asns),degraded=sorted(self.admission.degraded),**fields)
        result=json.loads(native("vpn-effective-plan","budget",raw=json.dumps(request,allow_nan=False).encode()))
        if not isinstance(result,dict) or not isinstance(result.get("state"),dict):
            raise ValueError("invalid native VPN budget result")
        self.state=result["state"]
        return result["index"]

    @property
    def charged(self): return self.state.get("charged",0)
    @property
    def failed(self): return self.state.get("failed",0)
    @property
    def pre_admission_fails(self): return self.state.get("pre_admission_fails",0)
    @property
    def used_skips(self): return self.state.get("used_skips",0)
    @property
    def degraded_skips(self): return self.state.get("degraded_skips",0)
    @property
    def healthy(self): return self.state.get("healthy",0)
    @property
    def stop_reason(self): return self.state["stop"]

    def order(self, selected, deadline):
        pending=list(selected)
        while pending:
            index=self.step("next",pending,expired=self.clock()>=deadline)
            if index==-1:
                return
            if type(index) is not int or not 0<=index<len(pending):
                raise ValueError("invalid native VPN attempt")
            server=pending.pop(index)
            self.admission.outcome=None
            yield server
        if self.healthy>=self.required:
            self.state["stop"]="complete"

    def finish(self, server, provider, targets):
        self.step("finish",[server],outcome=self.admission.outcome or "",
                  connected=provider["CONNECTION_RESULT"]=="CONNECTED_RU_EGRESS",
                  tested=provider["TARGETS_TESTED"],targets=targets)

    def summary(self):
        return dict(attempts_failed=self.failed,real_attempts_charged=self.charged,
                    already_used_asn_skips=self.used_skips,degraded_asn_skips=self.degraded_skips,
                    distinct_healthy_asns=self.healthy,real_attempt_cap=self.limit,asn_skip_cap=SKIP_CAP,
                    pre_admission_fails=self.pre_admission_fails,pre_admission_fail_cap=PRE_ADMISSION_CAP,
                    catalog_attempts=self.state.get("catalogs") or {},
                    catalog_pre_admission_failures=self.state.get("failures") or {},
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
         'tail = _geosite_sanitize_openvpn(log_path)'),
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
    from weekly_vpn_tunnel import inject_start
    run_code = compile(inject_start(inject_budget(source)), inspect.getsourcefile(original), "exec")
    ns.update(RUN_WALL_CLOCK_BUDGET_SECONDS=RUN_WALL_CLOCK_BUDGET_SECONDS,
              _geosite_pool_cap=POOL_CAP, _geosite_skip_cap=SKIP_CAP,
              _geosite_select_pool=lambda servers,max_servers,**kwargs: select_pool(
                  servers,max_servers,cycle_date=getattr(admission,"cycle_date",None),
                  batch_index=getattr(admission,"batch_index",0),
                  hints_path=getattr(admission,"hints_path",None),**kwargs))
    local = {}
    exec(discovery_code, ns, local)
    obratno = local["discover_vpnobratno_servers"]

    def combined(*, max_unique_hosts, progress_path, deadline):
        # Keep original listing/profile/CSV timeouts. Bound discovery as a whole
        # so a slow catalog cannot consume the entire shared run.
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
    ns["_geosite_sanitize_openvpn"] = sanitize_openvpn_file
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
