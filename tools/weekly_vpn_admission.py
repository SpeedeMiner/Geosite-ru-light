"""Fail-closed local admission hook for the hash-validated, pinned VPN transport.

The research adapter validates upstream files before attach(). The upstream
run function has no pre-quota callback after exit metadata corroboration.
Insert exactly one bounded callback at that point in its in-memory function;
never modify the checked-out upstream, firewall, routes or time budgets.
A changed source layout fails closed rather than silently accepting exits.
"""
from collections import Counter
from ipaddress import ip_address
import inspect
import textwrap

ANCHOR = '                                        provider.update({\n                                            "EXIT_IP": exit_info["ip"],'
QUOTA = 'connection_counts["connected_ru_exit"] += 1'
GATE = (
    '                                        call_with_wall_clock_timeout(\n'
    '                                            lambda: _geosite_admission_gate(exit_info),\n'
    '                                            _bounded_remaining_seconds(attempt_deadline - 4.0, 40.0, minimum=3.0),\n'
    '                                        )\n'
)

def inject_gate(source):
    if source.count(ANCHOR)!=1 or source.count(QUOTA)!=1 or source.index(ANCHOR)>source.index(QUOTA):
        raise ValueError("pinned VPN admission layout changed")
    if 'exit_info["asn_conflict"] = exit_asn_conflict' not in source[:source.index(ANCHOR)]:
        raise ValueError("VPN admission hook must follow ASN corroboration")
    return source.replace(ANCHOR,GATE+ANCHOR,1)

def install_admission_gate(transport,gate):
    original=transport.run
    source=textwrap.dedent(inspect.getsource(original))
    namespace=original.__globals__
    if "_geosite_admission_gate" in namespace:
        raise ValueError("duplicate VPN admission hook")
    patched=inject_gate(source)
    namespace["_geosite_admission_gate"]=gate
    local={}
    exec(compile(patched,inspect.getsourcefile(original) or "<pinned-vpn-gate>","exec"),namespace,local)
    transport.run=local["run"]

def validate_batch(asn,probe,scan,check):
    pre=check(probe,asn,"pre")
    if pre["status"]!="HEALTHY":
        raise ValueError("VPN_EXIT_DEGRADED pre")
    observations=scan()
    post=check(probe,asn,"post")
    if post["status"]!="HEALTHY":
        raise ValueError("VPN_EXIT_DEGRADED post")
    # No observations leave this function if either canary fails, including
    # a negative-only batch: HTTP success is not a condition of admission.
    return observations,pre,post

class ExitAdmission:
    """Only healthy, complete batches reserve a public RU exit IP and ASN."""

    def __init__(self, excluded=()):
        self.excluded=frozenset(int(asn) for asn in excluded)
        self.asns=set()
        self.ips=set()
        self.skipped=Counter()

    def measure(self, info, probe, scan, check):
        asn=int(info.get("asn") or 0)
        address=ip_address(info["ip"])
        if (info.get("country")!="RU" or info.get("asn_conflict") is not False
                or asn<=0 or info.get("verified_by_sources",0)<2
                or address.version!=4 or not address.is_global or address.is_multicast):
            raise ValueError("VPN exit verification failed")
        if asn in self.excluded or asn in self.asns or str(address) in self.ips:
            self.skipped[asn]+=1
            raise ValueError(f"GeoSite exit AS{asn} excluded or already accepted")
        observations,pre,post=validate_batch(asn,probe,scan,check)
        # Failed attempts reserve neither ASN nor IP. A subsequent VPN
        # endpoint in the same ASN may be retried; two accepted exits must
        # still have distinct ASN and IP. Upstream quota follows this gate.
        self.asns.add(asn)
        self.ips.add(str(address))
        return asn,str(address),observations,pre,post
