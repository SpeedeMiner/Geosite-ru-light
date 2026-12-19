"""Local fixes for the hash-pinned upstream metadata and nested timeout helpers."""
import hashlib
import inspect
import math
from pathlib import Path
import signal
import textwrap
import threading
import time

UPSTREAM_SHA256="822339eb26925e8142256027a2124e4211b6acbca284275d4877830002bd1c66"
ASN_ANCHOR='    merged = dict(first)\n    merged["asn"] = next((item["asn"] for item in observations if item["asn"]), 0)'


def inject_consensus(source):
    if source.count(ASN_ANCHOR)!=1:
        raise ValueError("pinned VPN ASN consensus layout changed")
    return source.replace(ASN_ANCHOR,
        '    if len({item["asn"] for item in observations if item["asn"]}) > 1:\n'
        '        raise ProbeError("independent IP metadata services disagree on exit ASN")\n'
        + ASN_ANCHOR,1)


class NestedDeadline:
    """One main-thread SIGALRM owner; nested phases cannot extend parent caps.

    Exceptions remain TimeoutError for the pinned transport's error handlers.
    Check absolute deadlines before and after each callback, including callbacks
    that catch an inner timeout. An active external alarm is not ours to replace.
    """
    def __init__(self):
        self.deadlines=[]

    def __call__(self, callback, timeout):
        if (threading.current_thread() is not threading.main_thread()
                or not math.isfinite(timeout) or timeout<=0):
            raise ValueError("invalid main-thread wall-clock deadline")
        now=time.monotonic()
        deadline=min(now+timeout,self.deadlines[-1]) if self.deadlines else now+timeout
        if deadline<=now:
            raise TimeoutError("parent wall-clock deadline exhausted")
        outer=not self.deadlines
        if outer:
            previous=signal.getsignal(signal.SIGALRM)
            delay,interval=signal.getitimer(signal.ITIMER_REAL)
            if delay or interval:
                raise ValueError("unexpected external wall-clock timer")
            def expired(_signum,_frame):
                raise TimeoutError("VPN wall-clock deadline exhausted")
            signal.signal(signal.SIGALRM,expired)
        self.deadlines.append(deadline)
        try:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError("VPN wall-clock deadline exhausted")
            signal.setitimer(signal.ITIMER_REAL,remaining)
            result=callback()
            if time.monotonic()>=deadline:
                raise TimeoutError("VPN wall-clock deadline exhausted")
            return result
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            self.deadlines.pop()
            if outer:
                signal.signal(signal.SIGALRM,previous)
            else:
                # Re-arm the parent, including a pending expired parent, only
                # after the inner stack frame is removed.
                signal.setitimer(signal.ITIMER_REAL,max(0.001,self.deadlines[-1]-time.monotonic()))


def install(transport):
    """Called after the adapter's existing pinned-file/namespace validation."""
    path=Path(inspect.getsourcefile(transport.ip_metadata))
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=UPSTREAM_SHA256:
        raise ValueError("VPN transport hash mismatch")
    ns=transport.ip_metadata.__globals__
    if "_geosite_transport_guards" in ns:
        raise ValueError("duplicate VPN transport guards")
    source=inject_consensus(textwrap.dedent(inspect.getsource(transport.ip_metadata)))
    local={}
    exec(compile(source,str(path),"exec"),ns,local)
    ns["ip_metadata"]=local["ip_metadata"]
    ns["call_with_wall_clock_timeout"]=NestedDeadline()
    ns["_geosite_transport_guards"]=True
    from weekly_vpn_tunnel import install as install_tunnel
    install_tunnel(transport)
