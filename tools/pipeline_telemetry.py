"""Non-authoritative, bounded operation counters for cycle artifacts only.

Count logical attempted operations at the instrumented call boundary, including
failed attempts and retries. These are not packet counts. CT/RDAP/WHOIS calls
are their own service operations, not counted again as HTTP/TLS/TCP here.
No counters may authorize or modify a verdict.
"""
from threading import Lock

REQUESTS=("dns","tcp","tls","http","ct","rdap","whois","canary")
FIELDS=REQUESTS+("cache_hits","cache_lookups")
NOT="NOT_INSTRUMENTED"


class Counters:
    def __init__(self):
        self.lock=Lock()
        self.values={k:0 for k in FIELDS}
        self.missing=set()

    def add(self,key,count=1):
        if key not in FIELDS or type(count) is not int or count<0:
            raise ValueError("invalid telemetry count")
        with self.lock:
            self.values[key]+=count

    def incomplete(self,keys=FIELDS):
        with self.lock:
            self.missing.update(keys)

    def merge(self,report):
        with self.lock:
            for k in FIELDS:
                v=report.get(k) if isinstance(report,dict) else None
                if type(v) is int and v>=0:
                    self.values[k]+=v
                else:
                    self.missing.add(k)

    def snapshot(self):
        with self.lock:
            return {k:NOT if k in self.missing else v for k,v in self.values.items()}


def combine(reports):
    counts=Counters()
    for report in reports:
        counts.merge(report)
    return counts.snapshot()


# Separate worker process = separate instance. Never serialize this to State.
COUNTERS=Counters()
