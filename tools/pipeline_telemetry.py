"""Non-authoritative, bounded operation counters for cycle artifacts only.

Count logical attempted operations at the instrumented call boundary, including
failed attempts and retries. These are not packet counts. CT/RDAP/WHOIS calls
are their own service operations, not counted again as HTTP/TLS/TCP here.
No counters may authorize or modify a verdict.
"""
from threading import Lock

REQUESTS=("dns","tcp","tls","http","ct","shodan","rdap","whois","canary")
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


def shard_operation_counts(path, manifest):
    """Only complete, identity-bound event streams count as measured."""
    import json
    try:
        files=list(path.rglob("pipeline-operation-counts.jsonl"))
        if len(files)!=1 or files[0].stat().st_size>1048576:
            return None
        events=[json.loads(line) for line in files[0].read_text().splitlines()]
        if not events or events[0]!=dict(event="begin",**{k:manifest[k] for k in ("source_run","source_sha","source_attempt")}) or events[-1]!={"event":"end"}:
            return None
        active=set(); seen=set(); reports=[]
        for row in events[1:-1]:
            ident=row["id"]
            if row["event"]=="start" and ident not in seen:
                active.add(ident); seen.add(ident)
            elif row["event"]=="finish" and ident in active:
                active.remove(ident); reports.append(row.get("operation_counts"))
            else:
                return None
        return combine(reports) if not active and reports else None
    except (OSError,ValueError,KeyError,TypeError):
        return None
