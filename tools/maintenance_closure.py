"""Independent report-only closure evidence; never a production verdict.

A shutdown notice, HTTP 410 alone, or a generic parking page is insufficient.
Require exact-host verified HTTPS, permanent HTTP 410, a visible shutdown
notice, and an independent strong DNS parking fingerprint on each RU exit.
"""
from datetime import date, timedelta
from urllib.parse import urlsplit

from parking_fingerprints import inspected_body, matches, page_markers
from parking_lifecycle import REGISTRY_SHA, utc
from weekly_vpn_classify import classify, valid_tls_trust

MARKERS={"shutdown_ru","icq_shutdown"}
DNS_FINGERPRINTS={"dns_ns":"registrar_parking_dns","dns_cname":"parking_cname"}


def observation(obs):
    try:
        if classify(obs)[0]!="UNKNOWN" or obs.get("error") or len(obs.get("hops",[]))!=1:
            return None
        h=obs["hops"][0]
        url=urlsplit(h["url"])
        if (url.scheme!="https" or url.hostname!=obs.get("host") or url.username is not None
                or url.password is not None or url.port not in (None,443)
                or url.path not in ("","/") or url.query or url.fragment
                or h["url"]!=obs.get("final_url")
                or h.get("error") or h.get("truncated") is not False
                or h.get("tcp") is not True or h.get("tls") is not True
                or not valid_tls_trust(h,required=True) or h.get("http")!=410
                or "html" not in (h.get("headers") or {}).get("content-type","").lower()
                or not inspected_body(h)):
            return None
        markers=sorted({s["id"] for s in page_markers(str(h.get("body_sample","")),str(h.get("title","")))
                        if s["id"] in MARKERS})
        dns=[]
        for category,fingerprint in DNS_FINGERPRINTS.items():
            values=h.get(category)
            if isinstance(values,list) and any(s["id"]==fingerprint and s["strength"]=="strong"
                                                for s in matches(category,values)):
                dns.append(category)
        if not markers or not dns:
            return None
        return {"registry_sha256":REGISTRY_SHA,"http_status":410,"markers":markers,
                "dns_categories":sorted(dns),"dns_fingerprints":sorted(DNS_FINGERPRINTS[c] for c in dns)}
    except (ValueError,TypeError,KeyError,AttributeError):
        return None


def valid_receipt(cycle,verify):
    if not verify(cycle,{"UNKNOWN"},True):
        return False
    try:
        if utc(cycle["checked_at"]).date()!=date.fromisoformat(cycle["cycle_key"]):
            return False
        for proof in cycle["asns"].values():
            c=proof["service_closed"]
            if (set(c)!={"registry_sha256","http_status","markers","dns_categories","dns_fingerprints"}
                    or c["registry_sha256"]!=REGISTRY_SHA or c["http_status"]!=410
                    or proof.get("http")!=410 or proof.get("error") is not None
                    or proof.get("first_tls_trust_store") not in {"system","russian_trusted_ca"}):
                return False
            markers=c["markers"]
            cats=c["dns_categories"]
            if (not isinstance(markers,list) or not markers or markers!=sorted(set(markers))
                    or not set(markers)<=MARKERS or not isinstance(cats,list) or not cats
                    or cats!=sorted(set(cats)) or not set(cats)<=DNS_FINGERPRINTS.keys()
                    or c["dns_fingerprints"]!=sorted(DNS_FINGERPRINTS[k] for k in cats)):
                return False
        return True
    except (ValueError,TypeError,KeyError,AttributeError):
        return False


def current_streak(row,cycle,verify):
    """Two distinct consecutive published 9-day cycles; no State status changes."""
    receipts=row.get("failure_receipts",[])[-2:]
    try:
        if (row.get("last_status")!="UNKNOWN" or row.get("cycle_key")!=cycle
                or len(receipts)!=2 or not all(valid_receipt(c,verify) for c in receipts)):
            return None
        a,b=receipts
        if (str(a["run_id"])==str(b["run_id"])
                or b["cycle_key"]!=cycle or str(b["run_id"])!=str(row["last_run_id"])
                or set(map(str,row["last_asns"]))!=set(b["asns"])
                or date.fromisoformat(b["cycle_key"])-date.fromisoformat(a["cycle_key"])!=timedelta(days=9)
                or utc(b["checked_at"])-utc(a["checked_at"])<timedelta(hours=20)):
            return None
        return receipts
    except (ValueError,TypeError,KeyError,AttributeError):
        return None
