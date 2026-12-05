"""Conservative classification of bounded uTLS evidence; no rule authorization."""
import re
from urllib.parse import urlsplit

SUCCESS = frozenset(("ALIVE_RU", "INFRA_EXPECTED"))
FAILURE = frozenset(("UNKNOWN", "DEAD"))
BLOCK = re.compile(r"not available in (?:your|this) (?:country|region)|unavailable in (?:your|this) (?:country|region)|(?:access|service|content) (?:is )?(?:blocked|restricted|prohibited) (?:in|from) (?:your|this) (?:country|region)|доступ (?:ограничен|запрещ[её]н)|недоступ[а-яё]* в (?:вашем|вашей|этом) (?:регионе|стране)|error\s*1020|cf-chl-|cloudflare ray id.*access denied|checking your browser|verify (?:that )?you are human|(?:qrator|ddos-guard|stormwall).{0,100}(?:blocked|captcha|challenge|access denied)|(?:blocked|captcha|challenge|access denied).{0,100}(?:qrator|ddos-guard|stormwall)|единый реестр запрещенных|роскомнадзор.{0,100}заблок|access to (?:this|the) resource (?:is )?blocked", re.I|re.S)
PARK = re.compile(r"domain (?:is )?for sale|buy this domain|domain has expired|this domain is parked|домен прода[её]тся|домен припаркован|срок регистрации домена ист[её]к|default web site page|welcome to nginx|apache2 debian default page",re.I)
ERROR_PAGE = re.compile(r"^(?:access denied|forbidden|service unavailable|bad gateway|not found|error|attention required|страница не найдена|доступ запрещ[её]н)(?:\s*[!:.–-]|\s*$)",re.I)
BLOCK_PATH = re.compile(r"(?:^|/)(?:blocked|unavailable|geo(?:-?blocked|-?restriction)?|access-denied|country-blocked)(?:/|$)",re.I)
SERVICE_CODES = {401,403,404,405,421,426}

def classify(evidence):
    if not isinstance(evidence, dict):
        return "UNKNOWN", "missing_evidence"
    hops = evidence.get("hops")
    if not isinstance(hops, list) or not hops or len(hops)>4:
        return "UNKNOWN", "missing_hops"
    for h in hops:
        if not isinstance(h, dict):
            return "UNKNOWN", "malformed_hop"
        headers = h.get("headers") or {}
        if not isinstance(headers,dict):
            return "UNKNOWN", "malformed_headers"
        if not h.get("tls_verified"):
            continue
        title = str(h.get("title",""))
        body = str(h.get("body_sample",""))[:32768]
        location = str(headers.get("location",""))
        try:
            location_path = urlsplit(location).path
        except ValueError:
            return "UNKNOWN", "invalid_redirect_location"
        if (h.get("http")==451 or BLOCK.search(title+"\n"+body)
                or re.fullmatch(r"just a moment(?:\.{3}|…)?",title.strip(),re.I)
                or headers.get("cf-mitigated","").lower()=="challenge"
                or BLOCK_PATH.search(location_path)):
            return "GEO_OR_WAF_BLOCKED", "explicit_block_or_challenge"
        if PARK.search(title+"\n"+body):
            return "UNKNOWN", "parking_or_default"
    h = hops[-1]
    if evidence.get("error") or h.get("error"):
        error=str(evidence.get("error") or h.get("error"))
        return ("DEAD" if error=="tcp_refused" else "UNKNOWN"), error
    if not all(x.get("tls_verified") is True and x.get("tcp") is True and x.get("tls") is True for x in hops):
        return "UNKNOWN", "tls_not_verified"
    status = h.get("http")
    if type(status) is not int:
        return "UNKNOWN", "missing_http_status"
    headers = h.get("headers") or {}
    body = str(h.get("body_sample","")).strip()
    title = str(h.get("title","")).strip()
    ctype = str(headers.get("content-type","")).lower()
    if str(headers.get("content-encoding","")).lower() not in ("","identity"):
        return "UNKNOWN", "uninspected_encoded_body"
    grpc = ctype.startswith("application/grpc") and bool(headers.get("grpc-status"))
    auth = status==401 and bool(headers.get("www-authenticate"))
    # A JSON content-type alone is not identity. Require a structured
    # service error plus independent core-prefix evidence, or a protocol
    # specific authentication/gRPC signal. A CDN/WAF header alone is never proof.
    structured = False
    if ctype.startswith("application/json") and body and not h.get("truncated"):
        import json
        try:
            obj = json.loads(body)
            structured = isinstance(obj,dict) and bool(set(obj)&{"error","code","message","status"})
        except (ValueError,TypeError):
            pass
    ru_core = bool((h.get("ru_prefixes") or {}).get(h.get("ip")))
    host=str(evidence.get("host",""))
    service_hint=host.split(".",1)[0] in {"api","cdn","static","assets","media","auth","push","grpc"}
    service_type=ctype.startswith(("application/json","application/grpc","application/octet-stream","image/","text/css","application/javascript"))
    empty_service=not body and service_hint and service_type and ru_core
    if (status in SERVICE_CODES or status==204 or (200<=status<300 and not body)) and (grpc or auth or (structured and ru_core) or empty_service):
        return "INFRA_EXPECTED", "protocol_service_identity"
    if 200<=status<300 and body and not ERROR_PAGE.search(title) and not structured:
        return "ALIVE_RU", "verified_nonempty_content"
    # A generic 403/404, a redirect not followed to verified content, or
    # an empty page is ambiguous even on an RU prefix.
    return "UNKNOWN", "ambiguous_http"
