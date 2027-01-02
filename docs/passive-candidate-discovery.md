# Audit candidate discovery

All outputs remain research evidence. These commands write only the specified
discovery TSV and cannot publish rules or modify a DAT. Existing review decisions,
compiled coverage, compact roots and retirement exclusions are respected for new
entries. An optional shared-infrastructure denylist further filters intake.

## Probe observations

The `utls-probe -discover-passive` flag adds `discovered_sans`,
`discovered_cnames` and `discovered_redirect_host` to JSONL results. It uses
existing TLS certificates, DNS replies and 301/302 locations. It performs no
additional lookups or requests. Wildcard SANs are reduced to their literal
suffix for audit, and certificates spanning more than 50 registrable domains
are discarded. CNAME chains are bounded to 16 links. System resolution may
expose only the canonical name. Redirects are observed even when the existing
probe declines to follow them.

Feed the saved JSONL to the intake command. The example paths are placeholders.

```powershell
go run ./tools/geosite-delta passive-probe -input probe.jsonl -queue audit.tsv -dat geosite_RU.dat -reviews data/v11-external-domain-review.tsv -denylist data/shared-infra-denylist.txt
go run ./tools/geosite-delta import-candidates -input external.jsonl -queue audit.tsv -dat geosite_RU.dat -reviews data/v11-external-domain-review.tsv -denylist data/shared-infra-denylist.txt
```

External input has one object per line, for example
`{"domain":"https://example.com:443/","source":"android_apk","app_id":"org.example.app","evidence":"manifest reference"}`.
Malformed records are counted and skipped. Valid names are normalized with IDNA.
Repeated imports merge evidence into the existing eight-column discovery TSV.

## DNS scoring

Scoring is a separate, explicitly requested network operation. It resolves
CNAME, registrable-domain NS and A/AAAA records with a per-candidate timeout.
Supply verified prefix data for ASN scoring.

```powershell
go run ./tools/geosite-delta score-candidates -queue audit.tsv -dat geosite_RU.dat -reviews data/v11-external-domain-review.tsv -asn verified-prefixes.json -limit 200 -timeout 5s
```

The ASN JSON is an array of records with `prefix`, numeric `asn`, `country`,
`verified` and `source`, as accepted by the endpoint audit. Alternatively supply
both `-asn-policy` and `-asn-prefixes` using the existing ASN discovery inventory.
Only verified RU records with a source or unique CORE_CORPORATE origins count.
Shodan InternetDB findings can be imported as external evidence. They do not
replace verified ASN data.

The tags `ru_cdn_cname`, `ru_dns_ns` and `non_ru_tld_in_ru_asn` contribute
20, 10 and 100 points respectively. The queue is ordered by score, then domain.
The final tag excludes .ru, .рф and .su. DNS and hosting signals are hints for
manual review. Use the existing `discovery-review` command to generate the
review report from the eight-column TSV.

## Discovery source priority (6-tier)

Intake and triage order sources using the 6-tier priority defined in
[discovery_priority.go](../tools/geosite-delta/discovery_priority.go):

1. `Geoip-ru-server` (corporate ASN/prefixes)
2. Official APIs (`official_endpoints`)
3. CT / TLS SAN (`discover-san`, `corporate-ct`)
4. HTML / CSP (`discover-deps`)
5. RuStore (`discover-apk`, `discover-ip-leaks`)
6. CrUX / Tranco and external feeds (`discover-crux`, `discover-feeds`)

## Candidate triage and filter fixes (`#293`)

The read-only `triage-candidates` command classifies queued candidates against
current DAT coverage, local lists, review decisions, denylist, and State
(`schema v3` envelope):

```powershell
go run ./tools/geosite-delta triage-candidates -queue data/research-queue.tsv -dat geosite_RU.dat -reviews data/v11-external-domain-review.tsv -denylist data/shared-infra-denylist.txt -state domain-verification-state.json
```

During the `#293` triage of 240 queued candidates, `0` remained without a
reason, `7` stale/non-production hosts were removed, and `233` were prioritized
and sorted into `data/research-queue.tsv`. Accompanying filter fixes handle
State `schema v3`, UTF-8 BOM stripping, `devNN` non-prod host filtering, and
preserving `.pro` domains in the APK extractor
([discover_apk.go](../internal/discovery/discover_apk.go)).

## Autonomous queue maintenance and re-import guard (`#295`)

- `import-candidates --prune-only` runs automatic queue cleanup and
  deduplication in `discover-candidates.yml` and `discover-rustore.yml`.
- `--retired data/retired-domains.json` blocks re-importing previously retired
  domains unless their registry entry has `status == "restored"`.

The protected reviewed store requires Linux. On other platforms its write
operations fail closed. Audit candidate commands run natively on Windows.
