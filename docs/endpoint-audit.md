# Endpoint audit

The `endpoint-audit` command reads independent uTLS probe JSONL files and emits
JSON findings and proposed rules. It does not edit rules or authorize promotion.
Collect the same hosts from the verified RU VPN and the runner using the
`utls-probe` binary in each environment. Use the existing VPN admission and
interface binding for the RU collection. Keep the observations from the same
measurement window. The runner probe uses its own DNS profile.

On a platform where `geosite-delta` builds, run the following with paths to the
collected files.

```powershell
go run ./tools/geosite-delta endpoint-audit -ru ru.jsonl -runner runner.jsonl -rules ru-rules.txt -deny data/shared-infra-denylist.txt
```

The rules file uses `full:host` and `domain:host` lines. Only existing full
rules count towards the five-host threshold. A proposal also requires a
separately observed RU_ONLY apex. Public and private suffix boundaries and the
built-in shared-host exclusions apply. Review each proposal before any change
to the published rules. A parent rule covers unmeasured descendants.

For ASN comparison, pass `-asn` with a local JSON array of records containing
`prefix`, numeric `asn`, two-letter `country`, `verified` and `source`. Use
verified origin and country data with a traceable source. Longest-prefix
matches are used and conflicting origins remain unknown. Alternatively pass
`-core-dir` with the project corporate receipt directory containing
`geosite_RU_geoip_upstream.json`, `policy.tsv` and `core.txt`, together with
`-asn-countries` containing a JSON object keyed by numeric ASN strings, with
`country`, `verified` and `source` in each value. The corporate receipt is
validated before use. Corporate classification alone does not establish ASN
country. Uncovered addresses remain unknown.

`split_horizon_ru_asn` requires all RU answers to map to verified RU origins
and all runner answers to verified foreign origins, or a confirmed runner
NXDOMAIN. It strengthens an existing RU_ONLY finding. DNS differences alone
never authorize a rule. Missing explicit TLS/SAN fields in older observations
produce UNKNOWN in this audit.

Probe output retains `http`, `tls` and `tls_verified` and adds
`tls_ok`, `tls_san_match`, `http_status` and `waf_signature` when present.
Generic 403 responses and provider headers alone do not establish a geo-block.
