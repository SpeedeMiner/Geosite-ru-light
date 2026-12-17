#!/usr/bin/env bash
# Optional, read-only public metadata collection for human review.
set -euo pipefail

input="${1:-.corporate-audit-input}"
(
  cd "$input"
  sha256sum --check --strict geosite_RU.dat.sha256sum
)

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fetch() {
  curl -fsSL --retry 1 --connect-timeout 12 --max-time 30 --max-filesize 2097152 "$1" -o "$2"
}
rm -f geosite_RU_geoip_upstream.json
go build -o "$tmp/fetch-geoip-corporate" ./tools/fetch-geoip-corporate
"$tmp/fetch-geoip-corporate" "$tmp" geosite_RU_geoip_upstream.json
cp "$tmp"/{core.txt,policy.tsv,company-asns.txt,company-manifest.tsv,company-prefixes.txt} .

if [[ ! -v GEOSITE_INPUT_DELTA ]]; then
  go build -o "$tmp/geosite-delta" ./tools/geosite-delta
  export GEOSITE_INPUT_DELTA="$tmp/geosite-delta"
fi
[[ "$GEOSITE_INPUT_DELTA" = /* && -f "$GEOSITE_INPUT_DELTA" && -x "$GEOSITE_INPUT_DELTA" ]]
inventory=()
inventory_complete=1
: > "$tmp/research-inventory.txt"
if fetch https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/data/external-candidates.json "$tmp/inventory.json" &&
  "$GEOSITE_INPUT_DELTA" discovery-inventory "$tmp/inventory.json" "$input/geosite_RU.dat" \
    data/v11-external-domain-review.tsv "$tmp/unreviewed.txt"; then
  cat "$tmp/unreviewed.txt" >> "$tmp/research-inventory.txt"
else
  inventory_complete=0
  echo "Optional external inventory unavailable; processing the curated HTTPS seeds only." >&2
fi

# DigneZzZ is now advisory. Its failure cannot reduce production coverage.
if curl -fsSL --connect-timeout 4 --max-time 15 --max-filesize 16777216 \
  https://raw.githubusercontent.com/DigneZzZ/routing/main/v2ray/geosite.dat -o "$tmp/digne.dat" &&
  "$GEOSITE_INPUT_DELTA" research-feed "$tmp/digne.dat" "$tmp/digne.txt"; then
  cat "$tmp/digne.txt" >> "$tmp/research-inventory.txt"
else
  inventory_complete=0
  echo "Optional Digne research feed unavailable" >&2
fi
sort -u "$tmp/research-inventory.txt" -o "$tmp/research-inventory.txt"
inventory=(--inventory "$tmp/research-inventory.txt")
if [[ "$inventory_complete" != 1 ]]; then inventory+=(--no-advance-inventory); fi
timeout 265s python3 tools/discover_corporate_domains.py \
  --seeds data/corporate_discovery_seeds.tsv --core-prefixes "$tmp/core.txt" \
  --asn-discovery "$GEOSITE_INPUT_DELTA" --asn-prefixes "$tmp/company-prefixes.txt" \
  --asn-reviews data/v11-external-domain-review.tsv \
  --asn-policy "$tmp/policy.tsv" --timeout 3 --max-candidates 200 --max-dns 60 \
  --max-inventory-dns 25 --workers 4 --max-ct 6 --ct-day "${CT_CYCLE_DATE:-$(date -u +%F)}" "${inventory[@]}" \
  --covered-dat "$input/geosite_RU.dat" \
  --output geosite_RU_discovery_raw.tsv --status geosite_RU_discovery_status.json \
  --graph geosite_RU_discovery_graph.json --discovery-state "${DISCOVERY_STATE_PATH:-geosite_RU_discovery_state.json}"

"$GEOSITE_INPUT_DELTA" discovery-review geosite_RU_discovery_raw.tsv "$input/geosite_RU.dat" \
  data/v11-external-domain-review.tsv geosite_RU_discovered_candidates.md \
  geosite_RU_discovery_review_queue.tsv

PYTHONPATH=tools python3 - <<'PYCODE'
import json
from augment_weekly_vpn_plan import core_snapshot
from build_domain_research_queue import corporate_candidates, corporate_admission_summary
from discover_corporate_domains import read_policy
from pathlib import Path

status = json.loads(Path("geosite_RU_discovery_status.json").read_text())
state = status["collection_state"]
asn = status["asn_discovery"]
print("ASN_DISCOVERY " + json.dumps({"observed_asns_before_sampling":len(asn["observed_before_sampling"]),
    "unobserved_asns_before_sampling":len(asn["unobserved"]), "selected_asns":len(asn["selected_asns"]),
    "admitted":asn["admitted"], "dns":asn["dns"], "errors":asn["errors"]}, sort_keys=True))
proof = core_snapshot(Path("."))
if proof is None:
    raise ValueError("missing corporate CORE proof")
queue = corporate_candidates(Path("geosite_RU_discovery_review_queue.tsv"),
                             core_snapshot=proof, policy=read_policy(Path("policy.tsv")))
print("CORPORATE_RESEARCH_ADMISSION " + json.dumps(corporate_admission_summary(queue), sort_keys=True))
print("CORPORATE_COLLECTION_STATUS " + json.dumps({"state":state,
    "covered_dns_skipped":status["covered_dns_skipped"],
    "compact_roots_skipped":status["compact_roots_skipped"],
    "reviewed_policy_skipped":status["reviewed_policy_skipped"],
    "errors":status["errors"]}, sort_keys=True))
report = Path("geosite_RU_discovered_candidates.md")
title, rest = report.read_text().split("\n", 1)
rest = (f"**Excluded before candidate ranking/DNS: {status['compact_roots_skipped']} "
        f"unique compact-root names; {status['covered_dns_skipped']} unique names already in RU/BLOCK; "
        f"{status['reviewed_policy_skipped']} reviewed exclusions.**\n\n" + rest)
warnings = status.get("ct_warnings", [])
if warnings:
    note = ("**CT unavailable for " + str(len(warnings)) +
            " seed queries; verified SAN/seed and other observations retained.**")
    rest = note + "\n\n" + rest
    for warning in warnings:
        print("::warning::" + warning["seed"] + ": " + warning["error"])
if state != "complete":
    successes = status["seeds_successful"]
    total = status["seeds_configured"]
    note = (f"**Collection incomplete. {successes}/{total} curated HTTPS seeds returned "
            "verified metadata. An empty queue is not evidence of complete coverage.**")
    rest = note + "\n\n" + rest
report.write_text(f"{title}\n\n{rest}")
PYCODE
