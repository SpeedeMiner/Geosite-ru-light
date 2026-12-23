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
timeout 265s "$GEOSITE_INPUT_DELTA" corporate-discover \
  --seeds data/corporate_discovery_seeds.tsv --core-prefixes "$tmp/core.txt" \
  --asn-discovery "$GEOSITE_INPUT_DELTA" --asn-prefixes "$tmp/company-prefixes.txt" \
  --asn-reviews data/v11-external-domain-review.tsv \
  --asn-policy "$tmp/policy.tsv" --timeout 3 --max-candidates 200 --max-dns 60 \
  --max-inventory-dns 25 --workers 4 --max-ct 6 --max-shodan 12 --ct-day "${CT_CYCLE_DATE:-$(date -u +%F)}" "${inventory[@]}" \
  --covered-dat "$input/geosite_RU.dat" \
  --output geosite_RU_discovery_raw.tsv --status geosite_RU_discovery_status.json \
  --graph geosite_RU_discovery_graph.json --discovery-state "${DISCOVERY_STATE_PATH:-geosite_RU_discovery_state.json}"

"$GEOSITE_INPUT_DELTA" discovery-review geosite_RU_discovery_raw.tsv "$input/geosite_RU.dat" \
  data/v11-external-domain-review.tsv geosite_RU_discovered_candidates.md \
  geosite_RU_discovery_review_queue.tsv

"$GEOSITE_INPUT_DELTA" corporate-audit-report
