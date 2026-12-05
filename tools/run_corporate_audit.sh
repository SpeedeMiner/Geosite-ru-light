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
python3 tools/fetch_geoip_corporate.py "$tmp" geosite_RU_geoip_upstream.json
cp "$tmp/core.txt" core.txt
cp "$tmp/policy.tsv" policy.tsv

go build -o "$tmp/geosite-delta" ./tools/geosite-delta
inventory=()
: > "$tmp/research-inventory.txt"
if fetch https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/data/external-candidates.json "$tmp/inventory.json" &&
  "$tmp/geosite-delta" discovery-inventory "$tmp/inventory.json" "$input/geosite_RU.dat" \
    data/v11-external-domain-review.tsv "$tmp/unreviewed.txt"; then
  cat "$tmp/unreviewed.txt" >> "$tmp/research-inventory.txt"
else
  echo "Optional external inventory unavailable; processing the curated HTTPS seeds only." >&2
fi

# DigneZzZ is now advisory. Its failure cannot reduce production coverage.
if curl -fsSL --connect-timeout 4 --max-time 15 --max-filesize 16777216 \
  https://raw.githubusercontent.com/DigneZzZ/routing/main/v2ray/geosite.dat -o "$tmp/digne.dat" &&
  "$tmp/geosite-delta" research-feed "$tmp/digne.dat" "$tmp/digne.txt"; then
  cat "$tmp/digne.txt" >> "$tmp/research-inventory.txt"
else
  echo "Optional Digne research feed unavailable" >&2
fi
sort -u "$tmp/research-inventory.txt" -o "$tmp/research-inventory.txt"
inventory=(--inventory "$tmp/research-inventory.txt")
timeout 210s python3 tools/discover_corporate_domains.py \
  --seeds data/corporate_discovery_seeds.tsv --core-prefixes "$tmp/core.txt" \
  --asn-policy "$tmp/policy.tsv" --timeout 3 --max-candidates 200 --max-dns 60 \
  --max-inventory-dns 25 --workers 4 --max-ct 6 --ct-day "${CT_CYCLE_DATE:-$(date -u +%F)}" "${inventory[@]}" \
  --output geosite_RU_discovery_raw.tsv --status geosite_RU_discovery_status.json

"$tmp/geosite-delta" discovery-review geosite_RU_discovery_raw.tsv "$input/geosite_RU.dat" \
  data/v11-external-domain-review.tsv geosite_RU_discovered_candidates.md \
  geosite_RU_discovery_review_queue.tsv

python3 - <<'PYCODE'
import json
from pathlib import Path

status = json.loads(Path("geosite_RU_discovery_status.json").read_text())
state = status["collection_state"]
report = Path("geosite_RU_discovered_candidates.md")
title, rest = report.read_text().split("\n", 1)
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
