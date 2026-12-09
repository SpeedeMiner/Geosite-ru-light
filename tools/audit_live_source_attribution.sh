#!/usr/bin/env bash
# Isolated, read-only attribution against fresh inputs. No production files,
# caches, lock, or release approval manifests are changed.
set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git archive HEAD | tar -x -C "$work"
cd "$work"
unset GITHUB_OUTPUT
timeout 120s git clone --depth=1 https://github.com/v2fly/domain-list-community.git domain-list-community
python3 tools/fetch_geosite_sources.py
python3 - <<'PY'
import csv
with open("geosite_RU_source_fetch.tsv") as stream:
    rows=list(csv.DictReader(stream,delimiter="\t"))
assert len(rows)==10 and all(r["status"]=="fresh" for r in rows), "live audit requires fresh inputs"
PY
bash tools/build_geosite_dat.sh /tmp/ru-geosite-filter > "$work/live-build.log"
python3 tools/audit_source_attribution.py /tmp/ru-geosite-filter /tmp/geosite-delta "$OUTPUT_FILE" live "$root/geosite_RU_source_attribution_live.json" "$@"
