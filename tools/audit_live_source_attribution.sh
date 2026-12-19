#!/usr/bin/env bash
# Isolated, read-only attribution against fresh inputs. No production files,
# caches, lock, or release approval manifests are changed.
set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git archive HEAD | tar -x -C "$work"
cd "$work"
unset GITHUB_OUTPUT GEOSITE_INPUT_DIAGNOSTICS GEOSITE_LOCKED_SNAPSHOT_DIR GEOSITE_DURABLE_INPUT_DIR
timeout 120s git clone --depth=1 https://github.com/v2fly/domain-list-community.git domain-list-community
/tmp/geosite-delta source-fetch configured
/tmp/geosite-delta source-fetch require-fresh geosite_RU_source_fetch.tsv
GEOSITE_CATEGORY_DELTA=/tmp/geosite-delta bash tools/build_geosite_dat.sh /tmp/ru-geosite-filter > "$work/live-build.log"
/tmp/geosite-delta attribution audit /tmp/ru-geosite-filter /tmp/geosite-delta "${OUTPUT_FILE:-geosite_RU.dat}" live "$root/geosite_RU_source_attribution_live.json" "$@"
