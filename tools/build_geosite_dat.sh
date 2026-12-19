#!/usr/bin/env bash
# Shared build path for CI and an offline replay from verified local inputs.
set -euo pipefail

filter="${1:?compiled ru-geosite-filter path required}"
export CATEGORY_FILE="${CATEGORY_FILE:-geosite_RU_categories.txt}"
export HYDRA_APPEND_FILE="${HYDRA_APPEND_FILE:-geosite_RU_hydra_appended_categories.txt}"
export RU_APPROVED_MANIFEST="${RU_APPROVED_MANIFEST:-data/v11-approved-effective-ru.txt}"
export RU_SUPPRESSED_ROOTS_REPORT="${RU_SUPPRESSED_ROOTS_REPORT:-geosite_RU_suppressed_roots.tsv}"
output="${OUTPUT_FILE:-geosite_RU.dat}"
new_sources="${NEW_SOURCES_REPORT_FILE:-geosite_RU_new_sources.txt}"
merged="$(mktemp)"
research_only_placeholder="$(mktemp)"
delta_dir=""
trap 'rm -f "$merged" "$research_only_placeholder"; if [[ -n "$delta_dir" ]]; then rm -rf "$delta_dir"; fi' EXIT

delta="${GEOSITE_CATEGORY_DELTA:-}"
if [[ -z "$delta" && -v GEOSITE_INPUT_DELTA ]]; then
  delta="$GEOSITE_INPUT_DELTA"
  [[ "$delta" = /* && -f "$delta" && -x "$delta" ]] || { echo "GEOSITE_INPUT_DELTA must be an executable absolute file path" >&2; exit 1; }
fi
if [[ -z "$delta" ]]; then
  delta_dir="$(mktemp -d)"
  delta="$delta_dir/geosite-delta"
  go build -mod=readonly -o "$delta" ./tools/geosite-delta
fi
"$delta" category-graph generate domain-list-community/data "$CATEGORY_FILE" "$HYDRA_APPEND_FILE"
test -s "$CATEGORY_FILE"
test -s "$HYDRA_APPEND_FILE"
test -s v2fly-corporate-extra-domains.txt
cat "${LOCAL_RU_INPUT_FILE:-local/ru.txt}" v2fly-corporate-extra-domains.txt > "$merged"

"$filter" build \
  "${INPUT_FILE:-source-geosite.dat}" \
  "${HYDRA_INPUT_FILE:-hydra-geosite.dat}" \
  "${GRIMBIRD_INPUT_FILE:-grimbird-geosite.dat}" \
  "${MVR_INPUT_FILE:-mvrvntn-geosite.dat}" \
  "${YULARZHI_INPUT_FILE:-yularzhi-geosite.dat}" \
  "${KIRILL_INPUT_FILE:-kirill-geosite.dat}" \
  "$research_only_placeholder" \
  "${DAVOYAN_LEGACY_INPUT_FILE:-davoyan-category-ru-legacy.txt}" \
  "$CATEGORY_FILE" "$HYDRA_APPEND_FILE" "$merged" \
  "${LOCAL_BLOCK_INPUT_FILE:-local/block.txt}" \
  "${W1ZARDZ_RU_DIRECT_INPUT_FILE:-w1zardz-ru-direct-domains.txt}" \
  "${KYORESUAS_RU_STANDARD_INPUT_FILE:-kyoresuas-ru-standard-domains.txt}" \
  "$new_sources" "$output"
"$filter" validate "$output" "$HYDRA_APPEND_FILE"
test -s "$new_sources"
