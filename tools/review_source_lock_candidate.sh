#!/usr/bin/env bash
set -euo pipefail

bin="${1:?candidate tool directory required}"
release_url="https://github.com/${GITHUB_REPOSITORY}/releases/download"
candidate="$OUTPUT_FILE"
rolling="$bin/current-geosite_RU.dat"
floor="$bin/floor-geosite_RU.dat"
safe_rules="$bin/safe-ru-rules.txt"
external="$bin/external-candidates.jsonl"
gate_report="$bin/source-lock-semantic-delta.md"
rm -f -- "$gate_report"

stage='Candidate toolchain build'
report_failure() {
  local status=$?
  if (( status != 0 )); then
    printf '\n%s failed (exit %d). Manual review required.\n' "$stage" "$status"
  fi
}
trap report_failure EXIT

# The candidate runs in a linked worktree; Go's VCS discovery expects a .git directory.
go build -mod=readonly -buildvcs=false -o "$bin/geosite-delta" ./tools/geosite-delta
go build -mod=readonly -buildvcs=false -o "$bin/ru-geosite-filter" ./tools/ru-geosite-filter

stage='prepare-configured --require-durable'
"$bin/geosite-delta" reviewed-tree prepare-configured --require-durable

stage='Candidate DAT build and validation'
GEOSITE_CATEGORY_DELTA="$bin/geosite-delta" bash tools/build_geosite_dat.sh "$bin/ru-geosite-filter"

stage='Rolling and floor reference download and checksum verification'
curl -fsSL --retry 3 --connect-timeout 15 --max-time 90 \
  "$release_url/latest-optimized/geosite_RU.dat" -o "$rolling"
curl -fsSL --retry 3 --connect-timeout 15 --max-time 30 \
  "$release_url/latest-optimized/geosite_RU.dat.sha256sum" -o "$rolling.sha256sum"
current_sha="$(awk 'NR==1 {print $1}' "$rolling.sha256sum")"
[[ "$current_sha" =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$current_sha" "$rolling" | sha256sum -c --strict
curl -fsSL --retry 3 --connect-timeout 15 --max-time 90 \
  "$release_url/$RELEASE_FLOOR_TAG/geosite_RU.dat" -o "$floor"
printf '%s  %s\n' "$RELEASE_FLOOR_SHA256" "$floor" | sha256sum -c --strict

stage='Candidate source-lock and routing assertion review'
review_result=0
"$bin/geosite-delta" source-lock-review "$rolling" "$candidate" "$safe_rules" "$external" || review_result=$?
assertion_result=0
"$bin/geosite-delta" dat-assertions --dat "$candidate" --assertions tests/routing_assertions.yaml || assertion_result=$?
if [[ "$review_result" != 0 || "$assertion_result" != 0 ]]; then
  exit 1
fi

stage='Approval manifest and research queue update'
if [[ -s "$safe_rules" ]]; then
  manifest_tmp="$(mktemp)"
  grep '^#' "$RU_APPROVED_MANIFEST" > "$manifest_tmp" || true
  { grep -v '^#' "$RU_APPROVED_MANIFEST" || true; cat "$safe_rules"; } \
    | sed '/^[[:space:]]*$/d' | sort -u >> "$manifest_tmp"
  mv "$manifest_tmp" "$RU_APPROVED_MANIFEST"
fi
if [[ -s "$external" ]]; then
  "$bin/geosite-delta" import-candidates \
    --queue data/research-queue.tsv --dat "$rolling" \
    --reviews "$RU_REVIEW_DECISIONS" --denylist data/shared-infra-denylist.txt \
    --local-ru local/ru.txt --local-block local/block.txt --input "$external"
fi

stage='Protected TLD retirement invariant'
retired="$(jq -r '.domains | keys[]' data/retired-domains.json)"
if grep -E '(^|\.)(ru|su|рф|xn--p1ai)$' <<< "$retired" >/dev/null; then
  echo 'retired-domains.json contains a protected TLD.'
  exit 1
fi

stage='release-check against rolling and floor'
gate_result=0
"$bin/geosite-delta" release-check "$rolling" "$floor" "$candidate" "$gate_report" \
  "$RU_APPROVED_MANIFEST" "$RU_REVIEW_DECISIONS" || gate_result=$?
if [[ -s "$gate_report" ]]; then
  cat "$gate_report"
fi
if (( gate_result != 0 )); then
  exit "$gate_result"
fi
echo 'Candidate passed release-check against rolling and floor.'
