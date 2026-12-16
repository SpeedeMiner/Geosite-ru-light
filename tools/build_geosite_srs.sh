#!/usr/bin/env bash
# Use the same pinned compiler for CI and reproducible recovery.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# Reuse an explicitly supplied binary built from the caller's exact source.
# Standalone invocations retain the original local build path.
delta=""
if [[ "${1:-}" == --delta ]]; then
  delta="${2:?path to compiled geosite-delta required}"
  [[ "$delta" == */* && -f "$delta" && -x "$delta" ]] || { echo "invalid geosite-delta executable: $delta" >&2; exit 1; }
  shift 2
fi
compiler_dir="$(mktemp -d)"
trap 'rm -rf "$compiler_dir"' EXIT
version=1.14.9
archive="sing-box-${version}-linux-amd64.tar.gz"
digest=24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33
if [[ "${1:-}" == --sing-box-archive ]]; then
  cp -- "${2:?path to the pinned sing-box archive required}" "$compiler_dir/$archive"
  shift 2
else
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 \
    -o "$compiler_dir/$archive" "https://github.com/SagerNet/sing-box/releases/download/v${version}/$archive"
fi
printf '%s  %s\n' "$digest" "$compiler_dir/$archive" | sha256sum --check --strict
tar -xzf "$compiler_dir/$archive" -C "$compiler_dir" "sing-box-${version}-linux-amd64/sing-box"
if [[ -z "$delta" ]]; then
  delta="$compiler_dir/geosite-delta"
  go -C "$root" build -o "$delta" ./tools/geosite-delta
fi
"$delta" srs-build --sing-box "$compiler_dir/sing-box-${version}-linux-amd64/sing-box" "$@"
