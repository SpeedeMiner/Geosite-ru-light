#!/usr/bin/env bash
# Use the same official compiler for CI and offline reproduction.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
compiler_dir="$(mktemp -d)"
trap 'rm -rf "$compiler_dir"' EXIT
version=v1.19.35
archive="mihomo-linux-amd64-v1-${version}.gz"
digest=9380a643f794c115f4ac25ee6a78267e88992290222dea2b3e3523ae5e622ccb
if [[ "${1:-}" == --mihomo-archive ]]; then
  cp -- "${2:?path to the pinned mihomo archive required}" "$compiler_dir/$archive"
  shift 2
else
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 \
    -o "$compiler_dir/$archive" "https://github.com/MetaCubeX/mihomo/releases/download/$version/$archive"
fi
printf '%s  %s\n' "$digest" "$compiler_dir/$archive" | sha256sum --check --strict
gzip -dc -- "$compiler_dir/$archive" > "$compiler_dir/mihomo"
chmod 700 "$compiler_dir/mihomo"
go -C "$root" build -o "$compiler_dir/geosite-delta" ./tools/geosite-delta
"$compiler_dir/geosite-delta" mrs-build "$@" --mihomo "$compiler_dir/mihomo"
