#!/usr/bin/env bash
# Thin compatibility wrapper; publication logic lives in Go (`geosite-delta delivery publish`).
set -euo pipefail

bundle="$(cd "${1:?approved bundle directory required}" && pwd -P)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go build -C "$root" -buildvcs=false -o "$tmp/geosite-delta" ./tools/geosite-delta
exec "$tmp/geosite-delta" delivery publish "$bundle" --root "$root"
