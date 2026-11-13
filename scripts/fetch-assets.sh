#!/usr/bin/env bash
# Downloads pinned assets from scripts/assets.lock and verifies sha256. Fails closed on mismatch.
# Usage: scripts/fetch-assets.sh [linux|windows|rules|all]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."
want="${1:-all}"
mkdir -p bin assets/rules
fetch() { # name url sha dest
  local tmp; tmp="$(mktemp)"
  curl -fsSL --proto '=https' -o "$tmp" "$2"
  echo "$3  $tmp" | sha256sum -c --quiet - || { echo "SHA256 MISMATCH for $1" >&2; rm -f "$tmp"; exit 1; }
  mv "$tmp" "$4"; echo "ok  $1"
}
while read -r name url sha; do
  [[ -z "${name:-}" || "$name" == \#* ]] && continue
  case "$name" in
    sing-box-linux-amd64) [[ $want == all || $want == linux ]] || continue
      fetch "$name" "$url" "$sha" bin/sing-box-linux.tar.gz
      tar -xzf bin/sing-box-linux.tar.gz -C bin --strip-components=1 --wildcards '*/sing-box' ;;
    sing-box-windows-amd64) [[ $want == all || $want == windows ]] || continue
      fetch "$name" "$url" "$sha" bin/sing-box-windows.zip ;;
    *.srs) [[ $want == all || $want == rules ]] || continue
      fetch "$name" "$url" "$sha" "assets/rules/$name" ;;
  esac
done < scripts/assets.lock
