#!/usr/bin/env bash
# Downloads pinned assets from scripts/assets.lock and verifies sha256. Fails closed on mismatch.
# Usage: scripts/fetch-assets.sh [linux|windows|rules|all]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."
want="${1:-all}"
# An unknown target used to match nothing and exit 0, so a typo silently skipped every download.
case "$want" in
  linux|windows|rules|all) ;;
  *) echo "usage: scripts/fetch-assets.sh [linux|windows|rules|all] (got '$want')" >&2; exit 2 ;;
esac
if [ "$#" -gt 1 ]; then
  echo "usage: scripts/fetch-assets.sh [linux|windows|rules|all] (too many arguments)" >&2
  exit 2
fi
mkdir -p bin assets/rules

# windows-latest Git Bash checks text files out with CRLF (core.autocrlf) unless
# .gitattributes forces LF. A trailing CR makes `sha256sum -c` reject the line
# ("no properly formatted SHA256 checksum lines") before it compares anything.
# `sha256sum -c` also treats '\' in a Windows temp path as an escape. Hash the
# file by path and compare the digest so those both still fail closed.
hex_sha256() {
  local got
  got="$(sha256sum "$1" | awk 'NR==1 { gsub(/\\/, "", $1); print $1 }' | tr -d '[:space:]')"
  if [[ ! "$got" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "sha256sum produced no digest for $1" >&2
    exit 1
  fi
  printf '%s\n' "${got,,}"
}

require_sha256() { # label expected file
  local want got
  want="$(printf '%s' "$2" | tr -d '[:space:]')"
  want="${want,,}"
  if [[ ! "$want" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "SHA256 MISMATCH for $1 (expected hash is not 64 hex digits)" >&2
    return 1
  fi
  got="$(hex_sha256 "$3")"
  if [[ "$got" != "$want" ]]; then
    echo "SHA256 MISMATCH for $1" >&2
    echo "expected $want" >&2
    echo "actual   $got" >&2
    return 1
  fi
}

fetch() { # name url sha dest
  local tmp
  tmp="$(mktemp)"
  if ! curl -fsSL --proto '=https' --retry 4 --retry-delay 2 --retry-all-errors -o "$tmp" "$2"; then
    echo "download failed for $1" >&2
    rm -f "$tmp"
    exit 1
  fi
  if ! require_sha256 "$1" "$3" "$tmp"; then
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$4"
  echo "ok  $1"
}

python_cmd() {
  if command -v python3 >/dev/null 2>&1; then
    python3 "$@"
  elif command -v python >/dev/null 2>&1; then
    python "$@"
  else
    echo "python3 is required to unpack sing-box.exe" >&2
    exit 1
  fi
}

while read -r name url sha; do
  name="${name//$'\r'/}"
  url="${url//$'\r'/}"
  sha="${sha//$'\r'/}"
  [[ -z "${name:-}" || "$name" == \#* ]] && continue
  case "$name" in
    sing-box-linux-amd64) [[ $want == all || $want == linux ]] || continue
      fetch "$name" "$url" "$sha" bin/sing-box-linux.tar.gz
      tar -xzf bin/sing-box-linux.tar.gz -C bin --strip-components=1 --wildcards '*/sing-box' ;;
    sing-box-windows-amd64) [[ $want == all || $want == windows ]] || continue
      fetch "$name" "$url" "$sha" bin/sing-box-windows.zip
      python_cmd - <<'PY'
import zipfile
z = zipfile.ZipFile("bin/sing-box-windows.zip")
n = next(x for x in z.namelist() if x.endswith("/sing-box.exe") or x.endswith("\\sing-box.exe"))
with open("bin/sing-box.exe", "wb") as out:
    out.write(z.read(n))
PY
      ;;
    sing-box.exe) [[ $want == all || $want == windows ]] || continue
      require_sha256 "sing-box.exe" "$sha" "bin/sing-box.exe"
      echo "ok  sing-box.exe" ;;
    sing-box-linux-bin) [[ $want == all || $want == linux ]] || continue
      require_sha256 "sing-box" "$sha" "bin/sing-box"
      echo "ok  sing-box (linux)" ;;
    *.srs) [[ $want == all || $want == rules ]] || continue
      fetch "$name" "$url" "$sha" "assets/rules/$name" ;;
  esac
done < scripts/assets.lock
