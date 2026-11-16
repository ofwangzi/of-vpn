#!/usr/bin/env bash
# One version for the whole app. The single source of truth is `[workspace.package] version` in
# Cargo.toml; everything else is generated from it.
#
# Why this exists: the UI shows `env!("CARGO_PKG_VERSION")`, but Tauri takes the bundle/installer
# version from `src-tauri/tauri.conf.json` and the NSIS upgrade logic compares that value — the two
# files used to be edited by hand and had already drifted (package.json was still 0.0.0). A release
# built from mismatched versions installs as an "older" app and the release tag disagrees with both.
#
# Usage:
#   scripts/version.sh                 # print the version and the pinned core
#   scripts/version.sh check           # exit 1 unless every file agrees (CI, pre-commit)
#   scripts/version.sh set 0.2.0       # write 0.2.0 everywhere, add a CHANGELOG heading
#
# Only the first `"version"` occurrence of each JSON file is rewritten, so formatting and the
# versions of nested/dependency objects stay untouched.
set -euo pipefail
cd "$(dirname "$0")/.."

TAURI_CONF="src-tauri/tauri.conf.json"
UI_PKG="ui/package.json"
UI_LOCK="ui/package-lock.json"
CHANGELOG="CHANGELOG.md"

python_cmd() {
  if command -v python3 >/dev/null 2>&1; then python3 "$@"; else python "$@"; fi
}

cargo_version() {
  awk '
    /^\[workspace\.package\]/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^version[[:space:]]*=/ {
      gsub(/["[:space:]]/, "", $3); print $3; exit
    }
  ' Cargo.toml
}

json_version() { # file
  python_cmd -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$1"
}

core_version() {
  awk -F'"' '/PINNED_SING_BOX_VERSION/ { print $2; exit }' crates/ofvpn-core/src/lib.rs
}

set_json_version() { # file version [occurrences]
  python_cmd - "$1" "$2" "${3:-1}" <<'PY'
import re, sys
path, version, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(path, encoding="utf-8", newline="") as f:
    text = f.read()
new, n = re.subn(r'("version"\s*:\s*")[^"]*(")', lambda m: m.group(1) + version + m.group(2), text, count=count)
if n == 0:
    sys.exit(f"no \"version\" field in {path}")
with open(path, "w", encoding="utf-8", newline="") as f:
    f.write(new)
print(f"  {path}: {version}")
PY
}

want="$(cargo_version)"
[ -n "$want" ] || { echo "cannot read [workspace.package] version from Cargo.toml" >&2; exit 1; }

cmd="${1:-show}"
case "$cmd" in
  show)
    echo "app   $want"
    echo "core  $(core_version) (pinned, scripts/assets.lock)"
    ;;
  check)
    fail=0
    for f in "$TAURI_CONF" "$UI_PKG"; do
      got="$(json_version "$f")"
      if [ "$got" != "$want" ]; then
        echo "VERSION MISMATCH: $f is $got, Cargo.toml says $want" >&2
        fail=1
      fi
    done
    if [ -f "$UI_LOCK" ]; then
      got="$(json_version "$UI_LOCK")"
      [ "$got" = "$want" ] || { echo "VERSION MISMATCH: $UI_LOCK is $got, Cargo.toml says $want" >&2; fail=1; }
    fi
    if [ "$fail" != 0 ]; then
      echo "run: scripts/version.sh set $want" >&2
      exit 1
    fi
    echo "versions agree: $want"
    ;;
  set)
    new="${2:-}"
    if ! printf '%s' "$new" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
      echo "usage: scripts/version.sh set <major.minor.patch>  (got '${new}')" >&2
      exit 2
    fi
    python_cmd - "$new" <<'PY'
import re, sys
version = sys.argv[1]
path = "Cargo.toml"
with open(path, encoding="utf-8", newline="") as f:
    text = f.read()
# only the version line inside [workspace.package]
new, n = re.subn(r'(?m)^(version[ \t]*=[ \t]*")[^"]*(")', lambda m: m.group(1) + version + m.group(2), text, count=1)
if n == 0:
    sys.exit("no version line in [workspace.package]")
with open(path, "w", encoding="utf-8", newline="") as f:
    f.write(new)
print(f"  Cargo.toml: {version}")
PY
    set_json_version "$TAURI_CONF" "$new"
    set_json_version "$UI_PKG" "$new"
    [ -f "$UI_LOCK" ] && set_json_version "$UI_LOCK" "$new" 2
    if [ -f "$CHANGELOG" ] && ! grep -q "^## \\[$new\\]" "$CHANGELOG"; then
      python_cmd - "$new" <<'PY'
import sys, datetime
version = sys.argv[1]
today = datetime.date.today().isoformat()
path = "CHANGELOG.md"
with open(path, encoding="utf-8") as f:
    text = f.read()
head = f"## [{version}] - {today}\n\n### Changed\n\n- \n\n"
# keep the preamble, insert before the first release section
marker = text.find("\n## [")
if marker < 0:
    text = text.rstrip("\n") + "\n\n" + head
else:
    text = text[: marker + 1] + head + text[marker + 1 :]
with open(path, "w", encoding="utf-8") as f:
    f.write(text)
print(f"  {path}: added {version}")
PY
    fi
    scripts/version.sh check
    ;;
  *)
    echo "usage: scripts/version.sh [show|check|set <x.y.z>]" >&2
    exit 2
    ;;
esac
