#!/usr/bin/env bash
# Downloads pinned assets from scripts/assets.lock and verifies sha256. Fails closed on mismatch.
# Usage: scripts/fetch-assets.sh [linux|windows|rules|all]   (default: all)
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
want="${1-all}"
usage() { echo "usage: scripts/fetch-assets.sh [linux|windows|rules|all]" >&2; exit 2; }
die() { echo "fetch-assets: $*" >&2; exit 1; }
(( $# <= 1 )) || usage
case "$want" in linux|windows|rules|all) ;; *) usage ;; esac

# Parse first. A missing archive or binary pin, duplicate entry or partial rule set must
# fail before any download. The order of archive and extracted binary records is immaterial.
seen=" "
names=() urls=() digests=()
while read -r name url sha extra || [[ -n $name ]]; do
  name="${name%
  case "$name" in
    sing-box-linux-amd64|sing-box-linux-bin) [[ $want == all || $want == linux ]] || continue ;;
    sing-box-windows-amd64|sing-box.exe) [[ $want == all || $want == windows ]] || continue ;;
    *.srs)
      [[ $want == all || $want == rules ]] || continue
      [[ $name =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.srs$ ]] || die "invalid rule filename" ;;
    *) continue ;;
  esac
  [[ $seen != *" $name "* ]] || die "duplicate entry for $name"
  seen+="$name "
  [[ -z $extra || $extra == \#* ]] || die "extra fields for $name"
  [[ $sha =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid SHA256 for $name"
  sha="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
  case "$name" in
    sing-box-linux-bin) linux_pin=$sha ;;
    sing-box.exe) windows_pin=$sha ;;
    *)
      [[ $url == https://?* ]] || die "invalid download URL for $name"
      names+=("$name"); urls+=("$url"); digests+=("$sha") ;;
  esac
done < scripts/assets.lock

require_entry() { [[ $seen == *" $1 "* ]] || die "missing entry for $1"; }
if [[ $want == linux || $want == all ]]; then
  require_entry sing-box-linux-amd64
  require_entry sing-box-linux-bin
fi
if [[ $want == windows || $want == all ]]; then
  require_entry sing-box-windows-amd64
  require_entry sing-box.exe
fi
if [[ $want == rules || $want == all ]]; then
  require_entry geosite-cn.srs
  require_entry geoip-cn.srs
fi

require_sha256() {
  local got
  # Read from stdin so Windows path escaping cannot change the checksum field.
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum < "$3")"
  else
    got="$(shasum -a 256 < "$3")"
  fi
  got="${got%%[[:space:]]*}"
  [[ $got == "$2" ]] || die "SHA256 MISMATCH for $1"
}

unpack_windows() {
  local python
  if command -v python3 >/dev/null 2>&1; then python=python3; else python=python; fi
  "$python" - "$1" "$2" <<'PY'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    entries = [x for x in z.infolist() if x.filename.replace("\\", "/").endswith("/sing-box.exe")]
    if len(entries) != 1:
        sys.exit("expected exactly one sing-box.exe")
    with z.open(entries[0]) as src, open(sys.argv[2], "xb") as out:
        shutil.copyfileobj(src, out)
PY
}

# Never extract directly over an installed binary. Keep staging on the destination
# filesystem so each final rename is atomic even when TMPDIR is on another volume.
bin_stage='' rules_stage=''
cleanup() {
  if [[ -n $bin_stage ]]; then rm -rf -- "$bin_stage"; fi
  if [[ -n $rules_stage ]]; then rm -rf -- "$rules_stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if [[ $want != rules ]]; then
  mkdir -p bin
  bin_stage="$(mktemp -d bin/.fetch.XXXXXXXX)"
fi
if [[ $want == rules || $want == all ]]; then
  mkdir -p assets/rules
  rules_stage="$(mktemp -d assets/rules/.fetch.XXXXXXXX)"
fi

staged=()
for i in "${!names[@]}"; do
  name=${names[i]}
  case "$name" in
    sing-box-linux-amd64) file="$bin_stage/sing-box-linux.tar.gz" ;;
    sing-box-windows-amd64) file="$bin_stage/sing-box-windows.zip" ;;
    *.srs) file="$rules_stage/$name" ;;
  esac
  curl -fsSL --proto '=https' --retry 4 --retry-delay 2 --retry-all-errors -o "$file" -- "${urls[i]}" ||
    die "download failed for $name"
  require_sha256 "$name" "${digests[i]}" "$file"
  case "$name" in
    sing-box-linux-amd64)
      member="$(tar -tzf "$file" | awk '/\/sing-box$/ { print }')"
      [[ $member =~ ^[^/]+/sing-box$ ]] || die "expected exactly one sing-box in the archive"
      tar -xOzf "$file" -- "$member" > "$bin_stage/sing-box"
      require_sha256 sing-box "$linux_pin" "$bin_stage/sing-box"
      chmod +x "$bin_stage/sing-box"
      staged+=("$bin_stage/sing-box") ;;
    sing-box-windows-amd64)
      unpack_windows "$file" "$bin_stage/sing-box.exe"
      require_sha256 sing-box.exe "$windows_pin" "$bin_stage/sing-box.exe"
      staged+=("$bin_stage/sing-box.exe") ;;
    *.srs)
      staged+=("$file") ;;
  esac
done

# Only start installing once every selected download and extracted binary has passed.
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  [[ ! -d $dest ]] || die "destination is a directory: $dest"
done
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  mv -f -- "$file" "$dest"
  echo "ok  $dest"
done
\r'}"
  url="${url%
  case "$name" in
    sing-box-linux-amd64|sing-box-linux-bin) [[ $want == all || $want == linux ]] || continue ;;
    sing-box-windows-amd64|sing-box.exe) [[ $want == all || $want == windows ]] || continue ;;
    *.srs)
      [[ $want == all || $want == rules ]] || continue
      [[ $name =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.srs$ ]] || die "invalid rule filename" ;;
    *) continue ;;
  esac
  [[ $seen != *" $name "* ]] || die "duplicate entry for $name"
  seen+="$name "
  sha="${sha%$'\r'}"
  [[ -z $extra || $extra == \#* ]] || die "extra fields for $name"
  [[ $sha =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid SHA256 for $name"
  sha="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
  case "$name" in
    sing-box-linux-bin) linux_pin=$sha ;;
    sing-box.exe) windows_pin=$sha ;;
    *)
      [[ $url == https://?* ]] || die "invalid download URL for $name"
      names+=("$name"); urls+=("$url"); digests+=("$sha") ;;
  esac
done < scripts/assets.lock

require_entry() { [[ $seen == *" $1 "* ]] || die "missing entry for $1"; }
if [[ $want == linux || $want == all ]]; then
  require_entry sing-box-linux-amd64
  require_entry sing-box-linux-bin
fi
if [[ $want == windows || $want == all ]]; then
  require_entry sing-box-windows-amd64
  require_entry sing-box.exe
fi
if [[ $want == rules || $want == all ]]; then
  require_entry geosite-cn.srs
  require_entry geoip-cn.srs
fi

require_sha256() {
  local got
  # Read from stdin so Windows path escaping cannot change the checksum field.
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum < "$3")"
  else
    got="$(shasum -a 256 < "$3")"
  fi
  got="${got%%[[:space:]]*}"
  [[ $got == "$2" ]] || die "SHA256 MISMATCH for $1"
}

unpack_windows() {
  local python
  if command -v python3 >/dev/null 2>&1; then python=python3; else python=python; fi
  "$python" - "$1" "$2" <<'PY'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    entries = [x for x in z.infolist() if x.filename.replace("\\", "/").endswith("/sing-box.exe")]
    if len(entries) != 1:
        sys.exit("expected exactly one sing-box.exe")
    with z.open(entries[0]) as src, open(sys.argv[2], "xb") as out:
        shutil.copyfileobj(src, out)
PY
}

# Never extract directly over an installed binary. Keep staging on the destination
# filesystem so each final rename is atomic even when TMPDIR is on another volume.
bin_stage='' rules_stage=''
cleanup() {
  if [[ -n $bin_stage ]]; then rm -rf -- "$bin_stage"; fi
  if [[ -n $rules_stage ]]; then rm -rf -- "$rules_stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if [[ $want != rules ]]; then
  mkdir -p bin
  bin_stage="$(mktemp -d bin/.fetch.XXXXXXXX)"
fi
if [[ $want == rules || $want == all ]]; then
  mkdir -p assets/rules
  rules_stage="$(mktemp -d assets/rules/.fetch.XXXXXXXX)"
fi

for i in "${!names[@]}"; do
  name=${names[i]}
  case "$name" in
    sing-box-linux-amd64) file="$bin_stage/sing-box-linux.tar.gz" ;;
    sing-box-windows-amd64) file="$bin_stage/sing-box-windows.zip" ;;
    *.srs) file="$rules_stage/$name" ;;
  esac
  curl -fsSL --proto '=https' --retry 4 --retry-delay 2 --retry-all-errors -o "$file" -- "${urls[i]}" ||
    die "download failed for $name"
  require_sha256 "$name" "${digests[i]}" "$file"
  case "$name" in
    sing-box-linux-amd64)
      member="$(tar -tzf "$file" | awk '/\/sing-box$/ { print }')"
      [[ $member =~ ^[^/]+/sing-box$ ]] || die "expected exactly one sing-box in the archive"
      tar -xOzf "$file" -- "$member" > "$bin_stage/sing-box"
      require_sha256 sing-box "$linux_pin" "$bin_stage/sing-box"
      chmod +x "$bin_stage/sing-box" ;;
    sing-box-windows-amd64)
      unpack_windows "$file" "$bin_stage/sing-box.exe"
      require_sha256 sing-box.exe "$windows_pin" "$bin_stage/sing-box.exe" ;;
  esac
done

# Only start installing once every selected download and extracted binary has passed.
staged=()
if [[ -n $bin_stage ]]; then staged+=("$bin_stage"/*); fi
if [[ -n $rules_stage ]]; then staged+=("$rules_stage"/*); fi
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  [[ ! -d $dest ]] || die "destination is a directory: $dest"
done
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  mv -f -- "$file" "$dest"
  echo "ok  $dest"
done
\r'}"
  sha="${sha%
  case "$name" in
    sing-box-linux-amd64|sing-box-linux-bin) [[ $want == all || $want == linux ]] || continue ;;
    sing-box-windows-amd64|sing-box.exe) [[ $want == all || $want == windows ]] || continue ;;
    *.srs)
      [[ $want == all || $want == rules ]] || continue
      [[ $name =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.srs$ ]] || die "invalid rule filename" ;;
    *) continue ;;
  esac
  [[ $seen != *" $name "* ]] || die "duplicate entry for $name"
  seen+="$name "
  sha="${sha%$'\r'}"
  [[ -z $extra || $extra == \#* ]] || die "extra fields for $name"
  [[ $sha =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid SHA256 for $name"
  sha="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
  case "$name" in
    sing-box-linux-bin) linux_pin=$sha ;;
    sing-box.exe) windows_pin=$sha ;;
    *)
      [[ $url == https://?* ]] || die "invalid download URL for $name"
      names+=("$name"); urls+=("$url"); digests+=("$sha") ;;
  esac
done < scripts/assets.lock

require_entry() { [[ $seen == *" $1 "* ]] || die "missing entry for $1"; }
if [[ $want == linux || $want == all ]]; then
  require_entry sing-box-linux-amd64
  require_entry sing-box-linux-bin
fi
if [[ $want == windows || $want == all ]]; then
  require_entry sing-box-windows-amd64
  require_entry sing-box.exe
fi
if [[ $want == rules || $want == all ]]; then
  require_entry geosite-cn.srs
  require_entry geoip-cn.srs
fi

require_sha256() {
  local got
  # Read from stdin so Windows path escaping cannot change the checksum field.
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum < "$3")"
  else
    got="$(shasum -a 256 < "$3")"
  fi
  got="${got%%[[:space:]]*}"
  [[ $got == "$2" ]] || die "SHA256 MISMATCH for $1"
}

unpack_windows() {
  local python
  if command -v python3 >/dev/null 2>&1; then python=python3; else python=python; fi
  "$python" - "$1" "$2" <<'PY'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    entries = [x for x in z.infolist() if x.filename.replace("\\", "/").endswith("/sing-box.exe")]
    if len(entries) != 1:
        sys.exit("expected exactly one sing-box.exe")
    with z.open(entries[0]) as src, open(sys.argv[2], "xb") as out:
        shutil.copyfileobj(src, out)
PY
}

# Never extract directly over an installed binary. Keep staging on the destination
# filesystem so each final rename is atomic even when TMPDIR is on another volume.
bin_stage='' rules_stage=''
cleanup() {
  if [[ -n $bin_stage ]]; then rm -rf -- "$bin_stage"; fi
  if [[ -n $rules_stage ]]; then rm -rf -- "$rules_stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if [[ $want != rules ]]; then
  mkdir -p bin
  bin_stage="$(mktemp -d bin/.fetch.XXXXXXXX)"
fi
if [[ $want == rules || $want == all ]]; then
  mkdir -p assets/rules
  rules_stage="$(mktemp -d assets/rules/.fetch.XXXXXXXX)"
fi

for i in "${!names[@]}"; do
  name=${names[i]}
  case "$name" in
    sing-box-linux-amd64) file="$bin_stage/sing-box-linux.tar.gz" ;;
    sing-box-windows-amd64) file="$bin_stage/sing-box-windows.zip" ;;
    *.srs) file="$rules_stage/$name" ;;
  esac
  curl -fsSL --proto '=https' --retry 4 --retry-delay 2 --retry-all-errors -o "$file" -- "${urls[i]}" ||
    die "download failed for $name"
  require_sha256 "$name" "${digests[i]}" "$file"
  case "$name" in
    sing-box-linux-amd64)
      member="$(tar -tzf "$file" | awk '/\/sing-box$/ { print }')"
      [[ $member =~ ^[^/]+/sing-box$ ]] || die "expected exactly one sing-box in the archive"
      tar -xOzf "$file" -- "$member" > "$bin_stage/sing-box"
      require_sha256 sing-box "$linux_pin" "$bin_stage/sing-box"
      chmod +x "$bin_stage/sing-box" ;;
    sing-box-windows-amd64)
      unpack_windows "$file" "$bin_stage/sing-box.exe"
      require_sha256 sing-box.exe "$windows_pin" "$bin_stage/sing-box.exe" ;;
  esac
done

# Only start installing once every selected download and extracted binary has passed.
staged=()
if [[ -n $bin_stage ]]; then staged+=("$bin_stage"/*); fi
if [[ -n $rules_stage ]]; then staged+=("$rules_stage"/*); fi
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  [[ ! -d $dest ]] || die "destination is a directory: $dest"
done
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  mv -f -- "$file" "$dest"
  echo "ok  $dest"
done
\r'}"
  extra="${extra%
  case "$name" in
    sing-box-linux-amd64|sing-box-linux-bin) [[ $want == all || $want == linux ]] || continue ;;
    sing-box-windows-amd64|sing-box.exe) [[ $want == all || $want == windows ]] || continue ;;
    *.srs)
      [[ $want == all || $want == rules ]] || continue
      [[ $name =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.srs$ ]] || die "invalid rule filename" ;;
    *) continue ;;
  esac
  [[ $seen != *" $name "* ]] || die "duplicate entry for $name"
  seen+="$name "
  sha="${sha%$'\r'}"
  [[ -z $extra || $extra == \#* ]] || die "extra fields for $name"
  [[ $sha =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid SHA256 for $name"
  sha="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
  case "$name" in
    sing-box-linux-bin) linux_pin=$sha ;;
    sing-box.exe) windows_pin=$sha ;;
    *)
      [[ $url == https://?* ]] || die "invalid download URL for $name"
      names+=("$name"); urls+=("$url"); digests+=("$sha") ;;
  esac
done < scripts/assets.lock

require_entry() { [[ $seen == *" $1 "* ]] || die "missing entry for $1"; }
if [[ $want == linux || $want == all ]]; then
  require_entry sing-box-linux-amd64
  require_entry sing-box-linux-bin
fi
if [[ $want == windows || $want == all ]]; then
  require_entry sing-box-windows-amd64
  require_entry sing-box.exe
fi
if [[ $want == rules || $want == all ]]; then
  require_entry geosite-cn.srs
  require_entry geoip-cn.srs
fi

require_sha256() {
  local got
  # Read from stdin so Windows path escaping cannot change the checksum field.
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum < "$3")"
  else
    got="$(shasum -a 256 < "$3")"
  fi
  got="${got%%[[:space:]]*}"
  [[ $got == "$2" ]] || die "SHA256 MISMATCH for $1"
}

unpack_windows() {
  local python
  if command -v python3 >/dev/null 2>&1; then python=python3; else python=python; fi
  "$python" - "$1" "$2" <<'PY'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    entries = [x for x in z.infolist() if x.filename.replace("\\", "/").endswith("/sing-box.exe")]
    if len(entries) != 1:
        sys.exit("expected exactly one sing-box.exe")
    with z.open(entries[0]) as src, open(sys.argv[2], "xb") as out:
        shutil.copyfileobj(src, out)
PY
}

# Never extract directly over an installed binary. Keep staging on the destination
# filesystem so each final rename is atomic even when TMPDIR is on another volume.
bin_stage='' rules_stage=''
cleanup() {
  if [[ -n $bin_stage ]]; then rm -rf -- "$bin_stage"; fi
  if [[ -n $rules_stage ]]; then rm -rf -- "$rules_stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if [[ $want != rules ]]; then
  mkdir -p bin
  bin_stage="$(mktemp -d bin/.fetch.XXXXXXXX)"
fi
if [[ $want == rules || $want == all ]]; then
  mkdir -p assets/rules
  rules_stage="$(mktemp -d assets/rules/.fetch.XXXXXXXX)"
fi

for i in "${!names[@]}"; do
  name=${names[i]}
  case "$name" in
    sing-box-linux-amd64) file="$bin_stage/sing-box-linux.tar.gz" ;;
    sing-box-windows-amd64) file="$bin_stage/sing-box-windows.zip" ;;
    *.srs) file="$rules_stage/$name" ;;
  esac
  curl -fsSL --proto '=https' --retry 4 --retry-delay 2 --retry-all-errors -o "$file" -- "${urls[i]}" ||
    die "download failed for $name"
  require_sha256 "$name" "${digests[i]}" "$file"
  case "$name" in
    sing-box-linux-amd64)
      member="$(tar -tzf "$file" | awk '/\/sing-box$/ { print }')"
      [[ $member =~ ^[^/]+/sing-box$ ]] || die "expected exactly one sing-box in the archive"
      tar -xOzf "$file" -- "$member" > "$bin_stage/sing-box"
      require_sha256 sing-box "$linux_pin" "$bin_stage/sing-box"
      chmod +x "$bin_stage/sing-box" ;;
    sing-box-windows-amd64)
      unpack_windows "$file" "$bin_stage/sing-box.exe"
      require_sha256 sing-box.exe "$windows_pin" "$bin_stage/sing-box.exe" ;;
  esac
done

# Only start installing once every selected download and extracted binary has passed.
staged=()
if [[ -n $bin_stage ]]; then staged+=("$bin_stage"/*); fi
if [[ -n $rules_stage ]]; then staged+=("$rules_stage"/*); fi
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  [[ ! -d $dest ]] || die "destination is a directory: $dest"
done
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  mv -f -- "$file" "$dest"
  echo "ok  $dest"
done
\r'}"
  [[ -z $name || $name == \#* ]] && continue
  case "$name" in
    sing-box-linux-amd64|sing-box-linux-bin) [[ $want == all || $want == linux ]] || continue ;;
    sing-box-windows-amd64|sing-box.exe) [[ $want == all || $want == windows ]] || continue ;;
    *.srs)
      [[ $want == all || $want == rules ]] || continue
      [[ $name =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.srs$ ]] || die "invalid rule filename" ;;
    *) continue ;;
  esac
  [[ $seen != *" $name "* ]] || die "duplicate entry for $name"
  seen+="$name "
  sha="${sha%$'\r'}"
  [[ -z $extra || $extra == \#* ]] || die "extra fields for $name"
  [[ $sha =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid SHA256 for $name"
  sha="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
  case "$name" in
    sing-box-linux-bin) linux_pin=$sha ;;
    sing-box.exe) windows_pin=$sha ;;
    *)
      [[ $url == https://?* ]] || die "invalid download URL for $name"
      names+=("$name"); urls+=("$url"); digests+=("$sha") ;;
  esac
done < scripts/assets.lock

require_entry() { [[ $seen == *" $1 "* ]] || die "missing entry for $1"; }
if [[ $want == linux || $want == all ]]; then
  require_entry sing-box-linux-amd64
  require_entry sing-box-linux-bin
fi
if [[ $want == windows || $want == all ]]; then
  require_entry sing-box-windows-amd64
  require_entry sing-box.exe
fi
if [[ $want == rules || $want == all ]]; then
  require_entry geosite-cn.srs
  require_entry geoip-cn.srs
fi

require_sha256() {
  local got
  # Read from stdin so Windows path escaping cannot change the checksum field.
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum < "$3")"
  else
    got="$(shasum -a 256 < "$3")"
  fi
  got="${got%%[[:space:]]*}"
  [[ $got == "$2" ]] || die "SHA256 MISMATCH for $1"
}

unpack_windows() {
  local python
  if command -v python3 >/dev/null 2>&1; then python=python3; else python=python; fi
  "$python" - "$1" "$2" <<'PY'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    entries = [x for x in z.infolist() if x.filename.replace("\\", "/").endswith("/sing-box.exe")]
    if len(entries) != 1:
        sys.exit("expected exactly one sing-box.exe")
    with z.open(entries[0]) as src, open(sys.argv[2], "xb") as out:
        shutil.copyfileobj(src, out)
PY
}

# Never extract directly over an installed binary. Keep staging on the destination
# filesystem so each final rename is atomic even when TMPDIR is on another volume.
bin_stage='' rules_stage=''
cleanup() {
  if [[ -n $bin_stage ]]; then rm -rf -- "$bin_stage"; fi
  if [[ -n $rules_stage ]]; then rm -rf -- "$rules_stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if [[ $want != rules ]]; then
  mkdir -p bin
  bin_stage="$(mktemp -d bin/.fetch.XXXXXXXX)"
fi
if [[ $want == rules || $want == all ]]; then
  mkdir -p assets/rules
  rules_stage="$(mktemp -d assets/rules/.fetch.XXXXXXXX)"
fi

for i in "${!names[@]}"; do
  name=${names[i]}
  case "$name" in
    sing-box-linux-amd64) file="$bin_stage/sing-box-linux.tar.gz" ;;
    sing-box-windows-amd64) file="$bin_stage/sing-box-windows.zip" ;;
    *.srs) file="$rules_stage/$name" ;;
  esac
  curl -fsSL --proto '=https' --retry 4 --retry-delay 2 --retry-all-errors -o "$file" -- "${urls[i]}" ||
    die "download failed for $name"
  require_sha256 "$name" "${digests[i]}" "$file"
  case "$name" in
    sing-box-linux-amd64)
      member="$(tar -tzf "$file" | awk '/\/sing-box$/ { print }')"
      [[ $member =~ ^[^/]+/sing-box$ ]] || die "expected exactly one sing-box in the archive"
      tar -xOzf "$file" -- "$member" > "$bin_stage/sing-box"
      require_sha256 sing-box "$linux_pin" "$bin_stage/sing-box"
      chmod +x "$bin_stage/sing-box" ;;
    sing-box-windows-amd64)
      unpack_windows "$file" "$bin_stage/sing-box.exe"
      require_sha256 sing-box.exe "$windows_pin" "$bin_stage/sing-box.exe" ;;
  esac
done

# Only start installing once every selected download and extracted binary has passed.
staged=()
if [[ -n $bin_stage ]]; then staged+=("$bin_stage"/*); fi
if [[ -n $rules_stage ]]; then staged+=("$rules_stage"/*); fi
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  [[ ! -d $dest ]] || die "destination is a directory: $dest"
done
for file in "${staged[@]}"; do
  dest="${file%/*/*}/${file##*/}"
  mv -f -- "$file" "$dest"
  echo "ok  $dest"
done
