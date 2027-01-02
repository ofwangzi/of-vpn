#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${SING_BOX_VERSION:-}" ] && [ -f "$ROOT_DIR/scripts/assets.lock" ]; then
  LOCK_VER="$(grep -Eo 'v[0-9]+\.[0-9]+\.[0-9]+' "$ROOT_DIR/scripts/assets.lock" | head -n 1 | sed 's/^v//')"
  SING_BOX_VERSION="${LOCK_VER:-1.14.10}"
else
  SING_BOX_VERSION="${SING_BOX_VERSION:-1.14.10}"
fi
SING_BOX_TAG="v${SING_BOX_VERSION}"
TARGET="${LIBBOX_TARGET:-android/arm64}"
OUT_AAR="$ROOT_DIR/android/app/libs/libbox.aar"
WORK_DIR="${LIBBOX_WORK_DIR:-/tmp/sing-box-${SING_BOX_TAG}}"

if [ -f "$OUT_AAR" ] && [ "${FORCE_REBUILD_LIBBOX:-0}" != "1" ]; then
  echo "libbox.aar already present at $OUT_AAR (set FORCE_REBUILD_LIBBOX=1 to rebuild)"
  exit 0
fi

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
  LATEST_NDK="$(ls -1 "${ANDROID_HOME}/ndk" | sort -V | tail -n 1)"
  if [ -n "$LATEST_NDK" ]; then
    export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/${LATEST_NDK}"
  fi
fi

mkdir -p "$(dirname "$OUT_AAR")"
if [ ! -d "$WORK_DIR/.git" ]; then
  git clone --depth 1 --branch "$SING_BOX_TAG" https://github.com/SagerNet/sing-box.git "$WORK_DIR"
fi

if ! command -v gomobile >/dev/null 2>&1; then
  go install -v github.com/sagernet/gomobile/cmd/gomobile@v0.1.13
  go install -v github.com/sagernet/gomobile/cmd/gobind@v0.1.13
fi

cd "$WORK_DIR"
gomobile init

TAGS="with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_low_memory,badlinkname,tfogo_checklinkname0"
gomobile bind \
  -o "$OUT_AAR" \
  -target "$TARGET" \
  -androidapi 24 \
  -javapkg=io.nekohasekai \
  -libname=box \
  -trimpath \
  -buildvcs=false \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=${SING_BOX_VERSION} -s -w -buildid= -checklinkname=0" \
  -tags "$TAGS" \
  ./experimental/libbox

ls -lh "$OUT_AAR"
