#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ABIS="${ANDROID_ABIS:-arm64-v8a}"
OUT_DIR="$ROOT_DIR/android/app/src/main/jniLibs"
mkdir -p "$OUT_DIR"

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
  LATEST_NDK="$(ls -1 "${ANDROID_HOME}/ndk" | sort -V | tail -n 1)"
  if [ -n "$LATEST_NDK" ]; then
    export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/${LATEST_NDK}"
  fi
fi

ARGS=()
for abi in $ABIS; do
  ARGS+=(-t "$abi")
done

echo "Building libofvpn_mobile.so for ABIs: $ABIS (NDK: ${ANDROID_NDK_HOME:-auto})"
cargo ndk "${ARGS[@]}" -o "$OUT_DIR" build -p ofvpn-mobile --release
ls -lh "$OUT_DIR"/*/libofvpn_mobile.so
