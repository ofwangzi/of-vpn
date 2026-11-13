#!/usr/bin/env bash
# Switch the pinned sing-box core: copies scripts/assets-<version>.lock to scripts/assets.lock.
# Afterwards: scripts/fetch-assets.sh, rebuild (the service embeds the exe hashes), and set the
# app's `coreVersion` setting (default = ofvpn_core::PINNED_SING_BOX_VERSION) to match.
set -euo pipefail
cd "$(dirname "$0")"
v="${1:?usage: use-core.sh <version>   (available: $(ls assets-*.lock | sed 's/assets-//;s/.lock//' | xargs))}"
[[ -f "assets-$v.lock" ]] || { echo "no assets-$v.lock" >&2; exit 1; }
cp "assets-$v.lock" assets.lock
echo "active core: $v  (now update PINNED_SING_BOX_VERSION in crates/ofvpn-core/src/lib.rs)"
