#!/usr/bin/env bash
# Generates a config from the FAKE fixture subscription and validates it with the pinned
# official sing-box binary (`sing-box check`). Requires scripts/fetch-assets.sh linux rules.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
cargo run -q -p ofvpn-cli -- gen crates/ofvpn-core/tests/fixtures/sub_base64.txt \
  --cf-ips 104.16.1.1,172.64.2.2 --rules "$PWD/assets/rules" -o out/sample-config.json
./bin/sing-box version | head -1
./bin/sing-box check -c out/sample-config.json && echo "sing-box check: OK"
