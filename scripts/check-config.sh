#!/usr/bin/env bash
# Generates configs from the FAKE fixtures and validates every one with the pinned official
# sing-box binary (`sing-box check`, 1.14.4). Requires `scripts/fetch-assets.sh` (linux + rules).
#   - CLI configs: each fixture subscription (base64, plain, all protocols), CF auto / none
#   - client configs: the full controller path (own source with every protocol, CF optimized
#     IPs, opted-in third-party source with an allowed insecure node; the ISP-exit variant; a
#     table of user rules (P0-1); global mode = 国内直连 off + user rules + ISP exit; one sample
#     per takeover mode (P0-2: tun, proxy = loopback mixed only, both) and the other DNS policy
#     corner (dns-alt: Quad9 / DNSPod, fake IP off, hijack off))
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
OUT="$PWD/out/check"; RULES="$PWD/assets/rules"
rm -rf "$OUT"; mkdir -p "$OUT"
FX=crates/ofvpn-core/tests/fixtures
for f in sub_base64 sub_plain all_protocols; do
  cargo run -q -p ofvpn-cli -- gen "$FX/$f.txt" --cf-ips 104.16.1.1,172.64.2.2 --rules "$RULES" --fake-pin 198.51.100.7 -o "$OUT/cli-$f.json"
  cargo run -q -p ofvpn-cli -- gen "$FX/$f.txt" --cf none --rules "$RULES" --fake-pin 198.51.100.7 -o "$OUT/cli-$f-nocf.json"
done
OFVPN_DUMP_DIR="$OUT" cargo test -q -p ofvpn-client full_client_configs_validate >/dev/null
# client configs point at the test's temp install dir; use the bundled rule sets instead
python3 - "$OUT" "$RULES" <<'PY'
import json, pathlib, re, sys
out, rules = sys.argv[1:]
for p in pathlib.Path(out).glob("client-*.json"):
    s = re.sub(r'"[^"]*/rules/(geo(site|ip)-cn\.srs)"', lambda m: json.dumps(f"{rules}/{m.group(1)}"), p.read_text())
    p.write_text(s)
PY
./bin/sing-box version | head -1
fail=0
for c in "$OUT"/*.json; do
  if ./bin/sing-box check -c "$c"; then echo "OK   $(basename "$c")"; else echo "FAIL $(basename "$c")"; fail=1; fi
done
exit $fail
