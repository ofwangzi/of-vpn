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
if (( $# )); then echo "usage: scripts/check-config.sh" >&2; exit 2; fi
cd -- "$(dirname -- "$0")/.."
if [[ -n ${HOME:-} ]]; then export PATH="$HOME/.cargo/bin:$PATH"; fi
cargo="${CARGO:-cargo}"
RULES="$PWD/assets/rules"
mkdir -p out
OUT="$(mktemp -d "$PWD/out/.check.XXXXXXXX")"
trap 'rm -rf -- "$OUT"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Expand the fixture templates into the temporary directory.
FX="$OUT/fixtures"
mkdir -p "$FX"
OFVPN_EXPORT_FIXTURES="$FX" "$cargo" test -q -p ofvpn-core --test integration export_subscription_fixtures >/dev/null
for f in sub_base64 sub_plain all_protocols; do
  "$cargo" run -q -p ofvpn-cli -- gen "$FX/$f.txt" --cf-ips 104.16.1.1,172.64.2.2 --rules "$RULES" --fake-pin 198.51.100.7 -o "$OUT/cli-$f.json"
  "$cargo" run -q -p ofvpn-cli -- gen "$FX/$f.txt" --cf none --rules "$RULES" --fake-pin 198.51.100.7 -o "$OUT/cli-$f-nocf.json"
done
OFVPN_DUMP_DIR="$OUT" "$cargo" test -q -p ofvpn-client full_client_configs_validate >/dev/null
OFVPN_DUMP_DIR="$OUT" "$cargo" test -q -p ofvpn-client ai_guard_generated_configs_validate_and_dump_for_sing_box_check >/dev/null
# Rewrite only rule_set paths. Fixtures may contain either Windows or Unix paths.
python3 - "$OUT" "$RULES" <<'PY'
import json, pathlib, re, sys
out, rules = map(pathlib.Path, sys.argv[1:])
clients = list(out.glob("client-*.json"))
if len(list(out.glob("cli-*.json"))) != 6 or not clients:
    sys.exit("missing CLI or client configuration fixtures")
for p in clients:
    config = json.loads(p.read_text(encoding="utf-8"))
    for rule in config.get("route", {}).get("rule_set", []):
        filename = re.split(r"[\\/]", rule["path"])[-1]
        if filename not in ("geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs", "geosite-netflix.srs", "geosite-youtube.srs", "geosite-disney.srs", "geosite-openai.srs", "geosite-anthropic.srs", "geosite-google-gemini.srs", "geosite-telegram.srs", "geosite-apple.srs", "geosite-microsoft.srs", "geosite-category-games.srs"):
            sys.exit(f"unexpected rule-set fixture in {p.name}")
        rule["path"] = str(rules / filename)
    p.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
PY
# Consume all output so pipefail cannot turn a successful version command into SIGPIPE.
./bin/sing-box version | sed -n '1p'
fail=0
for c in "$OUT"/*.json; do
  if ./bin/sing-box check -c "$c"; then echo "OK   ${c##*/}"; else echo "FAIL ${c##*/}"; fail=1; fi
done
(( fail == 0 )) || exit 1
rm -rf -- "$FX"
# Retain the previous successful fixtures on a generation or validation failure.
if [[ -e out/check || -L out/check ]]; then
  old="$OUT.previous"
  mv -- out/check "$old"
  if ! mv -- "$OUT" out/check; then
    mv -- "$old" out/check
    exit 1
  fi
  rm -rf -- "$old"
else
  mv -- "$OUT" out/check
fi
