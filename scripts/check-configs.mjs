// Default: static checks only. --loopback also runs the pinned core against local mock exits.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const windows = process.platform === 'win32';
const core = join(root, 'bin', windows ? 'sing-box.exe' : 'sing-box');
const cargo = process.env.CARGO || (windows ? join(process.env.USERPROFILE, '.cargo', 'bin', 'cargo.exe') : 'cargo');
const lockName = windows ? 'sing-box.exe' : 'sing-box-linux-bin';
const pin = readFileSync(join(root, 'scripts', 'assets.lock'), 'utf8').split(/\r?\n/)
  .find(line => line.startsWith(`${lockName} `))?.trim().split(/\s+/)[2];
if (!existsSync(core) || !pin || createHash('sha256').update(readFileSync(core)).digest('hex') !== pin) {
  throw new Error('The pinned core is missing or its SHA-256 does not match assets.lock');
}
mkdirSync(join(root, 'target'), { recursive: true });
const out = mkdtempSync(join(root, 'target', 'config-validation-'));
const temp = join(out, 'tmp');
mkdirSync(temp);
const env = { ...process.env, OFVPN_DUMP_DIR: out, TEMP: temp, TMP: temp, TMPDIR: temp };
function run(program, args) {
  const result = spawnSync(program, args, { cwd: root, env, encoding: 'utf8', windowsHide: true });
  if (result.error || result.status !== 0) {
    throw new Error(`${program} ${args.join(' ')} failed\n${result.error ?? ''}\n${result.stdout ?? ''}\n${result.stderr ?? ''}`);
  }
  return result.stdout;
}
for (const [pkg, filter] of [
  ['ofvpn-client', 'full_client_configs_validate'],
  ['ofvpn-client', 'explicitly_allowed_manual_only_source_connects_without_auto'],
  ['ofvpn-core', 'ipv6_rejection_is_independent_of_subscription_node_names'],
  ['ofvpn-core', 'cage_starts_blocked_and_owns_its_traffic_end_to_end'],
  ['ofvpn-core', 'cage_with_unavailable_egress_stays_blocked'],
  ['ofvpn-core', 'cage_can_pin_the_global_fixed_exit'],
  ['ofvpn-core', 'cage_proxy_only_with_multiple_cages_validates'],
  ['ofvpn-core', 'cage_desktop_app_transparent_routing_validates'],
]) {
  run(cargo, ['test', '-q', '--offline', '-p', pkg, filter]);
}
const names = readdirSync(out).filter(name => name.endsWith('.json'));
if (names.length < 10) throw new Error(`Expected at least 10 configuration fixtures; got ${names.length}`);
for (const name of names) {
  const path = join(out, name);
  const config = JSON.parse(readFileSync(path, 'utf8'));
  for (const rule of config.route?.rule_set ?? []) {
    const filename = rule.path.split(/[\\/]/).at(-1);
    if (!['geosite-cn.srs', 'geoip-cn.srs'].includes(filename)) throw new Error('Unexpected rule-set fixture');
    rule.path = join(root, 'assets', 'rules', filename);
  }
  writeFileSync(path, JSON.stringify(config, null, 2));
  run(core, ['check', '--disable-color', '-c', path]);
  console.log(`PASS ${name}`);
}
console.log(`${names.length} configurations accepted by ${run(core, ['version']).split(/\r?\n/)[0]}`);
console.log(`Fixtures: ${out}`);
if (process.argv.includes('--loopback')) {
  process.stdout.write(run(process.execPath, [join(root, 'scripts', 'verify-cage-loopback.mjs'), out]));
}
