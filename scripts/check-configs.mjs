// Validate generated fixtures with the pinned official core using `sing-box check`.
// Starts no service, TUN or network. Works on Windows without Bash/Python.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Match fetch-assets.sh: both Windows targets replace the same file, and "windows"
// always fetches x64, even on Windows on ARM.
const targets = new Map([
  ['windows', { file: 'sing-box.exe', pin: 'sing-box-windows-amd64-exe', legacy: 'sing-box.exe' }],
  ['windows-arm64', { file: 'sing-box.exe', pin: 'sing-box-windows-arm64-exe' }],
  ['linux', { file: 'sing-box', pin: 'sing-box-linux-amd64-exe', legacy: 'sing-box-linux-bin' }],
]);

export function configTarget(args, platform = process.platform) {
  if (args.length > 1) return;
  return targets.get(args[0] ?? (platform === 'win32' ? 'windows' : 'linux'));
}

export function parsePins(text) {
  const lock = new Map();
  for (const line of text.split(/\r?\n/)) {
    const fields = line.trim();
    if (!fields || fields.startsWith('#')) continue;
    const [name, , sha256, extra] = fields.split(/\s+/);
    if (extra && !extra.startsWith('#') && name.startsWith('sing-box')) throw new Error(`Unexpected fields for ${name}`);
    if (lock.has(name)) throw new Error(`assets.lock has duplicate ${name} lines`);
    lock.set(name, sha256?.toLowerCase());
  }
  // The amd64 fetch modes still use legacy pins. Require them to agree with the
  // canonical pins used by build.rs. ARM64 has only its own executable pin.
  for (const { pin, legacy } of targets.values()) {
    for (const key of legacy ? [legacy, pin] : [pin]) {
      if (!/^[0-9a-f]{64}$/.test(lock.get(key) ?? '')) {
        throw new Error(`assets.lock lacks a valid sha256 for ${key}`);
      }
    }
    if (legacy && lock.get(legacy) !== lock.get(pin)) {
      throw new Error(`assets.lock hash mismatch: ${legacy} !== ${pin}`);
    }
  }
  return lock;
}

export function pinnedCore(root, target, pins) {
  const core = join(root, 'bin', target.file);
  if (!existsSync(core) || createHash('sha256').update(readFileSync(core)).digest('hex') !== pins.get(target.pin)) {
    throw new Error(`The pinned core is missing or its SHA-256 does not match ${target.pin} in assets.lock`);
  }
  return core;
}

export function validateConfigs(root, cargo, core) {
  mkdirSync(join(root, 'target'), { recursive: true });
  const out = mkdtempSync(join(root, 'target', 'config-validation-'));
  const temp = join(out, 'tmp');
  const env = { ...process.env, OFVPN_DUMP_DIR: out, TEMP: temp, TMP: temp, TMPDIR: temp };
  function run(program, args) {
    const result = spawnSync(program, args, { cwd: root, env, encoding: 'utf8', windowsHide: true });
    if (result.error || result.status !== 0) {
      throw new Error(`${program} ${args.join(' ')} failed\n${result.error ?? ''}\n${result.stdout ?? ''}\n${result.stderr ?? ''}`);
    }
    return result.stdout;
  }
  try {
    mkdirSync(temp);
    for (const [pkg, filter] of [
      ['ofvpn-client', 'full_client_configs_validate'],
      ['ofvpn-client', 'explicitly_allowed_manual_only_source_connects_without_auto'],
      ['ofvpn-client', 'ai_guard_generated_configs_validate_and_dump_for_sing_box_check'],
      ['ofvpn-core', 'ipv6_rejection_is_independent_of_subscription_node_names'],
      ['ofvpn-core', 'cage_starts_blocked_and_owns_its_traffic_end_to_end'],
    ]) {
      const report = run(cargo, ['test', '-q', '--offline', '-p', pkg, filter]);
      // A stale Cargo test filter exits successfully with zero tests.
      if (!/test result: ok\. [1-9]\d* passed;/.test(report)) {
        throw new Error(`No passing test for ${pkg} ${filter}`);
      }
    }
    const names = readdirSync(out, { withFileTypes: true })
      .filter(entry => entry.isFile() && entry.name.endsWith('.json')).map(entry => entry.name).sort();
    if (names.length < 10) throw new Error(`Expected at least 10 configuration fixtures; got ${names.length}`);
    for (const name of names) {
      const path = join(out, name);
      const config = JSON.parse(readFileSync(path, 'utf8'));
      for (const rule of config.route?.rule_set ?? []) {
        if (typeof rule?.path !== 'string') throw new Error(`Invalid rule-set path in ${name}`);
        const filename = rule.path.split(/[\\/]/).at(-1);
        if (!['geosite-cn.srs', 'geoip-cn.srs', 'geosite-category-ads-all.srs', 'geosite-netflix.srs', 'geosite-youtube.srs', 'geosite-disney.srs', 'geosite-openai.srs', 'geosite-anthropic.srs', 'geosite-google-gemini.srs', 'geosite-telegram.srs', 'geosite-apple.srs', 'geosite-microsoft.srs', 'geosite-category-games.srs'].includes(filename)) throw new Error('Unexpected rule-set fixture');
        rule.path = join(root, 'assets', 'rules', filename);
      }
      writeFileSync(path, JSON.stringify(config, null, 2));
      run(core, ['check', '--disable-color', '-c', path]);
      console.log(`PASS ${name}`);
    }
    console.log(`${names.length} configurations accepted by ${run(core, ['version']).split(/\r?\n/)[0]}`);
    rmSync(temp, { recursive: true, force: true });
  } catch (error) {
    rmSync(out, { recursive: true, force: true });
    throw error;
  }
  console.log(`Fixtures: ${out}`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const target = configTarget(process.argv.slice(2));
  if (!target) {
    console.error('usage: node scripts/check-configs.mjs [linux|windows|windows-arm64]');
    process.exit(2);
  }
  const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
  const pins = parsePins(readFileSync(join(root, 'scripts', 'assets.lock'), 'utf8'));
  const core = pinnedCore(root, target, pins);
  const userCargo = process.platform === 'win32' && process.env.USERPROFILE && join(process.env.USERPROFILE, '.cargo', 'bin', 'cargo.exe');
  const cargo = process.env.CARGO || (userCargo && existsSync(userCargo) ? userCargo : 'cargo');
  validateConfigs(root, cargo, core);
}
