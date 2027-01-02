#!/usr/bin/env node
// ofVPN 安装包更新清单签名与校验工具（仅依赖 Node 内置模块）。
//
// 用法：
//   node scripts/sign-update.mjs genkey
//   node scripts/sign-update.mjs sign --version 0.4.4 --installer dist/ofVPN_0.4.4_x64-setup.exe \
//     --url https://github.com/ofwangzi/of-vpn/releases/download/v0.4.4/ofVPN_0.4.4_x64-setup.exe \
//     --changelog CHANGELOG.md --out dist/latest.json
//   Add --arm64-installer <file> --arm64-url <url> to sign both Windows architectures together.
//   node scripts/sign-update.mjs sign --version 0.4.4 --platform linux-x86_64-deb \
//     --installer dist/ofVPN_0.4.4_amd64.deb --url https://example.org/ofVPN_0.4.4_amd64.deb \
//     --merge dist/latest.json --out dist/latest.json
//   node scripts/sign-update.mjs verify --manifest dist/latest.json --pubkey <64-hex> [--platform <key>]

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PKCS8_ED25519_PREFIX = Buffer.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function fail(msg) {
  throw new Error(msg);
}

export function parseArgs(argv, allowed) {
  const out = Object.create(null);
  for (let i = 0; i < argv.length; i += 2) {
    const arg = argv[i];
    const key = arg.slice(2);
    if (!arg.startsWith("--") || !allowed.includes(key)) fail("unexpected argument or option");
    if (Object.hasOwn(out, key)) fail(`duplicate option --${key}`);
    const val = argv[i + 1];
    if (!val?.trim() || val.startsWith("--")) fail(`missing value for --${key}`);
    out[key] = val;
  }
  return out;
}

function validVersion(version) {
  return typeof version === "string" && /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(version);
}

export function validUrl(value) {
  if (typeof value !== "string" || !/^https:\/\/[^/\\\s]/i.test(value) || /[\s\\\x00-\x1f]/.test(value)) return false;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password;
  } catch {
    return false;
  }
}

const ARM64_PLATFORM = "windows-aarch64";
const PLATFORMS = new Set([
  "windows-x86_64", ARM64_PLATFORM,
  "linux-x86_64-appimage", "linux-x86_64-deb",
  "linux-aarch64-appimage", "linux-aarch64-deb",
]);

function validatePlatform(key) {
  if (!PLATFORMS.has(key)) fail(`unsupported platform: ${key}`);
}

function hasLegacyAsset(manifest) {
  return ["size", "sha256", "signature", "url", "mirrors"].some(key => Object.hasOwn(manifest, key));
}

function validateSize(size, platform) {
  const maxMiB = platform?.endsWith("-appimage") ? 256 : 128;
  if (!Number.isSafeInteger(size) || size <= 0 || size > maxMiB * 1024 * 1024) fail("invalid installer size");
}

function validateAsset(asset, platform) {
  validateSize(asset?.size, platform);
  if (typeof asset.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(asset.sha256)) fail("invalid SHA-256");
  // Buffer.from(..., "hex") silently ignores non-hex suffixes and a dangling nibble.
  if (typeof asset.signature !== "string" || !/^[0-9a-f]{128}$/i.test(asset.signature)) fail("invalid signature");
  if (!validUrl(asset.url)) fail("invalid manifest URL");
  if (asset.mirrors !== undefined && (!Array.isArray(asset.mirrors) || !asset.mirrors.every(validUrl))) {
    fail("invalid mirror URL");
  }
}

export function validateManifest(manifest) {
  if (!validVersion(manifest?.version)) fail("invalid manifest version");
  for (const key of ["notes", "pubDate"]) {
    if (Object.hasOwn(manifest, key) && typeof manifest[key] !== "string") fail(`invalid manifest ${key}`);
  }
  const { platforms = {} } = manifest;
  if (!platforms || typeof platforms !== "object" || Array.isArray(platforms)) fail("invalid platforms");
  if (manifest.platforms !== undefined && !Object.keys(platforms).length) fail("empty platforms");
  if (hasLegacyAsset(manifest) || manifest.platforms === undefined) validateAsset(manifest);
  for (const [key, asset] of Object.entries(platforms)) {
    validatePlatform(key);
    validateAsset(asset, key);
  }
}

function canonicalPayload(version, { sha256, size, url, mirrors = [] }, platform) {
  // Windows ARM64 uses the v2 format shipped on main, including the ordered download URLs.
  if (platform === ARM64_PLATFORM) {
    const payload = `ofvpn-update-v2\nversion=${version}\nplatform=${platform}\nsha256=${sha256}\nsize=${size}\nurl=${url}\n`
      + mirrors.map(mirror => `mirror=${mirror}\n`).join("");
    return Buffer.from(payload, "utf8");
  }
  const target = platform ? `platform=${platform}\n` : "";
  return Buffer.from(`ofvpn-update-v1\nversion=${version}\n${target}sha256=${sha256}\nsize=${size}\n`, "utf8");
}

function verifyManifest(manifest, pubKey, requiredPlatform) {
  validateManifest(manifest);
  if (requiredPlatform) {
    validatePlatform(requiredPlatform);
    if (!Object.hasOwn(manifest.platforms ?? {}, requiredPlatform)) fail(`missing platform: ${requiredPlatform}`);
  }
  const verify = (asset, platform) => {
    const payload = canonicalPayload(manifest.version, asset, platform);
    if (!crypto.verify(null, payload, pubKey, Buffer.from(asset.signature, "hex"))) {
      fail(`signature verification FAILED for ${platform ?? "legacy installer"}`);
    }
  };
  if (hasLegacyAsset(manifest)) verify(manifest);
  for (const [key, asset] of Object.entries(manifest.platforms ?? {})) verify(asset, key);
}

function privateKeyFromSeedHex(hex) {
  const clean = (hex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    fail("OFVPN_UPDATE_SIGNING_KEY must be a 64-char hex Ed25519 seed");
  }
  const der = Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(clean, "hex")]);
  return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function publicKeyFromHex(hex) {
  const clean = (hex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    fail("public key must be a 64-char hex Ed25519 key");
  }
  const der = Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(clean, "hex")]);
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

export function extractChangelogNotes(changelogPath, version) {
  if (!changelogPath) {
    return `ofVPN ${version}`;
  }
  const text = fs.readFileSync(changelogPath, "utf8").replace(/^\uFEFF/, "");
  const lines = text.split(/\r?\n/);
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    // Match the whole version token: `## [0.5.1]` must not pick up `## [0.5.10]`.
    const match = /^ {0,3}##[ \t]+\[([^\]]+)\](?=\s|$)/.exec(lines[i]);
    if (match?.[1] === version) {
      start = i + 1;
      break;
    }
  }
  if (start === -1) {
    return `ofVPN ${version}`;
  }
  const body = [];
  for (let i = start; i < lines.length; i++) {
    if (/^ {0,3}#{1,2}(?:\s|$)/.test(lines[i])) break;
    body.push(lines[i]);
  }
  const trimmed = body.join("\n").trim();
  if (!trimmed) {
    return `ofVPN ${version}`;
  }
  const chars = Array.from(trimmed);
  if (chars.length > 2000) {
    return `${chars.slice(0, 1997).join("")}...`;
  }
  return trimmed;
}

function cmdGenkey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyHex = privateKey
    .export({ type: "pkcs8", format: "der" })
    .subarray(-32)
    .toString("hex");
  const publicKeyHex = publicKey
    .export({ type: "spki", format: "der" })
    .subarray(-32)
    .toString("hex");
  console.log(JSON.stringify({ publicKeyHex, privateKeyHex }, null, 2));
}

async function readInstaller(installer, url, platform) {
  if (!installer || !fs.existsSync(installer)) {
    fail(`installer not found: ${installer}`);
  }
  if (!validUrl(url)) fail("--url must be a valid HTTPS URL");
  const stat = fs.statSync(installer);
  if (!stat.isFile()) fail("installer must be a file");
  validateSize(stat.size, platform);
  // Hash large AppImages incrementally, counting the same bytes that enter the digest.
  const hash = crypto.createHash("sha256");
  let size = 0;
  for await (const chunk of fs.createReadStream(installer)) {
    size += chunk.length;
    validateSize(size, platform);
    hash.update(chunk);
  }
  if (size !== stat.size) fail("installer size changed during signing");
  const sha256 = hash.digest("hex");
  return { url, mirrors: [], sha256, size };
}

async function cmdSign(args) {
  const { platform } = args;
  if (platform) validatePlatform(platform);
  const existing = args.merge ? JSON.parse(fs.readFileSync(args.merge, "utf8")) : undefined;
  const version = args.version?.trim() ?? existing?.version;
  const installer = args.installer;
  const url = (args.url || "").trim();
  const out = args.out || args.merge || "latest.json";
  const changelog = args.changelog;
  if (!validVersion(version)) {
    fail(`invalid --version: ${version}`);
  }
  const armInstaller = args["arm64-installer"];
  const armUrl = args["arm64-url"];
  if (Boolean(armInstaller) !== Boolean(armUrl)) fail("--arm64-installer and --arm64-url must be provided together");
  if (armInstaller && platform) fail("use either --platform or --arm64-installer");
  if (fs.existsSync(out)) {
    const dest = fs.statSync(out);
    for (const source of [installer, armInstaller, changelog].filter(Boolean)) {
      const input = fs.statSync(source);
      if (input.dev === dest.dev && input.ino === dest.ino) fail("--out would overwrite an input file");
    }
  }

  const privKey = privateKeyFromSeedHex(process.env.OFVPN_UPDATE_SIGNING_KEY);
  const pubKey = crypto.createPublicKey(privKey);
  if (args.merge) {
    if (existing?.version !== version) fail("cannot merge different versions");
    // Never carry forward an unverified entry or silently mix signing keys.
    verifyManifest(existing, pubKey);
  }
  const entry = await readInstaller(installer, url, platform);
  const manifest = existing ?? {
    version,
    pubDate: new Date().toISOString(),
    notes: extractChangelogNotes(changelog, version),
  };
  const sign = (asset, key) => {
    const payload = canonicalPayload(version, asset, key);
    const signature = crypto.sign(null, payload, privKey).toString("hex");
    return { ...asset, signature };
  };
  if (platform) {
    manifest.platforms ??= {};
    manifest.platforms[platform] = sign(entry, platform);
  }
  // Old clients only understand the original payload without a platform line.
  if (!platform || (platform === "windows-x86_64" && !hasLegacyAsset(manifest))) {
    Object.assign(manifest, sign(entry));
  }
  if (armInstaller) {
    manifest.platforms ??= {};
    manifest.platforms[ARM64_PLATFORM] = sign(await readInstaller(armInstaller, armUrl, ARM64_PLATFORM), ARM64_PLATFORM);
  }
  verifyManifest(manifest, pubKey, platform);
  const dir = path.dirname(path.resolve(out));
  fs.mkdirSync(dir, { recursive: true });
  const temp = fs.mkdtempSync(path.join(dir, ".sign-"));
  try {
    const file = path.join(temp, "manifest.json");
    fs.writeFileSync(file, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
    fs.renameSync(file, out);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
  console.log(`signed ${version} (${entry.size} bytes) -> ${out}`);
}

function cmdVerify(args) {
  const manifestPath = args.manifest;
  const pubHex = args.pubkey;
  if (!manifestPath || !fs.existsSync(manifestPath)) {
    fail(`manifest not found: ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  verifyManifest(manifest, publicKeyFromHex(pubHex), args.platform);
  console.log(`verified ${manifest.version} ok`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [cmd, ...rest] = process.argv.slice(2);
  try {
    if (cmd === "genkey" && rest.length === 0) {
      cmdGenkey();
    } else if (cmd === "sign") {
      await cmdSign(parseArgs(rest, ["version", "installer", "url", "arm64-installer", "arm64-url", "changelog", "out", "platform", "merge"]));
    } else if (cmd === "verify") {
      cmdVerify(parseArgs(rest, ["manifest", "pubkey", "platform"]));
    } else {
      fail("usage: node scripts/sign-update.mjs <genkey|sign|verify> [options]");
    }
  } catch (error) {
    console.error(`sign-update: ${error.message}`);
    process.exitCode = 1;
  }
}
