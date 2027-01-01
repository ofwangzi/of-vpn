#!/usr/bin/env node
// ofVPN 安装包更新清单签名与校验工具（仅依赖 Node 内置模块）。
//
// 用法：
//   node scripts/sign-update.mjs genkey
//   node scripts/sign-update.mjs sign --version 0.4.4 --installer dist/ofVPN_0.4.4_x64-setup.exe \
//     --url https://github.com/ofwangzi/of-vpn/releases/download/v0.4.4/ofVPN_0.4.4_x64-setup.exe \
//     [--arm64-installer dist/ofVPN_0.4.4_arm64-setup.exe --arm64-url <https-url>] \
//     --changelog CHANGELOG.md --out dist/latest.json
//   node scripts/sign-update.mjs verify --manifest dist/latest.json --pubkey <64-hex>

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PKCS8_ED25519_PREFIX = Buffer.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ARM64_PLATFORM = "windows-aarch64";
const MAX_INSTALLER_BYTES = 128 * 1024 * 1024; // crates/ofvpn-client/src/updater.rs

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

function validateInstaller(entry) {
  if (!Number.isSafeInteger(entry?.size) || entry.size <= 0 || entry.size > MAX_INSTALLER_BYTES) fail("invalid installer size");
  if (typeof entry.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(entry.sha256)) fail("invalid SHA-256");
  // Buffer.from(..., "hex") silently ignores non-hex suffixes and a dangling nibble.
  if (typeof entry.signature !== "string" || !/^[0-9a-f]{128}$/i.test(entry.signature)) fail("invalid signature");
  if (!validUrl(entry.url)) fail("invalid manifest URL");
  if (entry.mirrors !== undefined && (!Array.isArray(entry.mirrors) || !entry.mirrors.every(validUrl))) {
    fail("invalid manifest mirrors");
  }
}

export function validateManifest(manifest) {
  if (!validVersion(manifest?.version)) fail("invalid manifest version");
  validateInstaller(manifest);
  const { platforms } = manifest;
  if (platforms === undefined) return;
  if (!platforms || typeof platforms !== "object" || Array.isArray(platforms) || !Object.keys(platforms).length) {
    fail("invalid manifest platforms");
  }
  for (const [platform, entry] of Object.entries(platforms)) {
    if (!/^[a-z0-9]+-[a-z0-9_]+$/.test(platform)) fail("invalid platform name");
    validateInstaller(entry);
  }
}

function canonicalPayload(version, { sha256, size, url, mirrors = [] }, platform) {
  if (platform === undefined) return `ofvpn-update-v1\nversion=${version}\nsha256=${sha256}\nsize=${size}\n`;
  // Match updater.rs. URLs cannot contain line breaks. Mirror order is significant.
  return `ofvpn-update-v2\nversion=${version}\nplatform=${platform}\nsha256=${sha256}\nsize=${size}\nurl=${url}\n`
    + mirrors.map(mirror => `mirror=${mirror}\n`).join("");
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

function readInstaller(installer, url) {
  if (!installer || !fs.existsSync(installer)) fail(`installer not found: ${installer}`);
  if (!validUrl(url)) fail("installer URL must be a valid HTTPS URL");
  const stat = fs.statSync(installer);
  if (!stat.isFile()) fail("installer must be a file");
  if (stat.size > MAX_INSTALLER_BYTES) fail("installer exceeds size limit");
  const bytes = fs.readFileSync(installer);
  if (!bytes.length) fail("installer is empty");
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  return { url, mirrors: [], sha256, size: bytes.length };
}

function cmdSign(args) {
  const version = (args.version || "").trim();
  const installer = args.installer;
  const armInstaller = args["arm64-installer"];
  const armUrl = args["arm64-url"];
  const out = args.out || "latest.json";
  const changelog = args.changelog;
  if (!validVersion(version)) fail(`invalid --version: ${version}`);
  if (Boolean(armInstaller) !== Boolean(armUrl)) fail("--arm64-installer and --arm64-url must be provided together");
  if (fs.existsSync(out)) {
    const dest = fs.statSync(out);
    for (const source of [installer, armInstaller, changelog].filter(Boolean)) {
      const input = fs.statSync(source);
      if (input.dev === dest.dev && input.ino === dest.ino) fail("--out would overwrite an input file");
    }
  }

  const x64 = readInstaller(installer, (args.url || "").trim());
  const arm64 = armInstaller && readInstaller(armInstaller, armUrl);
  const privKey = privateKeyFromSeedHex(process.env.OFVPN_UPDATE_SIGNING_KEY);
  const pubKey = crypto.createPublicKey(privKey);
  const pubHex = pubKey
    .export({ type: "spki", format: "der" })
    .subarray(-32)
    .toString("hex");

  function signInstaller(entry, platform) {
    const payload = Buffer.from(canonicalPayload(version, entry, platform), "utf8");
    const sig = crypto.sign(null, payload, privKey);
    if (!crypto.verify(null, payload, pubKey, sig)) fail("self-verification of Ed25519 signature failed");
    return { ...entry, signature: sig.toString("hex") };
  }
  const manifest = {
    version,
    pubDate: new Date().toISOString(),
    notes: extractChangelogNotes(changelog, version),
    ...signInstaller(x64),
  };
  if (arm64) manifest.platforms = { [ARM64_PLATFORM]: signInstaller(arm64, ARM64_PLATFORM) };
  validateManifest(manifest);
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
  console.log(`signed ${version} (${x64.size} bytes, sha256=${x64.sha256.slice(0, 12)}..., pubkey=${pubHex.slice(0, 12)}...) -> ${out}`);
}

function cmdVerify(args) {
  const manifestPath = args.manifest;
  const pubHex = args.pubkey;
  if (!manifestPath || !fs.existsSync(manifestPath)) {
    fail(`manifest not found: ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  validateManifest(manifest);
  const pubKey = publicKeyFromHex(pubHex);
  function verifyInstaller(entry, platform) {
    const payload = canonicalPayload(manifest.version, entry, platform);
    if (!crypto.verify(null, Buffer.from(payload, "utf8"), pubKey, Buffer.from(entry.signature, "hex"))) {
      fail(`signature verification FAILED for ${platform ?? "x64"}`);
    }
  }
  verifyInstaller(manifest);
  for (const [platform, entry] of Object.entries(manifest.platforms ?? {})) verifyInstaller(entry, platform);
  console.log(`verified ${manifest.version} ok`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [cmd, ...rest] = process.argv.slice(2);
  try {
    if (cmd === "genkey" && rest.length === 0) {
      cmdGenkey();
    } else if (cmd === "sign") {
      cmdSign(parseArgs(rest, ["version", "installer", "url", "arm64-installer", "arm64-url", "changelog", "out"]));
    } else if (cmd === "verify") {
      cmdVerify(parseArgs(rest, ["manifest", "pubkey"]));
    } else {
      fail("usage: node scripts/sign-update.mjs <genkey|sign|verify> [options]");
    }
  } catch (error) {
    console.error(`sign-update: ${error.message}`);
    process.exitCode = 1;
  }
}
