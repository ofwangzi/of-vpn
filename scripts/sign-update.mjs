#!/usr/bin/env node
// ofVPN 安装包更新清单签名与校验工具（仅依赖 Node 内置模块）。
//
// 用法：
//   node scripts/sign-update.mjs genkey
//   node scripts/sign-update.mjs sign --version 0.4.4 --installer dist/ofVPN_0.4.4_x64-setup.exe \
//     --url https://github.com/ofwangzi/of-vpn/releases/download/v0.4.4/ofVPN_0.4.4_x64-setup.exe \
//     --changelog CHANGELOG.md --out dist/latest.json
//   node scripts/sign-update.mjs verify --manifest dist/latest.json --pubkey <64-hex>

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function fail(msg) {
  console.error(`sign-update: ${msg}`);
  process.exit(1);
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) continue;
    const key = a.slice(2);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      fail(`missing value for --${key}`);
    }
    out[key] = val;
    i++;
  }
  return out;
}

function canonicalPayload(version, sha256, size) {
  return `ofvpn-update-v1\nversion=${version}\nsha256=${sha256}\nsize=${size}\n`;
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

function extractChangelogNotes(changelogPath, version) {
  if (!changelogPath || !fs.existsSync(changelogPath)) {
    return `ofVPN ${version}`;
  }
  const text = fs.readFileSync(changelogPath, "utf8");
  const lines = text.split(/\r?\n/);
  const heading = `## [${version}]`;
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    // Match the whole version token: `## [0.5.1]` must not pick up `## [0.5.10]`.
    const line = lines[i].trimEnd();
    if (line === heading || (line.startsWith(heading) && /\s/.test(line.charAt(heading.length)))) {
      start = i + 1;
      break;
    }
  }
  if (start === -1) {
    return `ofVPN ${version}`;
  }
  const body = [];
  for (let i = start; i < lines.length; i++) {
    if (lines[i].startsWith("## [")) break;
    body.push(lines[i]);
  }
  const trimmed = body.join("\n").trim();
  if (!trimmed) {
    return `ofVPN ${version}`;
  }
  if (trimmed.length > 2000) {
    return `${trimmed.slice(0, 1997)}...`;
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

function cmdSign(args) {
  const version = (args.version || "").trim();
  const installer = args.installer;
  const url = (args.url || "").trim();
  const out = args.out || "latest.json";
  const changelog = args.changelog;
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    fail(`invalid --version: ${version}`);
  }
  if (!installer || !fs.existsSync(installer)) {
    fail(`installer not found: ${installer}`);
  }
  if (!url.startsWith("https://")) {
    fail(`--url must start with https:// (got ${url})`);
  }

  const bytes = fs.readFileSync(installer);
  const size = bytes.length;
  if (size <= 0) {
    fail("installer is empty");
  }
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const privKey = privateKeyFromSeedHex(process.env.OFVPN_UPDATE_SIGNING_KEY);
  const pubKey = crypto.createPublicKey(privKey);
  const pubHex = pubKey
    .export({ type: "spki", format: "der" })
    .subarray(-32)
    .toString("hex");

  const payload = canonicalPayload(version, sha256, size);
  const sigBuf = crypto.sign(null, Buffer.from(payload, "utf8"), privKey);
  const signature = sigBuf.toString("hex");
  if (!crypto.verify(null, Buffer.from(payload, "utf8"), pubKey, sigBuf)) {
    fail("self-verification of Ed25519 signature failed");
  }

  const manifest = {
    version,
    pubDate: new Date().toISOString(),
    notes: extractChangelogNotes(changelog, version),
    url,
    mirrors: [],
    sha256,
    size,
    signature,
  };
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  fs.writeFileSync(out, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  console.log(`signed ${version} (${size} bytes, sha256=${sha256.slice(0, 12)}..., pubkey=${pubHex.slice(0, 12)}...) -> ${out}`);
}

function cmdVerify(args) {
  const manifestPath = args.manifest;
  const pubHex = args.pubkey;
  if (!manifestPath || !fs.existsSync(manifestPath)) {
    fail(`manifest not found: ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const pubKey = publicKeyFromHex(pubHex);
  const payload = canonicalPayload(manifest.version, manifest.sha256, manifest.size);
  const sig = Buffer.from((manifest.signature || "").trim().toLowerCase(), "hex");
  if (sig.length !== 64) {
    fail(`invalid signature length: ${sig.length}`);
  }
  if (!crypto.verify(null, Buffer.from(payload, "utf8"), pubKey, sig)) {
    fail("signature verification FAILED");
  }
  console.log(`verified ${manifest.version} ok`);
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === "genkey") {
  cmdGenkey();
} else if (cmd === "sign") {
  cmdSign(parseArgs(rest));
} else if (cmd === "verify") {
  cmdVerify(parseArgs(rest));
} else {
  fail("usage: node scripts/sign-update.mjs <genkey|sign|verify> [options]");
}
