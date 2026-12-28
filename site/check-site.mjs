#!/usr/bin/env node
/* Lightweight checks for the ofVPN website and READMEs. No dependencies. MIT License, part of ofVPN.
   Usage: node site/check-site.mjs   (run from the repository root) */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const site = path.join(root, 'site');
const errors = [];
const fail = msg => errors.push(msg);

const pages = fs.readdirSync(site).filter(f => f.endsWith('.html')).sort();
const docs = ['README.md', 'README.zh-CN.md'].map(f => path.join(root, f));
// Added only when the site is assembled for GitHub Pages (see site/README.md).
const deployedOnly = new Set(['demo', 'CHANGELOG.md']);

function htmlIds(text) {
  const ids = new Set();
  for (const m of text.matchAll(/\s(?:id|name)="([^"]+)"/g)) ids.add(m[1]);
  return ids;
}

function markdownIds(text) {
  const ids = new Set();
  const seen = new Map();
  let fence = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*```/.test(line)) { fence = !fence; continue; }
    if (fence) continue;
    const m = line.match(/^#{1,6}\s+(.*?)\s*#*\s*$/);
    if (!m) continue;
    let slug = m[1].replace(/<[^>]+>/g, '').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/[`*_~]/g, '').toLowerCase().replace(/[^\p{L}\p{N}\s-]/gu, '').replace(/ /g, '-');
    if (seen.has(slug)) { const n = seen.get(slug) + 1; seen.set(slug, n); slug = slug + '-' + n; }
    else seen.set(slug, 0);
    ids.add(slug);
  }
  for (const m of text.matchAll(/\sid="([^"]+)"/g)) ids.add(m[1]);
  return ids;
}

function idsOf(file) {
  const text = fs.readFileSync(file, 'utf8');
  return file.endsWith('.md') ? markdownIds(text) : htmlIds(text);
}

function checkTarget(from, link, baseDir) {
  if (/^(https?:|mailto:|data:|tel:)/i.test(link)) {
    const gh = link.match(/^https:\/\/github\.com\/ofwangzi\/of-vpn\/blob\/main\/([^#]+)(?:#(.*))?$/);
    if (gh) {
      const target = path.join(root, decodeURIComponent(gh[1]));
      if (!fs.existsSync(target)) fail(from + ': missing ' + link);
      else if (gh[2] && !idsOf(target).has(decodeURIComponent(gh[2]))) fail(from + ': missing anchor ' + link);
    }
    return;
  }
  const hash = link.indexOf('#');
  const p = hash < 0 ? link : link.slice(0, hash);
  const frag = hash < 0 ? '' : decodeURIComponent(link.slice(hash + 1));
  let target;
  if (p === '' ) target = path.join(root, from);
  else if (p === './') target = path.join(site, 'index.html');
  else target = path.resolve(baseDir, decodeURIComponent(p));
  const rel = path.relative(site, target).split(path.sep)[0];
  if (!fs.existsSync(target)) {
    if (deployedOnly.has(rel) || deployedOnly.has(path.basename(target))) return;
    fail(from + ': missing ' + link);
    return;
  }
  if (fs.statSync(target).isDirectory()) target = path.join(target, 'index.html');
  if (frag && fs.existsSync(target) && !idsOf(target).has(frag)) fail(from + ': missing anchor ' + link);
}

for (const page of pages) {
  const file = path.join(site, page);
  const text = fs.readFileSync(file, 'utf8');
  const rel = 'site/' + page;
  if (!/^<!DOCTYPE html>/i.test(text.trim())) fail(rel + ': missing doctype');
  if (!/<html\s[^>]*lang="[^"]+"/i.test(text)) fail(rel + ': missing lang');
  if (!/<meta\s+charset="utf-8">/i.test(text)) fail(rel + ': missing charset');
  if (!/<meta\s+name="viewport"/i.test(text)) fail(rel + ': missing viewport');
  const counts = {};
  for (const m of text.matchAll(/\sid="([^"]+)"/g)) counts[m[1]] = (counts[m[1]] || 0) + 1;
  for (const [id, n] of Object.entries(counts)) if (n > 1) fail(rel + ': duplicate id ' + id);
  const zh = (text.match(/class="(?:v )?zh"/g) || []).length;
  const en = (text.match(/class="(?:v )?en"/g) || []).length;
  if (zh !== en) fail(rel + ': zh/en span mismatch ' + zh + ' vs ' + en);
  for (const m of text.matchAll(/\s(?:href|src)="([^"]+)"/g)) checkTarget(rel, m[1], site);
}

for (const doc of docs) {
  const rel = path.basename(doc);
  if (!fs.existsSync(doc)) { fail(rel + ': missing'); continue; }
  const text = fs.readFileSync(doc, 'utf8');
  for (const m of text.matchAll(/\]\(([^)\s]+)\)/g)) checkTarget(rel, m[1], root);
  for (const m of text.matchAll(/\s(?:href|src)="([^"]+)"/g)) checkTarget(rel, m[1], root);
}

for (const js of ['assets/site.js', 'assets/light.js']) {
  const r = spawnSync(process.execPath, ['--check', path.join(site, js)], { encoding: 'utf8' });
  if (r.status !== 0) fail('site/' + js + ': syntax error\n' + (r.stderr || ''));
}

const css = fs.readFileSync(path.join(site, 'assets/site.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
const open = (css.match(/{/g) || []).length, close = (css.match(/}/g) || []).length;
if (open !== close) fail('site/assets/site.css: unbalanced braces ' + open + ' vs ' + close);

if (errors.length) {
  for (const e of errors) console.error('FAIL ' + e);
  console.error(errors.length + ' problem(s)');
  process.exit(1);
}
console.log('site check passed: ' + pages.length + ' pages, ' + docs.length + ' READMEs');
