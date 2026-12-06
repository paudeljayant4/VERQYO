#!/usr/bin/env node
/*
 * VERQYO — public deployment builder
 *
 * Regenerates the `public/` deploy directory from the single source of truth
 * (verqyo.html + media/ + brand SVGs) so the published site can never drift
 * from the source, and so no internal file (_backup/, _audit/, .tunnel/,
 * node_modules/, test scripts, logs, historical HTML copies, tooling) is ever
 * part of the published artifact.
 *
 * Run by Netlify at build time:  [build] command = "node _buildpublic.js"
 * Safe to run locally to verify:  node _buildpublic.js
 *
 * Whitelist model: only the files enumerated below are copied. Anything not
 * on the whitelist is, by construction, excluded from the public site.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname);
const pub = path.join(root, 'public');

// The complete whitelist of public assets. `src` is relative to the repo root;
// `dest` is relative to public/. Everything not listed here is excluded.
const PUBLIC_ASSETS = [
  { src: 'verqyo.html', dest: 'index.html' },
  { src: 'y-symbol-black.svg', dest: 'y-symbol-black.svg' },
  { src: 'y-symbol-white.svg', dest: 'y-symbol-white.svg' },
];


// Forbidden filenames that must never appear inside public/ (defense in depth:
// catch a regression where an internal file is accidentally staged).
const FORBIDDEN = new Set([
  'netlify.toml', '.tunnel', '_audit', '_backup', '_img_split', '_perf',
  'lighthouse', 'node_modules', 'package.json', 'package-lock.json',
  'verqyo-original.html', 'verqyo.html.backup', 'verqyo.html.bak-20261127-211709',
  'verqyo.html.final-audit-backup', 'verqyo.html.final-audit-pre-check',
  'verqyo.html.pre-audit-backup-20261201-213347', 'verqyo.html.pre-image-fix',
  'verqyo.html.backup-20261202-172311', 'tunnel.log', 'server.log',
  '_serve8811.js', 'test-verqyo.js', 'test-admin.js', 'test-security.js',
  'test-hero.js', 'accessibility-test.js', 'build_registry.py',
  '_buildpublic.js', 'skills-registry.json',
]);

function fail(msg) {
  console.error('[buildpublic] ERROR: ' + msg);
  process.exit(1);
}

// 1. Reset public/ so it always mirrors the current source exactly.
if (fs.existsSync(pub)) {
  fs.rmSync(pub, { recursive: true, force: true });
}
fs.mkdirSync(pub, { recursive: true });
fs.mkdirSync(path.join(pub, 'media'), { recursive: true });

// 2. Copy the whitelisted top-level assets.
const manifest = [];
for (const a of PUBLIC_ASSETS) {
  const s = path.join(root, a.src);
  const d = path.join(pub, a.dest);
  if (!fs.existsSync(s)) {
    // The storefront HTML is mandatory; an SVG is optional brand material.
    if (a.dest === 'index.html') {
      fail('required storefront source missing: ' + a.src);
    }
    continue;
  }
  fs.copyFileSync(s, d);
  manifest.push(a.dest);
}


// 3. Copy every media asset into public/media/.
const mediaDir = path.join(root, 'media');
if (!fs.existsSync(mediaDir)) fail('required media/ directory missing');
const mediaFiles = fs.readdirSync(mediaDir).filter((f) => !f.startsWith('.') && f !== 'three');
for (const f of mediaFiles) {
  const src = path.join(mediaDir, f);
  const stat = fs.statSync(src);
  if (stat.isFile()) {
    fs.copyFileSync(src, path.join(pub, 'media', f));
    manifest.push('media/' + f);
  }
}

// 4. Verify: public/ contains ONLY the whitelisted files (nothing else).
function listDir(dir, prefix) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = prefix ? prefix + '/' + e.name : e.name;
    if (e.isDirectory()) out.push(...listDir(path.join(dir, e.name), p));
    else out.push(p);
  }
  return out;
}
const produced = listDir(pub, '');
const allowed = new Set(['index.html', 'media', ...mediaFiles.map((f) => 'media/' + f),
  'y-symbol-black.svg', 'y-symbol-white.svg']);
const leaks = produced.filter((p) => !allowed.has(p));
if (leaks.length) fail('non-whitelisted file(s) staged in public/: ' + leaks.join(', '));
for (const p of produced) {
  const base = p.split('/').pop();
  if (FORBIDDEN.has(base)) fail('forbidden internal file staged: ' + p);
}

console.log('[buildpublic] public/ ready — ' + manifest.length + ' asset(s):');
for (const m of manifest) console.log('  ' + m);
console.log('[buildpublic] verification passed: only whitelisted storefront assets present.');
