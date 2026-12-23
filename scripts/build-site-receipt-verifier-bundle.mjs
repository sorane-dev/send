#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Bundle `site/receipt-verifier-embed.js` + `protocol/site-receipt-verifier.ts`
 * + PQC verification primitives into a single self-contained, CSP-strict browser ESM
 * module (`dist/send-receipt-verifier.mjs`) for embedding in `soraneSites`
 * (`view: send-receipt-verifier`).
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ENTRY = resolve(ROOT, 'site/receipt-verifier-embed.js');
const OUT_FILE = resolve(ROOT, process.argv[2] || 'dist/send-receipt-verifier.mjs');

function findEsbuild() {
  const candidates = [
    resolve(ROOT, 'node_modules/.bin/esbuild'),
    resolve(ROOT, '../sites/node_modules/.bin/esbuild'),
    'esbuild',
  ];
  for (const c of candidates) {
    if (c === 'esbuild' || existsSync(c)) return c;
  }
  throw new Error('esbuild binary not found');
}

mkdirSync(dirname(OUT_FILE), { recursive: true });
const esbuildBin = findEsbuild();
execFileSync(
  esbuildBin,
  [
    ENTRY,
    '--bundle',
    '--format=esm',
    '--platform=browser',
    '--target=es2022',
    '--minify',
    '--define:process.env.NODE_ENV="production"',
    `--outfile=${OUT_FILE}`,
  ],
  { cwd: ROOT, stdio: 'inherit' },
);

const bytes = readFileSync(OUT_FILE);
const sha256 = createHash('sha256').update(bytes).digest('hex');
const sizeKb = (statSync(OUT_FILE).size / 1024).toFixed(1);
console.log(`Built ${OUT_FILE} (${sizeKb} KB, sha256=${sha256})`);
