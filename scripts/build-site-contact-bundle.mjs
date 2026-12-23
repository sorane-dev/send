#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Bundle `site/contact-embed.js` (and `protocol/site-contact-intake.ts` + PQC
 * X-Wing / ML-DSA-65 vendor primitives) into a standalone, CSP-strict ESM asset
 * for `soraneSites` (`site.contact.form.transport: "sorane-send"`).
 */

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

function findEsbuildBin() {
  const candidates = [
    join(REPO_ROOT, 'node_modules/.bin/esbuild'),
    '/home/antigravity/sorane-dev/sites/node_modules/.bin/esbuild',
    'esbuild',
  ];
  for (const c of candidates) {
    if (c === 'esbuild' || existsSync(c)) return c;
  }
  return 'esbuild';
}

const outArgIdx = process.argv.indexOf('--out');
const outFile = resolve(
  outArgIdx >= 0 && process.argv[outArgIdx + 1]
    ? process.argv[outArgIdx + 1]
    : join(REPO_ROOT, 'dist/contact-send.mjs'),
);

mkdirSync(dirname(outFile), { recursive: true });
const esbuildBin = findEsbuildBin();
execFileSync(
  esbuildBin,
  [
    join(REPO_ROOT, 'site/contact-embed.js'),
    '--bundle',
    '--format=esm',
    '--platform=browser',
    '--target=es2022',
    '--minify',
    `--outfile=${outFile}`,
  ],
  { stdio: 'inherit' },
);

const bytes = readFileSync(outFile);
const sha256 = createHash('sha256').update(bytes).digest('hex');
console.log(JSON.stringify({ outFile, bytes: bytes.byteLength, sha256 }, null, 2));
