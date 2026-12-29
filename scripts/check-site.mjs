// SPDX-License-Identifier: MIT OR Apache-2.0
// Static checker for browser JavaScript under site/ (/app/, /lab/, /spot/, legal-intake.js).
// Emits declaration files for protocol/*.ts into node_modules/.cache/send-site-types/app
// so site/tsconfig.json can type-check site/ scripts against protocol exports without
// polluting the repository or requiring a prior site build.
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const tscBin = resolve(rootDir, 'node_modules/typescript/bin/tsc');
const cacheDir = resolve(rootDir, 'node_modules/.cache/send-site-types');
const declOutDir = resolve(cacheDir, 'app');

rmSync(cacheDir, { recursive: true, force: true });
mkdirSync(declOutDir, { recursive: true });

execFileSync(
  process.execPath,
  [
    tscBin,
    '--project', 'tsconfig.json',
    '--declaration',
    '--emitDeclarationOnly',
    '--noEmit', 'false',
    '--outDir', declOutDir,
    '--rootDir', '.',
  ],
  { cwd: rootDir, stdio: 'inherit' },
);

execFileSync(
  process.execPath,
  [tscBin, '-p', 'site/tsconfig.json'],
  { cwd: rootDir, stdio: 'inherit' },
);

const extraSyntaxTargets = [
  'site/app/sw.js',
  'site/lab/sw.js',
  'site/spot/sw.js',
  'site/contact-embed.js',
  'site/receipt-verifier-embed.js',
  'site/legal-intake.mjs',
  'site/build.mjs',
];
for (const relPath of extraSyntaxTargets) {
  execFileSync(process.execPath, ['--check', relPath], { cwd: rootDir, stdio: 'inherit' });
}
