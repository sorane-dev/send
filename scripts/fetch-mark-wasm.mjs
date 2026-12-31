#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Download, SHA-256 verify, and stage pinned `@sorane/xml` v0.13.0 (`sorane-dev/xml`,
 * consolidated from `@sorane/gov-xml`) and `@sorane/mark` v1.2.0 (`sorane-dev/mark`)
 * WebAssembly assets into `site/app/wasm/` so `npm run build:site` bundles them into
 * `dist/app/wasm/` for on-demand zero-knowledge attachment previews and guide chat rendering.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PINNED_SORANE_MARK_RELEASE } from '../protocol/attachment-preview.js';

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

export function parseArgs(argv) {
  const opts = {
    outDir: join(REPO_ROOT, 'site/app/wasm'),
    fromDir: '',
    govXmlOnly: false,
    markOnly: false,
    diagrams: false,
    allMarkFences: false,
    ifMissing: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out-dir' && argv[i + 1]) opts.outDir = resolve(argv[++i]);
    else if (a === '--from-dir' && argv[i + 1]) opts.fromDir = resolve(argv[++i]);
    else if (a === '--gov-xml-only') opts.govXmlOnly = true;
    else if (a === '--mark-only') opts.markOnly = true;
    else if (a === '--diagrams') opts.diagrams = true;
    else if (a === '--all-fences') opts.allMarkFences = true;
    else if (a === '--if-missing') opts.ifMissing = true;
    else throw new Error(`Unknown option: ${a}`);
  }
  return opts;
}

export function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

async function acquireVerifiedTarball(assetName, repo, releaseTag, destPath, fromDir) {
  const expectedSha = PINNED_SORANE_MARK_RELEASE.sha256[assetName];
  if (!expectedSha) {
    throw new Error(`No pinned SHA-256 hash for asset: ${assetName}`);
  }
  if (fromDir) {
    const localPath = join(fromDir, assetName);
    if (!existsSync(localPath)) {
      throw new Error(`Expected tarball not found in --from-dir: ${localPath}`);
    }
    cpSync(localPath, destPath);
  } else {
    const url = `https://github.com/${repo}/releases/download/${releaseTag}/${assetName}`;
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`Failed to download ${url} (HTTP ${res.status})`);
    }
    writeFileSync(destPath, Buffer.from(await res.arrayBuffer()));
  }
  const actualSha = sha256File(destPath);
  if (actualSha !== expectedSha) {
    throw new Error(`SHA-256 mismatch for ${assetName}: expected ${expectedSha}, got ${actualSha}`);
  }
}

function stageExtractedFiles(extractDir, targetDir, keepEntries) {
  rmSync(targetDir, { recursive: true, force: true });
  mkdirSync(targetDir, { recursive: true });
  // Support tarballs that either unpack directly or inside a single top-level directory
  // (e.g. `sorane-xml-wasm/`, `sorane-mark-wasm/`, or `package/`).
  let sourceRoot = extractDir;
  if (!existsSync(join(sourceRoot, 'loader.mjs'))) {
    const entries = readdirSync(extractDir, { withFileTypes: true }).filter((d) => d.isDirectory());
    for (const entry of entries) {
      const candidate = join(extractDir, entry.name);
      if (existsSync(join(candidate, 'loader.mjs'))) {
        sourceRoot = candidate;
        break;
      }
    }
  }
  if (!existsSync(join(sourceRoot, 'loader.mjs'))) {
    throw new Error(`loader.mjs not found in extracted archive (${extractDir})`);
  }
  for (const rel of keepEntries) {
    const src = join(sourceRoot, rel);
    if (existsSync(src)) {
      cpSync(src, join(targetDir, rel), { recursive: true });
    }
  }
}

export async function fetchMarkWasmAssets(opts) {
  const tmp = mkdtempSync(join(tmpdir(), 'sorane-wasm-fetch-'));
  const staged = [];
  try {
    mkdirSync(opts.outDir, { recursive: true });

    if (!opts.markOnly) {
      const asset = PINNED_SORANE_MARK_RELEASE.assets.govXmlWasm;
      const govXmlRepo = PINNED_SORANE_MARK_RELEASE.govXmlRepo ?? PINNED_SORANE_MARK_RELEASE.repo;
      const tarPath = join(tmp, asset);
      const extractDir = join(tmp, 'gov-xml-extract');
      mkdirSync(extractDir, { recursive: true });
      await acquireVerifiedTarball(asset, govXmlRepo, PINNED_SORANE_MARK_RELEASE.govXmlTag, tarPath, opts.fromDir);
      execFileSync('tar', ['-xzf', tarPath, '-C', extractDir]);
      const dest = join(opts.outDir, 'gov-xml');
      stageExtractedFiles(extractDir, dest, ['loader.mjs', 'full', 'LICENSE-MIT', 'LICENSE-APACHE']);
      staged.push({
        asset,
        repo: govXmlRepo,
        tag: PINNED_SORANE_MARK_RELEASE.govXmlTag,
        target: dest,
        sha256: PINNED_SORANE_MARK_RELEASE.sha256[asset],
      });
    }

    if (!opts.govXmlOnly) {
      const asset = PINNED_SORANE_MARK_RELEASE.assets.markWasm;
      const expectedSha = PINNED_SORANE_MARK_RELEASE.sha256[asset];
      const profile = opts.allMarkFences ? 'all-fences' : (opts.diagrams ? 'core+diagrams' : 'core');
      const dest = join(opts.outDir, 'mark');
      const manifestPath = join(dest, '.staged-manifest.json');
      if (opts.ifMissing && existsSync(manifestPath) && existsSync(join(dest, 'core/sorane_mark_bg.wasm'))) {
        try {
          const prev = JSON.parse(readFileSync(manifestPath, 'utf8'));
          if (
            prev.tag === PINNED_SORANE_MARK_RELEASE.tag
            && prev.sha256 === expectedSha
            && prev.profile === profile
            && (!opts.diagrams || existsSync(join(dest, 'diagrams/sorane_mark_bg.wasm')))
          ) {
            staged.push({
              asset,
              repo: PINNED_SORANE_MARK_RELEASE.repo,
              tag: PINNED_SORANE_MARK_RELEASE.tag,
              target: dest,
              sha256: expectedSha,
              profile,
              cached: true,
            });
            return {
              release: PINNED_SORANE_MARK_RELEASE.tag,
              govXmlRepo: PINNED_SORANE_MARK_RELEASE.govXmlRepo ?? PINNED_SORANE_MARK_RELEASE.repo,
              govXmlRelease: PINNED_SORANE_MARK_RELEASE.govXmlTag,
              staged,
            };
          }
        } catch {
          // Re-fetch when manifest is unreadable.
        }
      }
      const tarPath = join(tmp, asset);
      const extractDir = join(tmp, 'mark-extract');
      mkdirSync(extractDir, { recursive: true });
      await acquireVerifiedTarball(asset, PINNED_SORANE_MARK_RELEASE.repo, PINNED_SORANE_MARK_RELEASE.tag, tarPath, opts.fromDir);
      execFileSync('tar', ['-xzf', tarPath, '-C', extractDir]);
      const keep = opts.allMarkFences
        ? ['loader.mjs', 'sorane-mark.css', 'core', 'diagrams', 'maps', 'plantuml', 'specifications', 'browser-mockups', 'calendars', 'canvases', 'rdf', 'terminals', 'references', 'grammars', 'LICENSE-MIT', 'LICENSE-APACHE']
        : opts.diagrams
          ? ['loader.mjs', 'sorane-mark.css', 'core', 'diagrams', 'LICENSE-MIT', 'LICENSE-APACHE']
          : ['loader.mjs', 'sorane-mark.css', 'core', 'LICENSE-MIT', 'LICENSE-APACHE'];
      stageExtractedFiles(extractDir, dest, keep);
      writeFileSync(manifestPath, JSON.stringify({
        repo: PINNED_SORANE_MARK_RELEASE.repo,
        tag: PINNED_SORANE_MARK_RELEASE.tag,
        asset,
        sha256: expectedSha,
        profile,
      }, null, 2) + '\n');
      staged.push({
        asset,
        repo: PINNED_SORANE_MARK_RELEASE.repo,
        tag: PINNED_SORANE_MARK_RELEASE.tag,
        target: dest,
        sha256: expectedSha,
        profile,
      });
    }
    return {
      release: PINNED_SORANE_MARK_RELEASE.tag,
      govXmlRepo: PINNED_SORANE_MARK_RELEASE.govXmlRepo ?? PINNED_SORANE_MARK_RELEASE.repo,
      govXmlRelease: PINNED_SORANE_MARK_RELEASE.govXmlTag,
      staged,
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const result = await fetchMarkWasmAssets(opts);
    console.log(JSON.stringify(result, null, 2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
