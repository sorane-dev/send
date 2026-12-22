#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Generate a soraneMark-compatible Markdown delivery/receipt certificate
 * (and optional PDF/A-2b via `sorane-typeset`) from a 3-layer
 * `sorane.delivery.receipt_bundle.v1` JSON file.
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  computeReceiptBundleSha256,
  renderReceiptEvidenceMarkdown,
  verifyReceiptEvidenceBundle,
} from '../protocol/receipt-bundle.js';

const ALLOWED_PDF_STANDARDS = new Set(['pdf-a2b', 'pdf-ua1', 'pdf-a2b-ua1']);

export function parseArgs(argv) {
  const opts = {
    bundlePath: '',
    posturePath: '',
    profile: undefined,
    relayIssuer: undefined,
    recipientDid: undefined,
    docSha256: undefined,
    tsaDid: undefined,
    title: undefined,
    organization: undefined,
    outMd: '',
    outPdf: '',
    pdfStandard: 'pdf-a2b',
    typesetBin: process.env.SORANE_TYPESET_BIN || 'sorane-typeset',
    requireAllLayers: false,
    jsonSummary: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--bundle' && argv[i + 1]) opts.bundlePath = argv[++i];
    else if (a === '--posture' && argv[i + 1]) opts.posturePath = argv[++i];
    else if (a === '--profile' && argv[i + 1]) opts.profile = argv[++i];
    else if (a === '--relay-issuer' && argv[i + 1]) opts.relayIssuer = argv[++i];
    else if (a === '--recipient-did' && argv[i + 1]) opts.recipientDid = argv[++i];
    else if (a === '--doc-sha256' && argv[i + 1]) opts.docSha256 = argv[++i];
    else if (a === '--tsa-did' && argv[i + 1]) opts.tsaDid = argv[++i];
    else if (a === '--title' && argv[i + 1]) opts.title = argv[++i];
    else if (a === '--org' && argv[i + 1]) opts.organization = argv[++i];
    else if (a === '--out-md' && argv[i + 1]) opts.outMd = argv[++i];
    else if (a === '--out-pdf' && argv[i + 1]) opts.outPdf = argv[++i];
    else if (a === '--pdf-standard' && argv[i + 1]) opts.pdfStandard = argv[++i];
    else if (a === '--typeset-bin' && argv[i + 1]) opts.typesetBin = argv[++i];
    else if (a === '--require-all-layers') opts.requireAllLayers = true;
    else if (a === '--json') opts.jsonSummary = true;
    else if (!a.startsWith('-') && !opts.bundlePath) opts.bundlePath = a;
    else throw new Error(`Unknown option: ${a}`);
  }
  if (!opts.bundlePath) {
    throw new Error('Usage: node scripts/receipt-certificate.mjs --bundle <bundle.json> [--posture <posture.json>] [--out-md <cert.md>] [--out-pdf <cert.pdf>] [--pdf-standard pdf-a2b|pdf-ua1|pdf-a2b-ua1] [--require-all-layers]');
  }
  if (opts.outPdf && opts.pdfStandard && !ALLOWED_PDF_STANDARDS.has(opts.pdfStandard)) {
    throw new Error(`Unsupported --pdf-standard: ${opts.pdfStandard}`);
  }
  return opts;
}

export function runTypesetPdf(mdPath, pdfPath, { pdfStandard = 'pdf-a2b', typesetBin = 'sorane-typeset' } = {}) {
  const args = ['--auto-fonts', '--page-size', 'A4'];
  if (pdfStandard) args.push('--pdf-standard', pdfStandard);
  args.push('-o', resolve(pdfPath), resolve(mdPath));
  try {
    execFileSync(typesetBin, args, { stdio: 'pipe' });
  } catch (err) {
    const code = err && typeof err === 'object' ? err.code : undefined;
    if (code === 'ENOENT') {
      throw new Error(
        `sorane-typeset binary not found (${typesetBin}). Install soraneMark / sorane-typeset or set SORANE_TYPESET_BIN to export PDF/A-2b.`,
      );
    }
    const stderr = err && typeof err === 'object' && err.stderr ? String(err.stderr).trim() : String(err);
    throw new Error(`sorane-typeset failed: ${stderr}`);
  }
}

export async function generateReceiptCertificate(opts) {
  const bundle = JSON.parse(readFileSync(opts.bundlePath, 'utf8'));
  const cryptoPosture = opts.posturePath
    ? JSON.parse(readFileSync(opts.posturePath, 'utf8'))
    : undefined;

  const report = await verifyReceiptEvidenceBundle(bundle, {
    profileName: opts.profile,
    pinnedRelayIssuerDid: opts.relayIssuer,
    expectedRecipientDid: opts.recipientDid,
    expectedDocSha256: opts.docSha256,
    expectedTsaDid: opts.tsaDid,
  });

  const bundleSha256 = await computeReceiptBundleSha256(bundle);
  const markdown = renderReceiptEvidenceMarkdown({
    bundle,
    report,
    bundleSha256,
    title: opts.title,
    organization: opts.organization,
    cryptoPosture,
  });

  let tmpDir = '';
  try {
    let mdPathForTypeset = opts.outMd;
    if (opts.outMd) {
      writeFileSync(opts.outMd, markdown, 'utf8');
    } else if (opts.outPdf) {
      tmpDir = mkdtempSync(join(tmpdir(), 'sorane-receipt-cert-'));
      mdPathForTypeset = join(tmpDir, 'receipt-certificate.md');
      writeFileSync(mdPathForTypeset, markdown, 'utf8');
    }

    if (opts.outPdf) {
      runTypesetPdf(mdPathForTypeset, opts.outPdf, {
        pdfStandard: opts.pdfStandard,
        typesetBin: opts.typesetBin,
      });
    }
  } finally {
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  }

  return { bundle, report, bundleSha256, markdown };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const { report, bundleSha256, markdown } = await generateReceiptCertificate(opts);
    if (opts.jsonSummary || opts.outMd || opts.outPdf) {
      console.log(JSON.stringify({
        valid: report.valid,
        all_three_layers_verified: report.allThreeLayersVerified,
        profile: report.profile,
        bundle_sha256: bundleSha256,
        ...(opts.outMd ? { out_md: opts.outMd } : {}),
        ...(opts.outPdf ? { out_pdf: opts.outPdf, pdf_standard: opts.pdfStandard } : {}),
      }, null, 2));
    } else {
      process.stdout.write(markdown);
    }
    if (!report.valid || (opts.requireAllLayers && !report.allThreeLayersVerified)) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
