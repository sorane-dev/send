#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * 2-Organization Inter-Org PQC File Transfer PoC E2E Runner.
 *
 * Spawns two independent relays enforcing DS-5x1 `gov-pqc-2027`:
 *   - Org A: Rust relay (`target/debug/send-relay-bin`)
 *   - Org B: Node relay + Web UI (`deploy/container/server.mjs`)
 *
 * Exercises:
 *   1. CLI -> CLI file transfer (Org A -> Org B) with ML-DSA-65 + X-Wing,
 *      `send-client doctor`, `well-known-init`, `send-file`, `save-file --ack`,
 *      3-layer receipt bundle collection (`send-client receipts`), PQC timestamp
 *      attachment (`sha-384` + `ML-DSA-65`), offline Rust verification
 *      (`send-client receipt-verify --require-timestamp --require-all-layers`),
 *      and tamper detection.
 *   2. Web/TS client -> Rust CLI `watch` quarantine intake (Org B -> Org A)
 *      with automatic L3 `RecipientReceiptCredential` issuance and TS-side
 *      3-layer PQC verification under `GOV_PQC_2027_POLICY`.
 *   3. Live Crypto Posture audit reconciliation (`CA-AUD-01`) asserting
 *      `classical_ratio === 0` and `pqc_events > 0` on both Org A and Org B relays.
 */

import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';

import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  fetchDeliveryReceipts,
  sealAndDeliverDocumentAuto,
} from '../protocol/delivery-client.js';
import {
  attachPqcTimestampToReceipt,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import { GOV_PQC_2027_PROFILE, toAgilityPolicy } from '../protocol/ds5x1-profile.js';
import { reconcileAuditWithCbom } from './check-live-crypto-audit.mjs';

const GOV_PQC_2027_POLICY = toAgilityPolicy(GOV_PQC_2027_PROFILE);

const execFileAsync = promisify(execFile);

async function reserveLoopbackPort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

async function startRelay({ name, bin, args, dir, profile = 'gov-pqc-2027', relayKey = null }) {
  const port = await reserveLoopbackPort();
  const relayBase = `http://127.0.0.1:${port}/api/delivery/v1`;
  const adminToken = randomUUID();
  const child = spawn(bin, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: process.env.PATH,
      PORT: String(port),
      RELAY_PUBLIC_URL: relayBase,
      DB_PATH: join(dir, `${name}.sqlite`),
      BLOB_DIR: join(dir, `${name}-blobs`),
      DELIVERY_AGILITY_POLICY: profile,
      ADMIN_AUTH_TOKEN: adminToken,
      ...(relayKey ? { RELAY_SIGNING_KEY_JWK: JSON.stringify(relayKey.privateJwk) } : {}),
    },
  });
  let stderrTail = '';
  child.stderr?.on('data', (chunk) => {
    stderrTail = (stderrTail + chunk.toString()).slice(-2000);
  });
  await once(child, 'spawn');
  const exited = once(child, 'exit');

  const deadline = Date.now() + 20_000;
  let issuer = null;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`${name} relay exited prematurely (${child.exitCode}/${child.signalCode}): ${stderrTail}`);
    }
    const ready = await fetch(`${relayBase}/receipt-issuer`, {
      signal: AbortSignal.timeout(1000),
    })
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null);
    if (ready?.issuer) {
      issuer = ready.issuer;
      break;
    }
    await delay(100);
  }
  if (!issuer) {
    child.kill('SIGKILL');
    await exited;
    throw new Error(`${name} relay readiness timeout: ${stderrTail}`);
  }

  return {
    name,
    port,
    relayBase,
    rootUrl: `http://127.0.0.1:${port}`,
    adminToken,
    issuer,
    async stop() {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
      }
      await exited;
    },
  };
}

async function runCliJson(clientBin, args) {
  const { stdout } = await execFileAsync(clientBin, args, { timeout: 60_000 });
  return JSON.parse(stdout);
}

export async function runInterorgPocE2e(options = {}) {
  const repoRoot = resolve(options.repoRoot ?? process.cwd());
  const clientBin = resolve(repoRoot, options.clientBin ?? 'target/debug/send-client');
  const rustRelayBin = resolve(repoRoot, options.rustRelayBin ?? 'target/debug/send-relay-bin');
  const outDir = options.outDir ? resolve(options.outDir) : null;
  const workDir = await mkdtemp(join(tmpdir(), 'sorane-interorg-poc-'));

  let orgA = null;
  let orgB = null;
  try {
    // 1. Start two independent organization relays under strict gov-pqc-2027
    const orgBRelayKey = await generateSigningKeyPair('ML-DSA-65');
    orgA = await startRelay({
      name: 'org-a-rust',
      bin: rustRelayBin,
      args: [],
      dir: workDir,
    });
    orgB = await startRelay({
      name: 'org-b-node',
      bin: process.execPath,
      args: [resolve(repoRoot, 'deploy/container/server.mjs')],
      dir: workDir,
      relayKey: orgBRelayKey,
    });

    // 2. Pre-flight diagnostics on both relays via `send-client doctor`
    const doctorA = await runCliJson(clientBin, ['doctor', orgA.relayBase]);
    const doctorB = await runCliJson(clientBin, ['doctor', orgB.relayBase]);
    assert.equal(doctorA.passed, true, 'Org A (Rust) doctor failed');
    assert.equal(doctorB.passed, true, 'Org B (Node) doctor failed');

    // 3. Provision PQC identities (ML-DSA-65 + X-Wing) for Org A and Org B
    const aliceKey = join(workDir, 'org-a-alice.json');
    const bobKey = join(workDir, 'org-b-bob.json');
    const alice = await runCliJson(clientBin, ['keygen', aliceKey]);
    const bob = await runCliJson(clientBin, ['keygen', bobKey]);
    assert.equal(alice.signing_alg, 'ML-DSA-65');
    assert.equal(alice.encryption_alg, 'X-Wing');
    assert.equal(bob.signing_alg, 'ML-DSA-65');
    assert.equal(bob.encryption_alg, 'X-Wing');

    await runCliJson(clientBin, ['manifest', aliceKey, orgA.relayBase, '1']);
    await runCliJson(clientBin, ['manifest', bobKey, orgB.relayBase, '1']);

    // Build signed /.well-known/sorane-send.json descriptor for Org A
    const wellKnownPath = join(workDir, 'org-a-well-known.json');
    const wellKnown = await runCliJson(clientBin, [
      'well-known-init',
      aliceKey,
      orgA.relayBase,
      wellKnownPath,
    ]);
    assert.equal(wellKnown.did, alice.did);
    assert.ok(typeof wellKnown.proof === 'string' && wellKnown.proof.length > 0);

    // =========================================================================
    // Scenario 1: CLI -> CLI encrypted file transfer (Org A -> Org B)
    //             + 3-layer PQC receipts + PQC timestamp + offline verification
    // =========================================================================
    const sampleFile = join(workDir, 'contract-2026-q4.pdf');
    const sampleBytes = Buffer.concat([
      Buffer.from('%PDF-1.7\n% soraneSend Inter-Org PQC PoC Document\n'),
      randomBytes(64 * 1024),
    ]);
    await writeFile(sampleFile, sampleBytes);
    const expectedSha256 = createHash('sha256').update(sampleBytes).digest('hex');

    const sent = await runCliJson(clientBin, [
      'send-file',
      aliceKey,
      orgB.relayBase,
      bob.key_hash,
      sampleFile,
    ]);
    assert.equal(sent.doc_sha256, expectedSha256);
    assert.equal(sent.has_submission_receipt, true);

    const bobInbox = await runCliJson(clientBin, ['inbox', bobKey, orgB.relayBase]);
    assert.equal(bobInbox.length, 1);
    assert.equal(bobInbox[0].envelope_id, sent.envelope_id);
    assert.equal(bobInbox[0].doc_sha256, expectedSha256);

    const receivedFile = join(workDir, 'received-contract-2026-q4.pdf');
    const saved = await runCliJson(clientBin, [
      'save-file',
      bobKey,
      orgB.relayBase,
      sent.envelope_id,
      receivedFile,
      '--ack',
    ]);
    assert.equal(saved.doc_sha256, expectedSha256);
    assert.equal(saved.acknowledged, true);
    const receivedBytes = await readFile(receivedFile);
    assert.equal(Buffer.compare(sampleBytes, receivedBytes), 0, 'decrypted file bytes mismatch');

    // Collect & verify all 3 layers via CLI
    const bundlePath = join(workDir, 'receipt-bundle-scenario1.json');
    const receiptsRes = await runCliJson(clientBin, [
      'receipts',
      aliceKey,
      orgB.relayBase,
      sent.envelope_id,
      '--recipient-bucket',
      bob.key_hash,
      '--profile',
      'gov-pqc-2027',
      '--relay-issuer',
      orgB.issuer,
      '--recipient-did',
      bob.did,
      '--doc-sha256',
      expectedSha256,
      '--require-all-layers',
      '--out',
      bundlePath,
    ]);
    assert.equal(receiptsRes.verification.valid, true);
    assert.equal(receiptsRes.verification.all_three_layers_verified, true);
    assert.equal(receiptsRes.verification.submission.alg, 'ML-DSA-65');
    assert.equal(receiptsRes.verification.delivery.alg, 'ML-DSA-65');
    assert.equal(receiptsRes.verification.recipient.alg, 'ML-DSA-65');
    assert.equal(receiptsRes.verification.recipient.doc_sha256, expectedSha256);

    // Attach PQC TSA timestamp evidence (`sha-384` + `ML-DSA-65`) to all 3 layers
    // and verify offline with Rust `send-client receipt-verify --require-timestamp`
    const tsa = await generateSigningKeyPair('ML-DSA-65');
    const bundle = JSON.parse(await readFile(bundlePath, 'utf8'));
    const bobBundle = JSON.parse(await readFile(bobKey, 'utf8'));
    const bobPubJwk = bobBundle.signing.MlDsa65.public_jwk;
    const bobPrivJwk = {
      ...bobPubJwk,
      priv: Buffer.from(bobBundle.signing.MlDsa65.seed).toString('base64url'),
    };
    const genTimeIso = new Date(Date.now() + 2_000).toISOString();
    bundle.submission_receipt = await attachPqcTimestampToReceipt(bundle.submission_receipt, {
      issuerPrivateJwk: orgBRelayKey.privateJwk,
      issuerPublicJwk: orgBRelayKey.publicJwk,
      tsaPrivateJwk: tsa.privateJwk,
      tsaPublicJwk: tsa.publicJwk,
      hashAlg: 'sha-384',
      genTimeIso,
    });
    bundle.delivery_receipt = await attachPqcTimestampToReceipt(bundle.delivery_receipt, {
      issuerPrivateJwk: orgBRelayKey.privateJwk,
      issuerPublicJwk: orgBRelayKey.publicJwk,
      tsaPrivateJwk: tsa.privateJwk,
      tsaPublicJwk: tsa.publicJwk,
      hashAlg: 'sha-384',
      genTimeIso,
    });
    bundle.recipient_receipt = await attachPqcTimestampToReceipt(bundle.recipient_receipt, {
      issuerPrivateJwk: bobPrivJwk,
      issuerPublicJwk: bobPubJwk,
      tsaPrivateJwk: tsa.privateJwk,
      tsaPublicJwk: tsa.publicJwk,
      hashAlg: 'sha-384',
      genTimeIso,
    });
    const tsBundlePath = join(workDir, 'receipt-bundle-scenario1-timestamped.json');
    await writeFile(tsBundlePath, JSON.stringify(bundle, null, 2));

    const offlineVerify = await runCliJson(clientBin, [
      'receipt-verify',
      tsBundlePath,
      '--profile',
      'gov-pqc-2027',
      '--relay-issuer',
      orgB.issuer,
      '--recipient-did',
      bob.did,
      '--doc-sha256',
      expectedSha256,
      '--tsa-did',
      tsa.did,
      '--require-timestamp',
      '--require-all-layers',
    ]);
    assert.equal(offlineVerify.valid, true);
    assert.equal(offlineVerify.all_three_layers_verified, true);
    assert.equal(offlineVerify.submission.timestamp_verified, true);
    assert.equal(offlineVerify.delivery.timestamp_verified, true);
    assert.equal(offlineVerify.recipient.timestamp_verified, true);

    // Negative check: tampered expected doc_sha256 MUST fail offline verification
    const wrongSha = `${expectedSha256.startsWith('0') ? '1' : '0'}${expectedSha256.slice(1)}`;
    await assert.rejects(
      execFileAsync(clientBin, [
        'receipt-verify',
        tsBundlePath,
        '--profile',
        'gov-pqc-2027',
        '--doc-sha256',
        wrongSha,
        '--require-all-layers',
      ]),
      'tampered doc_sha256 must fail offline verification',
    );

    // =========================================================================
    // Scenario 2: Web/TS Hybrid Client (Org B) -> Rust CLI `watch` (Org A)
    //             Verifies cross-runtime browser->CLI quarantine + 3-layer receipts
    // =========================================================================
    const webSenderSign = await generateSigningKeyPair('ML-DSA-65');
    const webSenderEnc = await generateEncryptionKeyPair('#enc-1', 'X-Wing');
    const webSenderKh = await keyHashFromDid(webSenderSign.did);
    const webManifest = await createSignedManifest({
      rootPrivateJwk: webSenderSign.privateJwk,
      rootPublicJwk: webSenderSign.publicJwk,
      encryptionKeys: [{ id: webSenderEnc.id, alg: webSenderEnc.alg, publicKeyJwk: webSenderEnc.publicJwk }],
      relays: [{ priority: 1, url: orgB.relayBase, provider: 'custom' }],
      seq: 1,
    });
    const pubWebRes = await fetch(`${orgB.relayBase}/manifests/${webSenderKh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(webManifest),
    });
    assert.equal(pubWebRes.status, 200, 'Web/TS sender manifest publish failed');

    // Fetch Org A's manifest from Org A's Rust relay
    const orgAManifestRes = await fetch(`${orgA.relayBase}/manifests/${alice.key_hash}`);
    assert.equal(orgAManifestRes.status, 200);
    const orgAManifest = await orgAManifestRes.json();

    const webDocBytes = new TextEncoder().encode('Inter-Org Hybrid Web->CLI PQC Transfer Report 2026\n');
    const webDocSha256 = createHash('sha256').update(webDocBytes).digest('hex');
    const webDelivery = await sealAndDeliverDocumentAuto({
      senderPrivateJwk: webSenderSign.privateJwk,
      senderPublicJwk: webSenderSign.publicJwk,
      recipientManifest: orgAManifest,
      docId: `poc-web-${randomUUID().slice(0, 8)}`,
      bytes: webDocBytes,
      filename: 'org-b-report.txt',
      mimeType: 'text/plain',
      inlineThresholdBytes: 0, // force encrypted blob offload
    });
    assert.equal(webDelivery.result.succeeded.length, 1, 'Web/TS delivery to Org A Rust relay failed');
    const webEnvId = webDelivery.result.envelopeId;

    // Org A runs automated `send-client watch` with quarantine + destination directory
    const qDir = join(workDir, 'org-a-quarantine');
    const dDir = join(workDir, 'org-a-approved');
    const watchRes = await runCliJson(clientBin, [
      'watch',
      aliceKey,
      orgA.relayBase,
      '--quarantine-dir',
      qDir,
      '--dest-dir',
      dDir,
    ]);
    assert.equal(watchRes.saved_files.length, 1);
    const watchedBytes = await readFile(watchRes.saved_files[0]);
    assert.equal(Buffer.compare(Buffer.from(webDocBytes), watchedBytes), 0);

    // Org B Web/TS client fetches & verifies all 3 layers from Org A's Rust relay
    const orgAReceipts = await fetchDeliveryReceipts(
      { priority: 1, url: orgA.relayBase, provider: 'custom' },
      webEnvId,
      { rootPrivateJwk: webSenderSign.privateJwk, rootPublicJwk: webSenderSign.publicJwk },
      fetch,
      alice.key_hash,
    );
    const v1 = await verifyDeliveryReceiptCredential(orgAReceipts.submission_receipt, orgA.issuer, GOV_PQC_2027_POLICY, {
      requireMint: true,
    });
    const v2 = await verifyDeliveryReceiptCredential(orgAReceipts.delivery_receipt, orgA.issuer, GOV_PQC_2027_POLICY, {
      requireMint: true,
    });
    const v3 = await verifyDeliveryReceiptCredential(orgAReceipts.recipient_receipt, alice.did, GOV_PQC_2027_POLICY, {
      requireMint: true,
    });
    assert.equal(v1.valid, true, `L1 failed: ${v1.reason}`);
    assert.equal(v2.valid, true, `L2 failed: ${v2.reason}`);
    assert.equal(v3.valid, true, `L3 failed: ${v3.reason}`);
    assert.equal(orgAReceipts.recipient_receipt.credentialSubject.doc_sha256, webDocSha256);

    // =========================================================================
    // Scenario 3: Live Crypto Posture Audit Reconciliation (CA-AUD-01)
    // =========================================================================
    const cbom = JSON.parse(await readFile(resolve(repoRoot, 'docs/security/cbom.cdx.json'), 'utf8'));
    const postureA = await (
      await fetch(`${orgA.rootUrl}/internal/admin/crypto-posture`, {
        headers: { authorization: `Bearer ${orgA.adminToken}` },
      })
    ).json();
    const postureB = await (
      await fetch(`${orgB.rootUrl}/internal/admin/crypto-posture`, {
        headers: { authorization: `Bearer ${orgB.adminToken}` },
      })
    ).json();
    assert.equal(postureA.profile, 'gov-pqc-2027');
    assert.equal(postureB.profile, 'gov-pqc-2027');
    const auditA = reconcileAuditWithCbom({ events: postureA.events ?? [], cbom, maxClassicalRatio: 0.0 });
    const auditB = reconcileAuditWithCbom({ events: postureB.events ?? [], cbom, maxClassicalRatio: 0.0 });
    assert.equal(auditA.passed, true, `Org A posture audit failed: ${JSON.stringify(auditA)}`);
    assert.equal(auditB.passed, true, `Org B posture audit failed: ${JSON.stringify(auditB)}`);
    assert.ok(auditA.pqcEvents > 0 && auditA.classicalRatio === 0);
    assert.ok(auditB.pqcEvents > 0 && auditB.classicalRatio === 0);

    // =========================================================================
    // Scenario 4: soraneSites .well-known export (Rust -> TS) & Markdown certificate
    // =========================================================================
    const siteDir = join(workDir, 'org-b-site');
    const wkExport = await runCliJson(clientBin, [
      'well-known-init', bobKey, orgB.relayBase,
      '--domain', 'org-b.example.jp',
      '--acct', 'intake@org-b.example.jp',
      '--department', `intake:${bob.key_hash}:総務受付`,
      '--site-dir', siteDir,
    ]);
    assert.equal(wkExport.written.length, 2);
    const { resolveOrganizationWellKnown, selectDepartmentEndpoint } = await import('../protocol/findability.js');
    const wkJson = await readFile(join(siteDir, '.well-known/sorane-send.json'), 'utf8');
    const wfJson = await readFile(join(siteDir, '.well-known/webfinger'), 'utf8');
    const resolvedOrg = await resolveOrganizationWellKnown('org-b.example.jp', {
      allowInsecureLocalhost: true,
      fetchImpl: async () => new Response(wkJson, { status: 200, headers: { 'content-type': 'application/json' } }),
    });
    const resolvedDept = selectDepartmentEndpoint(resolvedOrg, 'intake');
    assert.equal(resolvedDept.keyHash, bob.key_hash);
    assert.equal(JSON.parse(wfJson).subject, 'acct:intake@org-b.example.jp');

    const posturePath = join(workDir, 'org-b-posture.json');
    await writeFile(posturePath, JSON.stringify({
      profile: postureB.profile,
      pqc_events: auditB.pqcEvents,
      classical_ratio: auditB.classicalRatio,
    }));
    const rustCertMd = join(workDir, 'receipt-cert-rust.md');
    const rustCertRes = await runCliJson(clientBin, [
      'receipt-report', tsBundlePath,
      '--posture', posturePath,
      '--profile', 'gov-pqc-2027',
      '--relay-issuer', orgB.issuer,
      '--recipient-did', bob.did,
      '--doc-sha256', expectedSha256,
      '--tsa-did', tsa.did,
      '--org', 'Org A -> Org B PoC',
      '--out-md', rustCertMd,
      '--require-timestamp',
      '--require-all-layers',
    ]);
    assert.equal(rustCertRes.all_three_layers_verified, true);
    const rustCertText = await readFile(rustCertMd, 'utf8');
    assert.match(rustCertText, /schema: "sorane\.delivery\.receipt_certificate\.v1"/);
    assert.match(rustCertText, /3層すべて検証済み（PASS）/);

    const { generateReceiptCertificate } = await import('./receipt-certificate.mjs');
    const nodeCertMd = join(workDir, 'receipt-cert-node.md');
    const nodeCert = await generateReceiptCertificate({
      bundlePath: tsBundlePath,
      posturePath,
      profile: 'gov-pqc-2027',
      relayIssuer: orgB.issuer,
      recipientDid: bob.did,
      docSha256: expectedSha256,
      tsaDid: tsa.did,
      organization: 'Org A -> Org B PoC',
      outMd: nodeCertMd,
      outPdf: '',
      pdfStandard: 'pdf-a2b',
      typesetBin: process.env.SORANE_TYPESET_BIN || 'sorane-typeset',
      requireAllLayers: true,
    });
    assert.equal(nodeCert.report.allThreeLayersVerified, true);
    assert.match(nodeCert.markdown, /3層すべて検証済み（PASS）/);

    const summary = {
      passed: true,
      profile: 'gov-pqc-2027',
      scenarios: {
        cli_to_cli_org_a_to_org_b: {
          envelope_id: sent.envelope_id,
          doc_sha256: expectedSha256,
          all_three_layers_verified: offlineVerify.all_three_layers_verified,
          tsa_did: tsa.did,
          timestamps_verified: true,
          tamper_rejected: true,
        },
        web_ts_to_cli_watch_org_b_to_org_a: {
          envelope_id: webEnvId,
          doc_sha256: webDocSha256,
          all_three_layers_verified: v1.valid && v2.valid && v3.valid,
          saved_file: watchRes.saved_files[0].split('/').pop(),
        },
        live_crypto_posture_audit: {
          org_a_rust: { pqc_events: auditA.pqcEvents, classical_ratio: auditA.classicalRatio },
          org_b_node: { pqc_events: auditB.pqcEvents, classical_ratio: auditB.classicalRatio },
        },
        well_known_and_certificate: {
          org_domain: 'org-b.example.jp',
          department_resolved: resolvedDept.department,
          rust_certificate_sha256: rustCertRes.bundle_sha256,
          node_certificate_sha256: nodeCert.bundleSha256,
        },
      },
    };

    if (outDir) {
      await mkdir(outDir, { recursive: true });
      await writeFile(join(outDir, 'poc-summary.json'), JSON.stringify(summary, null, 2));
      await writeFile(join(outDir, 'receipt-bundle-timestamped.json'), JSON.stringify(bundle, null, 2));
      await writeFile(join(outDir, 'receipt-certificate.md'), nodeCert.markdown);
      await writeFile(join(outDir, 'org-a-crypto-posture.json'), JSON.stringify(postureA, null, 2));
      await writeFile(join(outDir, 'org-b-crypto-posture.json'), JSON.stringify(postureB, null, 2));
    }

    return summary;
  } finally {
    if (orgA) await orgA.stop();
    if (orgB) await orgB.stop();
    await rm(workDir, { recursive: true, force: true });
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const outIdx = process.argv.indexOf('--out-dir');
  const outDir = outIdx >= 0 ? process.argv[outIdx + 1] : undefined;
  const summary = await runInterorgPocE2e({ outDir });
  console.log(JSON.stringify(summary, null, 2));
}
