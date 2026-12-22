// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { GOV_PQC_2027_PROFILE, toAgilityPolicy } from '../protocol/ds5x1-profile.js';
import { runBlackboxConformance } from '../scripts/check-conformance-blackbox.mjs';
import { parseAuditJsonl, reconcileAuditWithCbom } from '../scripts/check-live-crypto-audit.mjs';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { createMemoryCryptoAuditCollector } from '../worker/crypto-audit.js';

const CHECKED_IN_CBOM = JSON.parse(readFileSync('docs/security/cbom.cdx.json', 'utf8'));

test('DS-5x2 §11.4.4 black-box conformance suite passes 10/10 checks against Worker relay & CLI --self-test', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const collector = createMemoryCryptoAuditCollector();
  const options = {
    ...deliveryRelayOptionsFromEnv({}, { blobStore }),
    agilityPolicy: toAgilityPolicy(GOV_PQC_2027_PROFILE),
    adminAuthToken: 'blackbox-admin-token',
    auditCollector: collector,
  };
  const fetchImpl = async (input, init = {}) => {
    const u = typeof input === 'string' ? input : input.url;
    const res = await dispatchDeliveryRelay(new Request(u, init), store, options);
    if (!res) throw new Error(`Unrouted: ${u}`);
    return res;
  };

  const report = await runBlackboxConformance({
    relayUrl: 'https://relay.example.jp/api/delivery/v1',
    fetchImpl,
    profile: GOV_PQC_2027_PROFILE,
  });
  assert.equal(report.passed, true, JSON.stringify(report, null, 2));
  assert.equal(report.passedCount, 10);
  assert.equal(report.total, 10);

  const cliOut = execFileSync(
    process.execPath,
    ['scripts/check-conformance-blackbox.mjs', '--self-test', '--json'],
    { encoding: 'utf8' },
  );
  const cliReport = JSON.parse(cliOut);
  assert.equal(cliReport.passed, true);
  assert.equal(cliReport.passedCount, 10);
});

test('Zero-knowledge crypto audit endpoint (/admin/crypto-posture) & CBOM reconciliation CLI enforce policy', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const collector = createMemoryCryptoAuditCollector();
  const options = {
    ...deliveryRelayOptionsFromEnv({}, { blobStore }),
    agilityPolicy: toAgilityPolicy(GOV_PQC_2027_PROFILE),
    adminAuthToken: 'audit-secret-token',
    auditCollector: collector,
  };
  const fetchImpl = async (input, init = {}) => {
    const u = typeof input === 'string' ? input : input.url;
    const res = await dispatchDeliveryRelay(new Request(u, init), store, options);
    if (!res) throw new Error(`Unrouted: ${u}`);
    return res;
  };

  await runBlackboxConformance({
    relayUrl: 'https://relay.example.jp/api/delivery/v1',
    fetchImpl,
    profile: GOV_PQC_2027_PROFILE,
  });

  const unauthRes = await fetchImpl('https://relay.example.jp/api/delivery/v1/admin/crypto-posture');
  assert.equal(unauthRes.status, 401);

  const postureRes = await fetchImpl('https://relay.example.jp/api/delivery/v1/admin/crypto-posture', {
    headers: { authorization: 'Bearer audit-secret-token' },
  });
  assert.equal(postureRes.status, 200);
  const posture = await postureRes.json();
  assert.equal(posture.ok, true);
  assert.ok(posture.summary.total_events >= 5);
  assert.ok(posture.summary.pqc_events >= 3);
  assert.ok(posture.summary.denied >= 1);

  const jsonlRes = await fetchImpl('https://relay.example.jp/api/delivery/v1/admin/crypto-posture?format=jsonl', {
    headers: { authorization: 'Bearer audit-secret-token' },
  });
  assert.equal(jsonlRes.status, 200);
  const jsonlText = await jsonlRes.text();
  const parsedEvents = parseAuditJsonl(jsonlText);
  assert.equal(parsedEvents.length, posture.summary.total_events);

  const recPass = reconcileAuditWithCbom({
    events: parsedEvents,
    cbom: CHECKED_IN_CBOM,
    maxClassicalRatio: 0.5,
  });
  assert.equal(recPass.passed, true, JSON.stringify(recPass, null, 2));
  assert.deepEqual(recPass.uninventoriedAlgs, []);

  const recStrictFail = reconcileAuditWithCbom({
    events: parsedEvents,
    cbom: CHECKED_IN_CBOM,
    maxClassicalRatio: 0.0,
  });
  assert.equal(recStrictFail.passed, false);

  const recUnknown = reconcileAuditWithCbom({
    events: [{ ts: 1, event: 'submit', outcome: 'allowed', profile: 'test', alg: 'UNLISTED-999' }],
    cbom: CHECKED_IN_CBOM,
  });
  assert.equal(recUnknown.passed, false);
  assert.deepEqual(recUnknown.uninventoriedAlgs, ['UNLISTED-999']);
});

test('gov-pqc-2027 keeps existing issuer keys intact and refuses signing with verify-only keys', async () => {
  const { generateRelaySigningKey } = await import('../worker/delivery-relay.js');
  const existing = await generateRelaySigningKey('ES256');
  const options = deliveryRelayOptionsFromEnv({ DELIVERY_AGILITY_POLICY: 'gov-pqc-2027' }, {
    getRelaySigningKey: async (alg) => {
      assert.equal(alg, 'ML-DSA-65');
      return existing;
    },
  });
  const response = await dispatchDeliveryRelay(
    new Request('https://relay.example.jp/api/delivery/v1/receipt-issuer'),
    createMemoryDeliveryRelayStore(), options);
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error, 'relay_signing_key_policy_denied');
});

test('persistent crypto audit bounds the window and removes identifying data', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const { createAuditJournal, auditWindowMs, auditCapacity } = await import('../worker/crypto-audit.js');
  const db = new DatabaseSync(':memory:');
  try {
    const open = () => createAuditJournal(
      (sql, ...args) => db.prepare(sql).run(...args),
      (sql, cutoff) => db.prepare(sql).all(cutoff),
    );
    const now = Date.now();
    const journal = open();
    const sample = { event: 'submit', outcome: 'allowed', profile: 'default',
      alg: 'ML-DSA-65', bucket_prefix: 'identifying', extra: 'discard' };
    journal.append(Array.from({ length: auditCapacity + 3 }, (_, i) => ({ ...sample, ts: now + i })), now);
    const rows = open().read(now);
    assert.equal(rows.length, auditCapacity);
    assert.deepEqual(rows[0], { ts: now + 3, event: 'submit', outcome: 'allowed', profile: 'default', alg: 'ML-DSA-65' });
    const later = now + auditWindowMs + auditCapacity + 5;
    assert.deepEqual(open().read(later), []);
    journal.append([{ ...sample, ts: later }], later);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM crypto_audit').get().n, 1);
    db.exec('DROP TABLE crypto_audit');
    const store = createMemoryDeliveryRelayStore();
    let reads = 0;
    const request = token => dispatchDeliveryRelay(new Request('https://example.org/api/delivery/v1/admin/crypto-posture', {
      headers: { authorization: 'Bearer ' + token },
    }), store, {
      adminAuthToken: 'synthetic-admin',
      readCryptoAudit: async () => { reads++; return journal.read(); },
    });
    assert.equal((await request('invalid')).status, 401);
    assert.equal(reads, 0);
    assert.equal((await request('synthetic-admin')).status, 503);
    assert.equal(reads, 1);
  } finally {
    db.close();
  }
});
