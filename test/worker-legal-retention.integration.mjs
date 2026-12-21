// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { resolve, dirname } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { DEFAULT_DELIVERY_TTL_MS } from '../worker/delivery-relay.js';
import { openAccessNetworkInfoWithPrivateJwk } from '../worker/compliance.js';
import { createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid } from '../protocol/delivery-envelope.js';

assert.ok(process.argv[2], 'Pass the file produced by Wrangler deploy --dry-run');
const bundle = resolve(process.argv[2]);
const key = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
const privateKey = await crypto.subtle.exportKey('jwk', key.privateKey);
const bearer = 'local-worker-test-token';
const mf = new Miniflare(convertV4MiniflareOptions({
  workers: [{
    name: 'send-retention',
    modules: true,
    scriptPath: bundle,
    modulesRoot: dirname(bundle),
    compatibilityDate: '2026-12-02',
    durableObjects: { DELIVERY_RELAY: { className: 'DeliveryRelay', useSQLite: true } },
    r2Buckets: ['DELIVERY_BLOBS'],
    bindings: {
      DELIVERY_RELAY_ENABLED: 'true', ADMIN_AUTH_TOKEN: bearer,
      DELIVERY_AUDIT_PUBLIC_KEY_JWK: JSON.stringify(publicKey),
    },
  }],
  cf: false,
}));
const check = async (response, expected = 200) => assert.equal(response.status, expected, await response.clone().text());
try {
  const ns = await mf.getDurableObjectNamespace('DELIVERY_RELAY', 'send-retention');
  const admin = ns.get(ns.idFromName('compliance:admin'));
  const bucketKey = 'a'.repeat(64);
  const bucket = ns.get(ns.idFromName('delivery:' + bucketKey));
  const now = Date.now();
  const old = now - DEFAULT_DELIVERY_TTL_MS - 2500;
  const item = { envelope_id: 'b'.repeat(64), envelope: 'held-fixture' };
  const expired = { envelope_id: 'c'.repeat(64), envelope: 'ordinary-expired-fixture' };
  const hold = (hold_id, target_kind, target_id) => ({
    hold_id, target_kind, target_id, case_ref: 'SYNTHETIC', created_at: now, expires_at: now + 600_000,
  });
  await admin.putComplianceLegalHold(hold('item-hold', 'envelope_id', item.envelope_id));
  assert.equal((await bucket.putDeliveryEnvelopes(bucketKey, [item, expired], old, true)).accepted.length, 2);
  for (let attempt = 0; ; attempt++) {
    if (!await bucket.hasDeliveryEnvelope(bucketKey, expired.envelope_id)) break;
    assert.ok(attempt < 30, 'ordinary expired record should be purged by the alarm');
    await sleep(150);
  }
  assert.equal(await bucket.hasDeliveryEnvelope(bucketKey, item.envelope_id), true, 'alarm respects the hold');
  await bucket.putDeliveryEnvelopes(bucketKey, [{ envelope_id: 'd'.repeat(64), envelope: 'new' }], now, true);
  assert.equal(await bucket.hasDeliveryEnvelope(bucketKey, item.envelope_id), true, 'new submission respects the hold');
  assert.equal(await bucket.pruneExpiredDeliveryEnvelopes(now - DEFAULT_DELIVERY_TTL_MS), 0);
  const disclosure = await mf.dispatchFetch('https://relay.example/internal/admin/disclosure-export', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' },
    body: JSON.stringify({ case_ref: 'SYNTHETIC', target_id: item.envelope_id, recipient_bucket: bucketKey }),
  });
  await check(disclosure);
  assert.equal((await disclosure.json()).held_inbox_envelope.envelope, item.envelope);
  await admin.putComplianceLegalHold(hold('bucket-hold', 'key_hash', bucketKey));
  await admin.preserveComplianceEvidence({
    preserve_id: 'saved-copy', target_kind: 'envelope_id', target_id: item.envelope_id, recipient_bucket: bucketKey,
    payload_json: JSON.stringify(item), preserved_at: now, expires_at: now + 600_000,
  });
  assert.equal(await admin.deleteComplianceLegalHold('item-hold'), true);
  assert.equal(await bucket.pruneExpiredDeliveryEnvelopes(now - DEFAULT_DELIVERY_TTL_MS), 0);
  assert.equal((await admin.listPreservedComplianceEvidence('envelope_id', item.envelope_id)).length, 1);
  assert.equal(await admin.deleteComplianceLegalHold('bucket-hold'), true);
  assert.equal(await bucket.pruneExpiredDeliveryEnvelopes(now - DEFAULT_DELIVERY_TTL_MS), 1);
  assert.equal((await admin.listPreservedComplianceEvidence('envelope_id', item.envelope_id)).length, 0);
  assert.equal(await bucket.hasDeliveryEnvelope(bucketKey, item.envelope_id), false);
  const sig = await generateSigningKeyPair();
  const enc = await generateEncryptionKeyPair('#enc', 'X-Wing');
  const keyHash = await keyHashFromDid(sig.did);
  const base = 'https://relay.example';
  const manifest = await createSignedManifest({
    rootPrivateJwk: sig.privateJwk, rootPublicJwk: sig.publicJwk, seq: 1,
    encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
    relays: [{ url: base + '/api/delivery/v1', provider: 'custom', priority: 1 }],
  });
  await check(await mf.dispatchFetch(base + '/api/delivery/v1/manifests/' + keyHash, {
    method: 'PUT', headers: { 'content-type': 'application/json', 'CF-Connecting-IP': '203.0.113.77',
      'X-Forwarded-For': '198.51.100.42', 'X-Forwarded-Port': '49152' },
    body: JSON.stringify(manifest),
  }));
  const auditUrl = base + '/internal/admin/disclosure-export';
  await check(await mf.dispatchFetch(auditUrl), 401);
  const report = await mf.dispatchFetch(auditUrl, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' },
    body: JSON.stringify({ case_ref: 'SYNTHETIC', target_id: keyHash }),
  });
  await check(report);
  const log = await report.json();
  const rows = log.access_audit_records;
  assert.equal(rows.length, 1, JSON.stringify(Object.keys(log)));
  assert.match(rows[0].sealed_network_info, /^eciesp256v1:/);
  const opened = await openAccessNetworkInfoWithPrivateJwk(rows[0].sealed_network_info, privateKey);
  assert.equal(opened.ip, '203.0.113.77');
  assert.equal(opened.port, undefined);
  await Promise.all(Array.from({ length: 8 }, (_, i) => admin.appendComplianceAdminAudit({
    actor: 'fixture', action: 'concurrent-check', occurred_at_ms: now + i,
  })));
  const chain = await mf.dispatchFetch(base + '/internal/admin/audit-log', {
    headers: { authorization: 'Bearer ' + bearer },
  });
  await check(chain);
  const status = await chain.json();
  assert.equal(status.entries.length, 10);
  assert.equal(status.chain_valid, true);
  const postureUrl = base + '/api/delivery/v1/admin/crypto-posture';
  await check(await mf.dispatchFetch(postureUrl), 401);
  for (let attempt = 0; ; attempt++) {
    const posture = await mf.dispatchFetch(postureUrl, { headers: { authorization: 'Bearer ' + bearer } });
    await check(posture);
    const { events, summary } = await posture.json();
    if (events.some(event => event.event === 'manifest_put')) {
      assert.equal(summary.total_events, events.length);
      assert.ok(events.every(event => !('bucket_prefix' in event)));
      const journal = ns.get(ns.idFromName('crypto-audit-v1'));
      assert.deepEqual(await journal.readCryptoAudit(), events);
      break;
    }
    assert.ok(attempt < 25, 'Worker must persist operational events in the audit object');
    await sleep(100);
  }
  console.log('Worker verified: real alarm, submit/read pruning, overlapping holds, release cleanup, and offline decryption of the edge audit log.');
} finally {
  await mf.dispose();
}
