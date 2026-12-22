// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { buildChallengeHeaders } from '../../protocol/delivery-client.js';
import { generateSigningKeyPair, sealDeliveryEnvelope } from '../../protocol/delivery-envelope.js';
import { issueDeliveryReceiptCredential, verifyDeliveryReceiptCredential } from '../../protocol/delivery-receipt.js';

// Confined to the ephemeral HTTP matrix. No remote URL or real identity input.
export async function deliveryBatch(base, recipient, manifest, bucket) {
  assert.equal(new URL(base).hostname, '127.0.0.1');
  const sender = await generateSigningKeyPair('ML-DSA-65');
  const request = async (path, signer, body) => {
    const auth = await buildChallengeHeaders(signer.privateJwk, signer.publicJwk, base);
    return fetch(base + path, {
      method: 'POST', headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify(body), signal: AbortSignal.timeout(15000),
    });
  };
  const { issuer } = await (await fetch(base + '/receipt-issuer')).json();
  const ids = await Promise.all(Array.from({ length: 8 }, async (_, index) => {
    const { envelopeId, envelope } = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk, senderPublicJwk: sender.publicJwk, senderDid: sender.did,
      recipientManifest: manifest, docId: 'recovery-' + index, contentType: 'text/plain',
      payload: { kind: 'text', body: { type: 'text', text: 'synthetic-' + index } },
      now: Math.floor(Date.now() / 1000),
    });
    const response = await request('/submit', sender, {
      recipient_bucket: bucket, items: [{ envelope_id: envelopeId, envelope }],
    });
    assert.ok(response.ok, 'submit HTTP ' + response.status);
    const { submission_receipt: receipt } = await response.json();
    assert.ok((await verifyDeliveryReceiptCredential(receipt, issuer)).valid);
    assert.equal(receipt.credentialSubject.envelope_id, envelopeId);
    return envelopeId;
  }));
  assert.equal(new Set(ids).size, ids.length);
  const ack = (id, receipt) => request('/inbox/ack', recipient, {
    envelope_ids: [id], recipient_receipts: { [id]: receipt },
  });
  const signed = (id, type, level) => issueDeliveryReceiptCredential({
    receiptType: type, subject: { id: recipient.did, envelope_id: id, receipt_level: level },
    issuerPrivateJwk: recipient.privateJwk, issuerPublicJwk: recipient.publicJwk,
  });
  const id = ids[0];
  for (const [type, level] of [
    ['SubmissionReceiptCredential', 'principal_confirmed'],
    ['RelayDeliveryReceiptCredential', 'principal_confirmed'],
    ['RecipientReceiptCredential', 'unknown'],
  ]) {
    const response = await ack(id, await signed(id, type, level));
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_recipient_receipt');
  }
  const confirm = async id => {
    const res = await ack(id, await signed(id, 'RecipientReceiptCredential', 'principal_confirmed'));
    assert.equal(res.status, 200);
    const { delivery_receipts: [receipt] } = await res.json();
    assert.equal(receipt.credentialSubject.envelope_id, id);
    assert.ok((await verifyDeliveryReceiptCredential(receipt, issuer)).valid);
    return receipt;
  };
  const first = await confirm(id);
  return async () => {
    // The first ACK must be idempotent, and all still pending items must survive restoration.
    assert.deepEqual(await confirm(id), first);
    await Promise.all(ids.slice(1).map(confirm));
  };
}
