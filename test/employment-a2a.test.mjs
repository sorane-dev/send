// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { startContainerServer } from '../deploy/container/server.mjs';
import { runSendCli } from '../mcp/cli.js';
import { loadPrincipalProfile } from '../mcp/profile-store.js';
import { ackInboxEnvelopes, collectInboxFromRelays, deliverEnvelopeToRelays } from '../protocol/delivery-client.js';
import { listenEmploymentAgent } from '../mcp/employment-a2a.js';
import {
  keyHashFromDid, verifySignedManifest, sealDeliveryEnvelope, openDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import { verifyMlDsa65 } from '../protocol/ml-dsa.js';
import { verifyDeliveryReceiptCredential } from '../protocol/delivery-receipt.js';

test('A2A v1 discovers an encrypted intake, replays after restart and accepts a bound correction once', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'send-employment-'));
  const dbPath = join(directory, 'agent.sqlite');
  const relay = async (name) => {
    const server = startContainerServer({
      port: 0, env: {}, blobDir: join(directory, name + '-blobs'), dbPath: join(directory, name + '.sqlite'),
    });
    await once(server, 'listening');
    t.after(async () => {
      const closed = once(server, 'close');
      server.close();
      await closed;
    });
    return `http://127.0.0.1:${server.address().port}/api/delivery/v1`;
  };
  const [clientRelay, intakeRelay] = await Promise.all([relay('client'), relay('intake')]);
  const identity = async (name, relayUrl, signature) => {
    const init = await runSendCli(['principal', 'init', '--name', name, '--relay', relayUrl,
      '--require-pqc', '--signing-alg', signature], directory);
    assert.equal(init.code, 0);
    const profile = loadPrincipalProfile(name, directory);
    const advertised = await runSendCli(['manifest', 'publish', '--principal', name], directory);
    assert.equal(advertised.output.ok, true);
    const registered = await fetch(`${relayUrl}/manifests/${await keyHashFromDid(profile.did)}`);
    assert.equal(registered.status, 200);
    return {
      signing: { did: profile.did, privateJwk: profile.signingPrivateJwk, publicJwk: profile.signingPublicJwk },
      enc: profile.encryptionKeys[0], manifest: await verifySignedManifest(await registered.json()),
    };
  };
  const [client, agent, stranger] = await Promise.all([
    identity('client', clientRelay, 'ES256'),
    identity('intake', intakeRelay, 'ML-DSA-65'),
    identity('stranger', clientRelay, 'ES256'),
  ]);
  const bearer = randomBytes(32).toString('base64url');
  const otherBearer = randomBytes(32).toString('base64url');
  const cfg = { manifest: agent.manifest, signingKey: agent.signing.privateJwk,
    encryptionKeys: [agent.enc.privateJwk], peers: [
      { bearer, manifest: client.manifest }, { bearer: otherBearer, manifest: stranger.manifest },
    ] };
  let listener;
  let database;
  const start = async () => {
    database = new DatabaseSync(dbPath);
    listener = await listenEmploymentAgent({ ...cfg, database });
    const card = await (await fetch(`${listener.origin}/.well-known/agent-card.json`)).json();
    return { card, extension: card.capabilities.extensions[0] };
  };
  const close = async () => {
    if (listener) {
      const done = once(listener.server, 'close');
      listener.server.close();
      await done;
      listener = undefined;
    }
    database?.close();
    database = undefined;
  };
  t.after(async () => { await close(); await rm(directory, { recursive: true, force: true }); });
  let { card, extension } = await start();
  const finger = await fetch(`${listener.origin}/.well-known/webfinger?resource=acct:employment@127.0.0.1`);
  assert.equal(finger.headers.get('content-type'), 'application/jrd+json');
  const jrd = await finger.json();
  assert.equal(jrd.subject, 'acct:employment@127.0.0.1');
  const descriptor = await (await fetch(jrd.links[0].href)).json();
  assert.equal((await verifySignedManifest(descriptor.manifest)).subject_did, agent.signing.did);
  assert.equal(card.supportedInterfaces[0].protocolVersion, '1.0');
  assert.equal(extension.required, true);
  const manifest = await verifySignedManifest(await (await fetch(extension.params.manifestUrl)).json());
  assert.equal(manifest.subject_did, agent.signing.did);
  assert.equal(manifest.submission_policy.require_pqc_encryption, true);
  const { signatures: [signature], ...unsigned } = card;
  const protectedHeader = JSON.parse(Buffer.from(signature.protected, 'base64url'));
  assert.equal(protectedHeader.kid, `${manifest.subject_did}#root`);
  assert.equal(protectedHeader.alg, 'ML-DSA-65');
  const keys = new Set();
  JSON.stringify(unsigned, (key, value) => { keys.add(key); return value; });
  const canonical = JSON.stringify(unsigned, [...keys].sort());
  const signed = Buffer.from(signature.protected + '.' + Buffer.from(canonical).toString('base64url'));
  assert.equal(await verifyMlDsa65(signed, Buffer.from(signature.signature, 'base64url'), agent.signing.publicJwk), true);

  const schema = await (await fetch(extension.params.schemaUrl)).json();
  assert.equal(schema.properties.schema.const, 'sorane.employment.v1');

  const rpc = async (method, params, token = bearer) => {
    const http = await fetch(card.supportedInterfaces[0].url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`,
        'a2a-version': '1.0', 'a2a-extensions': extension.uri },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    assert.equal(http.status, 200);
    return http.json();
  };
  const seal = async (body, sender = client) => {
    const payload = { schema: 'sorane.employment.v1', case_ref: 'demo-office-42', message_id: randomUUID(), ...body };
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.signing.privateJwk, senderPublicJwk: sender.signing.publicJwk,
      recipientManifest: manifest, docId: payload.message_id, contentType: 'application/json',
      requirePqcEncryption: true, payload,
    });
    const a2a = {
      messageId: payload.message_id, role: 'ROLE_USER', parts: [
        { mediaType: 'application/cose', raw: Buffer.from(sealed.bytes).toString('base64') },
      ],
    };
    return { sealed, a2a };
  };
  const open = async (task) => openDeliveryEnvelope(
    Buffer.from(task.status.message.parts[0].raw, 'base64'), {
      recipientPrivateJwk: client.enc.privateJwk, recipientDid: client.signing.did,
      expectedSenderDid: agent.signing.did, requirePqcEncryption: true,
    },
  );
  const request = await seal({ kind: 'employment.request' });
  // Send through the intake relay, then hand the exact received bytes to the A2A adapter.
  const posted = await deliverEnvelopeToRelays(manifest, request.sealed);
  assert.equal(posted.succeeded.length, 1);
  const inbox = await collectInboxFromRelays(manifest.relays, agent.signing.privateJwk, agent.signing.publicJwk);
  assert.equal(inbox.items.length, 1);
  assert.equal(inbox.items[0].envelope, request.sealed.envelope);
  const relayedRaw = Buffer.from(inbox.items[0].envelope.slice(5), 'base64url').toString('base64');
  assert.equal(relayedRaw, request.a2a.parts[0].raw);

  const { result: { task: correction } } = await rpc('SendMessage', { message: request.a2a });
  assert.equal(correction.status.state, 'TASK_STATE_INPUT_REQUIRED');
  const feedback = await open(correction);
  assert.equal(feedback.payload.missing, 'employment_start');
  assert.equal(feedback.payload.in_reply_to, request.a2a.messageId);
  const evidence = await verifyDeliveryReceiptCredential(correction.metadata.recipientReceipt);
  assert.equal(evidence.valid, true);
  assert.equal(correction.metadata.recipientReceipt.credentialSubject.envelope_id, request.sealed.envelopeId);
  const ack = await ackInboxEnvelopes(manifest.relays, agent.signing.privateJwk, agent.signing.publicJwk, [
    request.sealed.envelopeId,
  ]);
  assert.equal(ack.removed, 1);
  const correctionBytes = Buffer.from(correction.status.message.parts[0].raw, 'base64');
  const feedbackDelivery = await deliverEnvelopeToRelays(client.manifest, {
    envelope: `sdd1:${correctionBytes.toString('base64url')}`,
    envelopeId: feedback.envelopeId, bytes: correctionBytes,
  });
  assert.equal(feedbackDelivery.succeeded.length, 1);
  const clientInbox = await collectInboxFromRelays(client.manifest.relays, client.signing.privateJwk, client.signing.publicJwk);
  assert.equal(clientInbox.items[0].envelope_id, feedback.envelopeId);

  assert.equal((await rpc('GetTask', { id: correction.id }, otherBearer)).error.code, -32001);
  const impostor = await seal({ kind: 'employment.request' }, stranger);
  assert.equal((await rpc('SendMessage', { message: impostor.a2a })).error.code, -32602);

  await close();
  ({ card, extension } = await start());
  assert.deepEqual((await rpc('SendMessage', { message: request.a2a })).result.task, correction);
  const revised = await seal({ kind: 'employment.resubmission', in_reply_to: feedback.payload.message_id,
    employment_start: '2025-04-01' });
  const followUp = { message: { ...revised.a2a, taskId: correction.id, contextId: correction.contextId } };
  const replies = await Promise.all([rpc('SendMessage', followUp), rpc('SendMessage', followUp)]);
  assert.deepEqual(replies[0].result, replies[1].result);
  const final = replies[0].result.task;
  assert.equal(final.status.state, 'TASK_STATE_COMPLETED');
  assert.equal((await open(final)).payload.kind, 'employment.accepted');
  assert.deepEqual((await rpc('GetTask', { id: correction.id })).result, final);
  assert.equal((await rpc('ListTasks', {})).result.tasks.length, 1);
});
