// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate } from 'node:crypto';
import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import { buildStrictDcqlQuery } from '../protocol/oid4vp-mdoc.js';
import { checkChatMdocRequest, consumeChatMdocResponse, createChatMdocRequest } from '../protocol/chat-oid4vp.js';
import { generateTestIacaAndDsCerts, presentTestMdoc } from './fixtures/mdoc.mjs';

test('chat mdoc approval is bound to the signed fields, origin, sender, document and selected IACA', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-mdoc-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const signing = await generateSigningKeyPair();
  const holder = await generateSigningKeyPair();
  const origin = 'https://send.sorane.dev';
  const docType = 'org.iso.18013.5.1.mDL';
  const dcql = buildStrictDcqlQuery('mdl', docType, [{ namespace: 'org.iso.18013.5.1', claim_name: 'family_name' }]);
  const params = { signing, verifierDid: signing.did, holderDid: holder.did, origin, dcql, iacaRoot: pki.rootCertDer };
  const { session, request } = await createChatMdocRequest(params);
  const serialized = JSON.stringify(request);
  assert.ok(!serialized.includes(session.root));
  assert.ok(!serialized.includes(session.verifier.ephemeral_jwe_key.privateJwk.d));
  await checkChatMdocRequest(request, signing.did, origin);
  await assert.rejects(checkChatMdocRequest(request, holder.did, origin));
  await assert.rejects(checkChatMdocRequest(request, signing.did, 'https://other.example'));
  await assert.rejects(checkChatMdocRequest({ ...request, nonce: 'other' }, signing.did, origin));
  await assert.rejects(checkChatMdocRequest({
    ...request, dcql_query_json: dcql.replace('family_name', 'given_name'),
  }, signing.did, origin));
  await assert.rejects(createChatMdocRequest({ ...params, iacaRoot: pki.dsCertDer }));
  await assert.rejects(createChatMdocRequest({ ...params, dcql: dcql.replace('family_name', 'individual_number') }));
  const reply = async (fields, atOrigin = origin, forRequest = request) =>
    JSON.stringify(await presentTestMdoc(forRequest.signed_request_jwt, atOrigin, pki, fields));
  const expected = { family_name: 'Synthetic' };
  const response = await reply(expected);
  const verify = (trial, payload = response) => consumeChatMdocResponse(trial, holder.did, payload);
  await assert.rejects(consumeChatMdocResponse(session, signing.did, response));
  assert.equal(session.verifier.consumed, false);
  const expired = structuredClone(session);
  expired.verifier.expires_at = 1;
  await assert.rejects(verify(expired), /expired/);
  await assert.rejects(verify(structuredClone(session), await reply(expected, 'https://other.example')));
  await assert.rejects(verify({ ...structuredClone(session), docType: 'other' }), /document type/);
  await assert.rejects(verify(structuredClone(session), await reply({ ...expected, given_name: 'Extra' })), /Excess/);
  await assert.rejects(verify(structuredClone(session), await reply({})), /Missing requested/);
  const different = await createChatMdocRequest({ ...params, iacaRoot: new X509Certificate(pki.rogueRootPem).raw });
  await assert.rejects(verify(different.session, await reply(expected, origin, different.request)), /not anchored/);
  const result = await verify(session);
  assert.equal(result.fields[0].value, 'Synthetic');
  assert.equal(result.rootSha256, session.rootSha256);
  await assert.rejects(verify(session), /already consumed/);
});
