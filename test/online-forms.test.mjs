// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { getOnlineFormLinkStatus, loadOnlineForm, publishOnlineForm } from '../protocol/online-form.js';
import { parseOnlineFormFragment, parseOnlineFormId } from '../protocol/online-form-link.js';
import { compileProcedureTemplate, parseProcedureTemplateMarkdown } from '../protocol/procedure-template.js';
import { createSignedSpotFormV2, createSpotInvitationV2, loadSpotFormV2, SPOT_QR_MAX_BYTES } from '../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';
import { createMemoryOnlineFormStore, ONLINE_FORM_TTL_MS } from '../worker/online-forms.js';

test('an online form link opens the signed definition and expires independently of an offline invitation', async () => {
  const relay = 'https://send.sorane.dev/api/delivery/v1';
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const owner = await keyHashFromDid(signing.did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ priority: 1, url: relay, provider: 'cloudflare' }],
    seq: 1,
  });
  const store = createMemoryDeliveryRelayStore();
  await store.putManifest(owner, manifest);
  const onlineForms = createMemoryOnlineFormStore();
  let now = Date.now();
  const localFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, {
    onlineForms, nowMs: () => now,
  });

  const templateSource = await readFile(new URL('../docs/templates/site-entry.procedure.md', import.meta.url), 'utf8');
  const template = parseProcedureTemplateMarkdown(templateSource);
  const { spotFormV2 } = compileProcedureTemplate(template, { ownerAnchorDid: signing.did, relayUrl: relay });
  const offline = await createSpotInvitationV2(spotFormV2, signing);
  const signed = await createSignedSpotFormV2(spotFormV2, signing);
  const id = await publishOnlineForm(relay, signed.signedFormToken, signing, owner, localFetch);
  assert.equal(id.length, 86);
  assert.equal(parseOnlineFormId(id)?.owner, owner);
  const request = 'rev_0123456789ABCDEF';
  assert.equal(parseOnlineFormFragment(id).id, id);
  assert.deepEqual(parseOnlineFormFragment(`${id}~${request}`), { id, correctionRequestId: request });
  assert.equal(parseOnlineFormId(`${id}~${request}`), null);
  for (const suffix of ['~', '~rev_wrong', '~' + request + '~extra', '~' + request + '/']) {
    assert.equal(parseOnlineFormFragment(id + suffix), null);
  }
  const originalExpiry = now + ONLINE_FORM_TTL_MS;
  assert.deepEqual(await getOnlineFormLinkStatus(relay, id, localFetch), { status: 'available', expiresAt: originalExpiry });
  now += 60_000;
  assert.equal(await publishOnlineForm(relay, signed.signedFormToken, signing, owner, localFetch), id);
  assert.deepEqual(await getOnlineFormLinkStatus(relay, id, localFetch), { status: 'available', expiresAt: originalExpiry });
  const legacyFetch = async () => Response.json({ did: signing.did, token: signed.signedFormToken });
  assert.deepEqual(await getOnlineFormLinkStatus(relay, id, legacyFetch), { status: 'available', expiresAt: null });

  const opened = await loadOnlineForm(relay, id, localFetch);
  assert.deepEqual(opened.form, signed.form);
  assert.equal(opened.formSha256, offline.formSha256);
  assert.equal(opened.manifest.subject_did, signing.did);
  assert.equal(opened.form.fields.some((field) => field.id === 'staff_note'), false);

  const larger = await createSignedSpotFormV2({
    ...spotFormV2,
    fields: spotFormV2.fields.map((field) => ({ ...field, input_help: '入力例を確認してください。'.repeat(10) })),
    procedure: { ...spotFormV2.procedure, guidance: { overview: '申請に必要な情報です。'.repeat(19) } },
  }, signing);
  assert.ok(larger.signedFormToken.length > SPOT_QR_MAX_BYTES);
  const largerId = await publishOnlineForm(relay, larger.signedFormToken, signing, owner, localFetch);
  assert.equal(largerId.length, id.length);
  assert.equal((await loadOnlineForm(relay, largerId, localFetch)).formSha256, larger.formSha256);

  now = originalExpiry;
  await assert.rejects(() => loadOnlineForm(relay, id, localFetch), /期限が切れています/);
  assert.deepEqual(await getOnlineFormLinkStatus(relay, id, localFetch), { status: 'missing' });
  const reopenedOffline = await loadSpotFormV2(offline.invitation, signing.did, localFetch);
  assert.equal(reopenedOffline.formSha256, opened.formSha256);
  assert.equal(await publishOnlineForm(relay, signed.signedFormToken, signing, owner, localFetch), id);
  assert.deepEqual(await getOnlineFormLinkStatus(relay, id, localFetch), { status: 'available', expiresAt: now + ONLINE_FORM_TTL_MS });
});
