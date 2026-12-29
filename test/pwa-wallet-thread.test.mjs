// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  CARD_KINDS,
  KIND_SELECTIVE_DISCLOSURE,
  SELECTIVE_DISCLOSURE_SCHEMA,
  buildNonPiiWalletIndex,
  buildOid4vpRequestEnvelopePayload,
  cardKindTitle,
  decodeSelectiveDisclosure,
  encodeSelectiveDisclosure,
  formatMyNumberDigits,
  formatSexLabel,
  friendlyClaimLabel,
  isSensitiveClaimKey,
  parseOid4vpRequestPayload,
  readCredentialMessageText,
} from '../site/lab/wallet-codec.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';

async function createIdentity() {
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }],
    seq: 1,
  });
  return { did, signing, encryption, manifest };
}

test('wallet-codec: OID4VP request requires statutory_basis for individual_number and parses DCQL cleanly', () => {
  assert.throws(
    () =>
      buildOid4vpRequestEnvelopePayload({
        docType: 'jp.go.digital.mynumber.1',
        namespace: 'jp.go.digital.mynumber.1',
        claimNames: ['name', 'individual_number'],
        clientId: 'https://verifier.example.jp',
      }),
    /根拠法令/,
  );

  const req = buildOid4vpRequestEnvelopePayload({
    docType: 'jp.go.digital.mynumber.1',
    namespace: 'jp.go.digital.mynumber.1',
    claimNames: ['name', 'date_of_birth', 'individual_number'],
    clientId: 'https://verifier.example.jp',
    nonce: 'nonce-12345',
    statutoryBasis: {
      law_name: '番号法',
      provision: '第14条第1項',
      purpose: '法定調書作成事務',
    },
  });

  const parsed = parseOid4vpRequestPayload(req);
  assert.equal(parsed.docType, 'jp.go.digital.mynumber.1');
  assert.equal(parsed.requestsIndividualNumber, true);
  assert.equal(parsed.statutoryLawName, '番号法');
  assert.equal(parsed.statutoryPurpose, '法定調書作成事務');
  assert.deepEqual(
    parsed.claims.map((c) => c.key),
    ['name', 'date_of_birth', 'individual_number'],
  );
  assert.equal(parsed.claims[2].sensitive, true);
  assert.equal(parsed.claims[2].label, '個人番号（12桁）');
});

test('wallet-codec: selective disclosure wire format roundtrip (sorane.credential.disclosure.v1)', () => {
  const encoded = encodeSelectiveDisclosure({
    source: 'マイナンバーカード (Webウォレット)',
    documentKind: CARD_KINDS.MY_NUMBER_CARD,
    claims: {
      name: '空音 太郎',
      date_of_birth: '1992-05-14',
      address: '',
      individual_number: '123456789012',
    },
    requestEnvelopeId: 'env-req-001',
  });

  const raw = JSON.parse(encoded);
  assert.equal(raw.schema, SELECTIVE_DISCLOSURE_SCHEMA);
  assert.equal(raw.in_reply_to, 'env-req-001');
  assert.equal('address' in raw.claims, false);

  const decoded = decodeSelectiveDisclosure(encoded);
  assert.equal(decoded.source, 'マイナンバーカード (Webウォレット)');
  assert.equal(decoded.documentKind, CARD_KINDS.MY_NUMBER_CARD);
  assert.deepEqual(decoded.claims, {
    name: '空音 太郎',
    date_of_birth: '1992-05-14',
    individual_number: '123456789012',
  });

  assert.equal(formatMyNumberDigits('123456789012'), '1234 5678 9012');
  assert.equal(formatSexLabel('M'), '男');
  assert.equal(cardKindTitle(CARD_KINDS.DRIVING_LICENCE), '運転免許証');
  assert.equal(isSensitiveClaimKey('individual_number'), true);
  assert.equal(friendlyClaimLabel('date_of_birth'), '生年月日');
});

test('wallet-codec: buildNonPiiWalletIndex strips all PII while preserving silhouette metadata', () => {
  const index = buildNonPiiWalletIndex({
    MY_NUMBER_CARD: {
      kind: 'MY_NUMBER_CARD',
      name: '空音 太郎',
      address: '東京都千代田区霞が関 1-2-3',
      dateOfBirth: '1992-05-14',
      individualNumber: '123456789012',
    },
    PASSPORT: {
      kind: 'PASSPORT',
      name: 'SORANE TARO',
      nationality: 'JPN',
    },
  });

  const serialized = JSON.stringify(index);
  assert.equal(serialized.includes('空音'), false);
  assert.equal(serialized.includes('123456789012'), false);
  assert.equal(serialized.includes('霞が関'), false);
  assert.equal(serialized.includes('SORANE'), false);
  assert.deepEqual(index, [
    {
      kind: 'MY_NUMBER_CARD',
      hasPortrait: false,
      hasIndividualNumber: true,
      hasPassportEvidence: false,
    },
    {
      kind: 'PASSPORT',
      hasPortrait: false,
      hasIndividualNumber: false,
      hasPassportEvidence: true,
    },
  ]);
});

test('E2EE thread flow: OID4VP request and selective disclosure roundtrip via delivery envelope', async () => {
  const verifier = await createIdentity();
  const holder = await createIdentity();

  const reqPayload = buildOid4vpRequestEnvelopePayload({
    docType: 'org.iso.18013.5.1.mDL',
    namespace: 'org.iso.18013.5.1',
    claimNames: ['family_name', 'given_name'],
    clientId: 'https://verifier.example',
  });

  const sealedReq = await sealDeliveryEnvelope({
    senderPrivateJwk: verifier.signing.privateJwk,
    senderPublicJwk: verifier.signing.publicJwk,
    senderDid: verifier.did,
    recipientManifest: holder.manifest,
    docId: 'doc-req-1',
    contentType: 'application/json',
    payload: { kind: 'oid4vp.request', text: JSON.stringify(reqPayload) },
  });
  const openedReq = await openDeliveryEnvelope(sealedReq.envelope, {
    recipientPrivateJwk: holder.encryption.privateJwk,
    recipientDid: holder.did,
    senderManifest: verifier.manifest,
  });
  assert.equal(openedReq.payload.kind, 'oid4vp.request');
  const parsedReq = parseOid4vpRequestPayload(readCredentialMessageText(openedReq.payload));
  assert.equal(parsedReq.docType, 'org.iso.18013.5.1.mDL');
  assert.equal(parsedReq.requestsIndividualNumber, false);

  const disclosureJson = encodeSelectiveDisclosure({
    source: '運転免許証 (Webウォレット)',
    documentKind: CARD_KINDS.DRIVING_LICENCE,
    claims: { family_name: '空音', given_name: '太郎' },
    requestEnvelopeId: 'env-1',
  });
  const sealedResp = await sealDeliveryEnvelope({
    senderPrivateJwk: holder.signing.privateJwk,
    senderPublicJwk: holder.signing.publicJwk,
    senderDid: holder.did,
    recipientManifest: verifier.manifest,
    docId: 'doc-disc-1',
    contentType: 'application/json',
    payload: { kind: KIND_SELECTIVE_DISCLOSURE, text: disclosureJson },
  });
  const openedResp = await openDeliveryEnvelope(sealedResp.envelope, {
    recipientPrivateJwk: verifier.encryption.privateJwk,
    recipientDid: verifier.did,
    senderManifest: holder.manifest,
  });
  assert.equal(openedResp.payload.kind, KIND_SELECTIVE_DISCLOSURE);
  const decodedResp = decodeSelectiveDisclosure(readCredentialMessageText(openedResp.payload));
  assert.deepEqual(decodedResp.claims, { family_name: '空音', given_name: '太郎' });
});

test('credential inbox accepts native text and legacy PWA bodies', () => {
  const data = { claims: { name: 'Sample' } };
  const text = JSON.stringify(data);
  const kind = KIND_SELECTIVE_DISCLOSURE;
  for (const payload of [
    { kind, text },
    { kind, body: { type: 'text', text } },
    { kind, body: text },
    { kind, body: data },
  ]) {
    assert.deepEqual(decodeSelectiveDisclosure(readCredentialMessageText(payload)).claims, data.claims);
  }
});

test('PWA assets expose Messenger × Wallet UI, card-face styles, auto-lock, and SW precache', async () => {
  const html = await readFile(new URL('../site/lab/index.html', import.meta.url), 'utf8');
  const css = await readFile(new URL('../site/lab/app.css', import.meta.url), 'utf8');
  const js = (await Promise.all([
    readFile(new URL('../site/lab/app.js', import.meta.url), 'utf8'),
    readFile(new URL('../site/lab/wallet-ui.js', import.meta.url), 'utf8'),
  ])).join('\n');
  const sw = await readFile(new URL('../site/lab/sw.js', import.meta.url), 'utf8');

  assert.match(html, /id="btn-mode-chat"/);
  assert.match(html, /id="btn-mode-wallet"/);
  assert.match(html, /id="wallet-pane"/);
  assert.match(html, /id="wallet-main"/);
  assert.match(html, /id="wallet-cards-stage"/);
  assert.match(html, /id="modal-add-card"/);
  assert.match(html, /id="modal-disclosure"/);
  assert.match(html, /id="modal-oid4vp-request"/);
  assert.match(html, /id="btn-home-request-id"/);
  assert.match(html, /id="preset-req-id-basic"/);
  assert.match(html, /id="req-claims-picker"/);
  assert.match(html, /id="disclosure-dcapi-status"/);
  assert.match(html, /id="event-template-choices"/);
  assert.match(html, /id="chat-event-list"/);

  assert.match(css, /\.id-card-mynumber/);
  assert.match(css, /\.id-card-licence/);
  assert.match(css, /\.id-card-passport/);

  assert.match(js, /STORAGE_WALLET_VAULT/);
  assert.match(js, /STORAGE_WALLET_INDEX/);
  assert.match(js, /visibilitychange/);
  assert.match(js, /encodeSelectiveDisclosure/);
  assert.match(js, /buildOid4vpRequestEnvelopePayload/);
  assert.match(js, /openAddCardForDisclosure/);
  assert.match(js, /syncOid4vpClaimChecksFromInput/);

  assert.match(sw, /\.\/wallet-codec\.js/);
  assert.match(sw, /\.\/wallet-ui\.js/);
});
