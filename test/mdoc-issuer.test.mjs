// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPrivateKey } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  buildRosterStatusListCwt,
  checkStatusListCwt,
  createLocalWebCryptoMdocSigner,
  createMdocIssuerAdapter,
  createOid4vciPreAuthorizedOffer,
  OID4VCI_OFFER_CONTENT_TYPE,
  sealCredentialOfferForRosterEntry,
  verifyMdocAndCreateCheckinEvent,
} from '../protocol/mdoc-issuer.js';
import { jwkThumbprintSha256, verifyIssuedMdoc } from '../protocol/oid4vp-mdoc.js';
import {
  createEvacueeRosterTemplate,
  createSignedRosterEvent,
  materializeRosterEntries,
  mergeRosterEvents,
} from '../protocol/roster.js';

function createTestIacaAndDsChain() {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-mdoc-issuer-'));
  try {
    const iacaKey = join(dir, 'iaca.key.pem');
    const iacaCertPem = join(dir, 'iaca.cert.pem');
    const iacaCertDer = join(dir, 'iaca.cert.der');
    const dsKey = join(dir, 'ds.key.pem');
    const dsCsr = join(dir, 'ds.csr.pem');
    const dsCertPem = join(dir, 'ds.cert.pem');
    const dsCertDer = join(dir, 'ds.cert.der');
    const extFile = join(dir, 'ds.ext');

    execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', iacaKey]);
    execFileSync('openssl', [
      'req', '-x509', '-new', '-key', iacaKey, '-sha256', '-days', '30',
      '-subj', '/CN=Sorane Test IACA/O=Sorane',
      '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
      '-out', iacaCertPem,
    ]);
    execFileSync('openssl', ['x509', '-in', iacaCertPem, '-outform', 'DER', '-out', iacaCertDer]);

    execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', dsKey]);
    execFileSync('openssl', ['req', '-new', '-key', dsKey, '-subj', '/CN=Sorane Test DS/O=Sorane', '-out', dsCsr]);
    writeFileSync(extFile, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n');
    execFileSync('openssl', [
      'x509', '-req', '-in', dsCsr, '-CA', iacaCertPem, '-CAkey', iacaKey,
      '-CAcreateserial', '-days', '30', '-sha256', '-extfile', extFile, '-out', dsCertPem,
    ]);
    execFileSync('openssl', ['x509', '-in', dsCertPem, '-outform', 'DER', '-out', dsCertDer]);

    const dsPrivateJwk = createPrivateKey(readFileSync(dsKey)).export({ format: 'jwk' });
    return {
      iacaDer: new Uint8Array(readFileSync(iacaCertDer)),
      dsDer: new Uint8Array(readFileSync(dsCertDer)),
      dsPrivateJwk,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('M3 mdoc issuance -> OID4VCI offer -> field check-in -> status-triggered Status List revocation', async () => {
  const { iacaDer, dsDer, dsPrivateJwk } = createTestIacaAndDsChain();
  const signer = createLocalWebCryptoMdocSigner(dsPrivateJwk, [dsDer]);
  const adapter = createMdocIssuerAdapter(signer);

  const organizer = await generateSigningKeyPair();
  const holder = await generateSigningKeyPair();
  const holderEnc = await generateEncryptionKeyPair('#holder', 'X-Wing');
  const holderManifest = await createSignedManifest({
    rootPrivateJwk: holder.privateJwk,
    rootPublicJwk: holder.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: holderEnc.id, alg: holderEnc.alg, publicKeyJwk: holderEnc.publicJwk }],
    relays: [{ url: 'https://relay.example/api/delivery/v1', provider: 'custom', priority: 1 }],
  });

  const statusListUrl = 'https://issuer.example/status/evacuee-list-1';
  const roster = createEvacueeRosterTemplate({
    title: '第一小学校 避難所名簿',
    ownerAnchorDid: organizer.did,
  });
  roster.credential_templates[0].status_list_url = statusListUrl;

  const evCreate = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-001',
    actorSigning: organizer,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      reply_target: { did: holder.did, manifest: holderManifest },
      general_values: { full_name: '山田 太郎', household_size: 3 },
    },
  });
  let events = [evCreate];
  let entries = materializeRosterEntries(roster, events);

  // 1. Issue ISO 18013-5 mdoc bound to holder P-256 key
  const nowSec = Math.floor(Date.now() / 1000);
  const issued = await adapter.issueForRosterEntry({
    roster,
    entry: entries[0],
    templateId: 'evacuee-pass-v1',
    holderPublicJwk: holder.publicJwk,
    statusListIndex: 7,
    nowMs: nowSec * 1000,
  });
  assert.equal(issued.docType, 'dev.sorane.evacuee.1');
  assert.equal(issued.statusListIndex, 7);

  // Verify issued mdoc using soraneSend's OIDF-conformant verifyIssuedMdoc()
  const verified = await verifyIssuedMdoc(issued.issuerSignedCbor, 'dev.sorane.evacuee.1', [iacaDer], nowSec);
  assert.equal(verified.claims['dev.sorane.evacuee.1'].full_name, '山田 太郎');
  assert.equal(verified.claims['dev.sorane.evacuee.1'].household_size, 3);
  assert.equal(verified.claims['dev.sorane.evacuee.1'].entry_id, 'evac-001');
  assert.equal(
    await jwkThumbprintSha256(verified.device_key_jwk),
    await jwkThumbprintSha256(holder.publicJwk),
  );

  // Record issuance in RosterCore CRDT
  const evIssued = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-001',
    actorSigning: organizer,
    hlc: 2000,
    body: { kind: 'entry.credential_issued', credential: issued.credentialRef },
  });
  events = mergeRosterEvents(events, [evIssued]);
  entries = materializeRosterEntries(roster, events);

  // 2. Build OID4VCI Pre-Authorized Offer and seal it into an E2EE Send envelope for holder
  const { offer, uri } = createOid4vciPreAuthorizedOffer({
    credentialIssuerUrl: 'https://issuer.example',
    configurationId: 'dev.sorane.evacuee.1',
    requireTxCode: true,
  });
  assert.ok(uri.startsWith('openid-credential-offer://?credential_offer='));
  const offerEnvelope = await sealCredentialOfferForRosterEntry({
    senderSigning: organizer,
    recipientManifest: holderManifest,
    rosterId: roster.roster_id,
    entryId: 'evac-001',
    offer,
    offerUri: uri,
    credentialId: issued.credentialId,
  });
  const openedOffer = await openDeliveryEnvelope(offerEnvelope, {
    recipientPrivateJwk: holderEnc.privateJwk,
    recipientDid: holder.did,
  });
  assert.equal(openedOffer.contentType, OID4VCI_OFFER_CONTENT_TYPE);
  assert.equal(openedOffer.payload.credential_offer_uri, uri);

  // 3. Mint Status List CWT (active -> bit 7 is 0) and perform closed-loop field check-in
  const activeList = await buildRosterStatusListCwt({
    signer,
    roster,
    entries,
    statusListUrl,
    nowSec,
  });
  assert.deepEqual(activeList.revokedIndices, []);
  const activeCheck = await checkStatusListCwt({
    cwt: activeList.cwt,
    expectedStatusListUrl: statusListUrl,
    statusIndex: 7,
    iacaRootDer: iacaDer,
    nowSec,
  });
  assert.equal(activeCheck.valid, true);
  assert.equal(activeCheck.statusValue, 0);

  const checkin = await verifyMdocAndCreateCheckinEvent({
    roster,
    entries,
    templateId: 'evacuee-pass-v1',
    issuerSignedCbor: issued.issuerSignedCbor,
    iacaRootsDer: [iacaDer],
    statusListCwt: activeList.cwt,
    actorSigning: organizer,
    checkinKind: 'supply_distribution',
    note: '飲料水・毛布配布',
    nowSec,
  });
  assert.equal(checkin.entry.entry_id, 'evac-001');
  events = mergeRosterEvents(events, [checkin.checkinEvent]);
  entries = materializeRosterEntries(roster, events);
  assert.equal(entries[0].checkins.length, 1);
  assert.equal(entries[0].checkins[0].verified_credential_id, issued.credentialId);

  // 4. Evacuee checks out -> Status List CWT automatically revokes index 7 -> check-in is rejected
  const evCheckout = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-001',
    actorSigning: organizer,
    hlc: 3000,
    body: { kind: 'entry.status_changed', status: 'checked_out', reason: '退所' },
  });
  events = mergeRosterEvents(events, [evCheckout]);
  entries = materializeRosterEntries(roster, events);

  // Cannot issue a new credential for a checked_out entry
  await assert.rejects(
    adapter.issueForRosterEntry({
      roster,
      entry: entries[0],
      templateId: 'evacuee-pass-v1',
      holderPublicJwk: holder.publicJwk,
    }),
    /Cannot issue credential/,
  );

  const revokedList = await buildRosterStatusListCwt({
    signer,
    roster,
    entries,
    statusListUrl,
    nowSec,
  });
  assert.deepEqual(revokedList.revokedIndices, [7]);
  const revokedCheck = await checkStatusListCwt({
    cwt: revokedList.cwt,
    expectedStatusListUrl: statusListUrl,
    statusIndex: 7,
    iacaRootDer: iacaDer,
    nowSec,
  });
  assert.equal(revokedCheck.valid, false);
  assert.equal(revokedCheck.statusValue, 1);

  await assert.rejects(
    verifyMdocAndCreateCheckinEvent({
      roster,
      entries,
      templateId: 'evacuee-pass-v1',
      issuerSignedCbor: issued.issuerSignedCbor,
      iacaRootsDer: [iacaDer],
      statusListCwt: revokedList.cwt,
      actorSigning: organizer,
      nowSec,
    }),
    /revoked/i,
  );
});
