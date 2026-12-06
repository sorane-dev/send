// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  createEmployeeRosterTemplate,
  createSignedRosterEvent,
  materializeRosterEntries,
} from '../protocol/roster.js';
import {
  createLocalWebCryptoSdJwtSigner,
  createSdJwtIssuerAdapter,
  createSdJwtPresentation,
  SD_JWT_VC_CONTENT_TYPE,
  sealSdJwtCredentialForRosterEntry,
} from '../protocol/sdjwt-issuer.js';
import { verifySdJwtCredential } from '../worker/vc-verifier.js';

test('SD-JWT VC (dc+sd-jwt) issuance from Employee Roster -> selective disclosure -> verifySdJwtCredential -> E2EE delivery', async () => {
  const issuer = await generateSigningKeyPair();
  const employee = await generateSigningKeyPair();
  const empEnc = await generateEncryptionKeyPair('#emp', 'X-Wing');
  const empManifest = await createSignedManifest({
    rootPrivateJwk: employee.privateJwk,
    rootPublicJwk: employee.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: empEnc.id, alg: empEnc.alg, publicKeyJwk: empEnc.publicJwk }],
    relays: [{ url: 'https://relay.example/api/delivery/v1', provider: 'custom', priority: 1 }],
  });

  const roster = createEmployeeRosterTemplate({
    title: '全社社員名簿',
    ownerAnchorDid: issuer.did,
  });
  roster.credential_templates[0].status_list_url = 'https://issuer.example/status/emp-list';

  const evCreate = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-007',
    actorSigning: issuer,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      reply_target: { did: employee.did, manifest: empManifest },
      general_values: {
        employee_no: 'E-007',
        full_name: '鈴木 一郎',
        department: 'セキュリティ推進部',
        job_title: 'シニアエンジニア',
      },
    },
  });
  const [entry] = materializeRosterEntries(roster, [evCreate]);

  // 1. Issue SD-JWT VC via CredentialIssuerAdapter
  const signer = createLocalWebCryptoSdJwtSigner(issuer.did, issuer.privateJwk);
  const adapter = createSdJwtIssuerAdapter(signer);
  const nowSec = Math.floor(Date.now() / 1000);
  const issued = await adapter.issueForRosterEntry({
    roster,
    entry,
    templateId: 'employee-id-v1',
    holderPublicJwk: employee.publicJwk,
    statusListIndex: 3,
    nowMs: nowSec * 1000,
  });
  assert.equal(issued.format, 'dc+sd-jwt');
  assert.equal(issued.vct, 'https://send.sorane.dev/vct/employee-id/v1');
  assert.equal(issued.statusListIndex, 3);

  // 2. Employee creates selective disclosure presentation revealing ONLY `department` (hiding `employee_no` & `name`)
  const presentation = await createSdJwtPresentation({
    issued,
    discloseClaims: ['department'],
    holderPrivateJwk: employee.privateJwk,
    aud: 'https://verifier.example',
    nonce: 'nonce-12345',
    iat: nowSec,
  });

  // 3. Verify using soraneSend's production verifySdJwtCredential()
  const trustedJwks = {
    [issuer.did]: [{ ...issuer.publicJwk, kid: `${issuer.did}#root` }],
  };
  const verified = await verifySdJwtCredential(
    presentation,
    employee.did,
    trustedJwks,
    { audience: 'https://verifier.example' },
    nowSec,
  );
  assert.equal(verified.claims.department, 'セキュリティ推進部');
  assert.equal(verified.claims.employee_no, undefined);
  assert.equal(verified.claims.name, undefined);
  assert.equal(verified.claims.entry_id, 'emp-007');

  // 4. E2EE delivery wrapper to employee's manifest
  const env = await sealSdJwtCredentialForRosterEntry({
    senderSigning: issuer,
    recipientManifest: empManifest,
    rosterId: roster.roster_id,
    entryId: entry.entry_id,
    issued,
  });
  const opened = await openDeliveryEnvelope(env, {
    recipientPrivateJwk: empEnc.privateJwk,
    recipientDid: employee.did,
  });
  assert.equal(opened.contentType, SD_JWT_VC_CONTENT_TYPE);
  assert.equal(opened.payload.sd_jwt, issued.sdJwtCompact);

  // 5. Fail-closed: cannot issue for checked_out (retired) entry
  const evRetire = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-007',
    actorSigning: issuer,
    hlc: 2000,
    body: { kind: 'entry.status_changed', status: 'checked_out', reason: '退職' },
  });
  const [retiredEntry] = materializeRosterEntries(roster, [evCreate, evRetire]);
  await assert.rejects(
    adapter.issueForRosterEntry({
      roster,
      entry: retiredEntry,
      templateId: 'employee-id-v1',
      holderPublicJwk: employee.publicJwk,
    }),
    /Cannot issue credential/,
  );
});
