// SPDX-License-Identifier: MIT OR Apache-2.0
// Step 3 end-to-end verification:
//   3.1 Token Status List JWT publish/update + relying-party SD-JWT revocation check after reinspection
//   3.2 Tamper-evident PII-free municipal audit log chain + NDJSON + offline CLI export/verify
//   3.3 JPKI / My Number Card (OID4VP) request generation + fail-closed HITL roster binding bridge

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { createRustCliIdentityMatcher, resolveSendClientBinary } from '../mcp/identity-match-bridge.js';
import { base64UrlDecode, base64UrlEncode, sha256Hex } from '../protocol/cose-envelope.js';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  bindVerifiedIdentityToRosterEntry,
  createProcedureOid4vpRequest,
  mapVerifiedClaimsToIdentityRecord,
} from '../protocol/jpki-intake-bridge.js';
import { createReinspectionSupersedeEvents } from '../protocol/lgwan-reconcile.js';
import {
  buildMunicipalAuditChain,
  formatMunicipalAuditNdjson,
  verifyMunicipalAuditChain,
} from '../protocol/municipal-audit.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
  prepareProcedureSdJwtEntry,
} from '../protocol/procedure-template.js';
import {
  buildShelterRecipientManifest,
  createSignedRosterEvent,
  exportEncryptedRosterEventsBundle,
  materializeRosterEntries,
} from '../protocol/roster.js';
import {
  createLocalWebCryptoSdJwtSigner,
  createSdJwtPresentation,
  issueSdJwtFromRosterEntry,
} from '../protocol/sdjwt-issuer.js';
import {
  buildRosterStatusListJwt,
  fetchStatusListFromRelay,
  publishStatusListToRelay,
  STATUS_LIST_JWT_CONTENT_TYPE,
  verifySdJwtPresentationWithStatusList,
  verifyStatusListJwt,
} from '../protocol/status-list.js';

const execFileAsync = promisify(execFile);
const RELAY_BASE = 'https://municipality.example.jp/api/delivery/v1';

function createStatusListRelayMock() {
  const lists = new Map(); // pathname -> { contentType, body: Uint8Array }

  const fetchImpl = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init.method || 'GET').toUpperCase();

    if (url.pathname.endsWith('/challenge') && method === 'GET') {
      return new Response(JSON.stringify({
        nonce: `nc_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))}`,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }

    if (url.pathname.includes('/status-lists/')) {
      if (method === 'PUT') {
        const ct = String(init.headers?.['content-type'] || '').split(';')[0].trim().toLowerCase();
        const bytes = init.body instanceof ArrayBuffer
          ? new Uint8Array(init.body)
          : ArrayBuffer.isView(init.body)
            ? new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength)
            : new TextEncoder().encode(String(init.body ?? ''));
        lists.set(url.pathname, { contentType: ct, body: new Uint8Array(bytes) });
        const sha256 = await sha256Hex(bytes);
        return new Response(JSON.stringify({
          ok: true,
          sha256,
          expires_at: Date.now() + 3600_000,
        }), { status: 201, headers: { 'content-type': 'application/json' } });
      }
      if (method === 'GET') {
        const item = lists.get(url.pathname);
        if (!item) return new Response('not found', { status: 404 });
        return new Response(item.body, {
          status: 200,
          headers: {
            'content-type': item.contentType,
            'cache-control': 'public, max-age=300',
          },
        });
      }
    }

    return new Response(`Unexpected mock request: ${method} ${url.href}`, { status: 404 });
  };

  return { fetchImpl, lists };
}

test('Step 3.1: Token Status List JWT publish, selective-disclosure verification, and revocation after reinspection', async () => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);

  const orgSign = await generateSigningKeyPair();
  const holderSign = await generateSigningKeyPair();
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);
  const ownerBucket = await keyHashFromDid(orgDid);
  const listId = 'risai-2026';
  const statusListUrl = `${RELAY_BASE}/status-lists/${ownerBucket}/${listId}`;

  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: orgDid,
    relayUrl: RELAY_BASE,
    statusListUrl,
  });
  const mockRelay = createStatusListRelayMock();
  const sdJwtSigner = createLocalWebCryptoSdJwtSigner(orgDid, orgSign.privateJwk);

  // Create applicant entry
  const createdEv = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: 'ent_sl_01',
    actorSigning: orgSign,
    hlc: 1_700_000_000_000,
    body: {
      kind: 'entry.created',
      trust_level: 'vc_attested',
      status: 'active',
      general_values: {
        applicant_type: '本人（世帯主）',
        full_name: '山田 太郎',
        birth_date: '1980-03-10',
        pre_disaster_address: '石川県輪島市河井町1-2-3',
        disaster_name: '令和8年能登半島地震',
        disaster_date: '2026-01-01',
        assessment_method: '現地調査を希望',
      },
      restricted_envelopes: {},
      dedup_digests: [],
      vc_attested_fields: ['full_name', 'birth_date', 'pre_disaster_address'],
    },
  });

  // 1. Issue initial VC (半壊, statusListIndex = 12)
  const initialReview = {
    damage_level: '半壊',
    inspection_round: '一次調査',
    inspection_date: '2026-01-12',
    certificate_no: 'RS-2026-0101',
    issuing_municipality: '輪島市長',
  };
  const entry0 = materializeRosterEntries(compiled.roster, [createdEv])[0];
  const vcV1 = await issueSdJwtFromRosterEntry(sdJwtSigner, {
    roster: compiled.roster,
    entry: prepareProcedureSdJwtEntry(parsed, entry0, initialReview),
    templateId: 'risai-certificate-v1',
    holderPublicJwk: holderSign.publicJwk,
    statusListIndex: 12,
  });
  const issuedV1Ev = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: 'ent_sl_01',
    actorSigning: orgSign,
    hlc: 1_700_000_001_000,
    body: { kind: 'entry.credential_issued', credential: vcV1.credentialRef },
  });

  const entriesV1 = materializeRosterEntries(compiled.roster, [createdEv, issuedV1Ev]);
  const slV1 = await buildRosterStatusListJwt({
    signer: sdJwtSigner,
    roster: compiled.roster,
    entries: entriesV1,
    statusListUrl,
  });
  assert.deepEqual(slV1.revokedIndices, []);

  await publishStatusListToRelay({
    relayBaseUrl: RELAY_BASE,
    ownerDid: orgDid,
    listId,
    contentType: STATUS_LIST_JWT_CONTENT_TYPE,
    body: slV1.jwt,
    auth: { rootPrivateJwk: orgSign.privateJwk, rootPublicJwk: orgSign.publicJwk },
    fetchImpl: mockRelay.fetchImpl,
  });

  // Citizen presents selective disclosure (only damage_level & disaster_name; hides name & address)
  const presV1 = await createSdJwtPresentation({
    issued: vcV1,
    discloseClaims: ['damage_level', 'disaster_name'],
    holderPrivateJwk: holderSign.privateJwk,
    aud: 'https://bank.example.jp/loan-relief',
    nonce: 'nonce-bank-001',
  });
  const verifiedV1 = await verifySdJwtPresentationWithStatusList({
    presentation: presV1,
    expectedIssuerDid: orgDid,
    expectedAudience: 'https://bank.example.jp/loan-relief',
    expectedNonce: 'nonce-bank-001',
    fetchImpl: mockRelay.fetchImpl,
  });
  assert.equal(verifiedV1.valid, true);
  assert.equal(verifiedV1.claims.damage_level, '半壊');
  assert.equal(verifiedV1.claims.disaster_name, '令和8年能登半島地震');
  assert.equal(verifiedV1.claims.holder_name, undefined);
  assert.equal(verifiedV1.claims.dwelling_address, undefined);
  assert.equal(verifiedV1.statusCheck?.statusValue, 0);

  // Tampered status list JWT signature MUST fail closed (deterministically flip a byte)
  const slParts = slV1.jwt.split('.');
  const badSigBytes = base64UrlDecode(slParts[2]);
  badSigBytes[0] ^= 0x01;
  const badJwt = `${slParts[0]}.${slParts[1]}.${base64UrlEncode(badSigBytes)}`;
  await assert.rejects(verifyStatusListJwt({
    jwt: badJwt,
    expectedStatusListUrl: statusListUrl,
    expectedIssuerDid: orgDid,
    statusIndex: 12,
  }), /signature/i);

  // 2. Reinspection upgrades 半壊 -> 大規模半壊 (new VC statusListIndex = 13, revokes index 12)
  const reinspectReview = {
    damage_level: '大規模半壊',
    inspection_round: '二次調査（再調査）',
    reinspection_reason: '基礎の不同沈下を確認',
    inspection_date: '2026-02-01',
    certificate_no: 'RS-2026-0101-R2',
    issuing_municipality: '輪島市長',
  };
  const vcV2 = await issueSdJwtFromRosterEntry(sdJwtSigner, {
    roster: compiled.roster,
    entry: prepareProcedureSdJwtEntry(parsed, entriesV1[0], reinspectReview),
    templateId: 'risai-certificate-v1',
    holderPublicJwk: holderSign.publicJwk,
    statusListIndex: 13,
  });
  const supersede = await createReinspectionSupersedeEvents({
    roster: compiled.roster,
    entry: entriesV1[0],
    updatedGeneralValues: reinspectReview,
    newCredential: vcV2.credentialRef,
    actorSigning: orgSign,
  });
  const entriesV2 = materializeRosterEntries(compiled.roster, [createdEv, issuedV1Ev, ...supersede.events]);
  const slV2 = await buildRosterStatusListJwt({
    signer: sdJwtSigner,
    roster: compiled.roster,
    entries: entriesV2,
    statusListUrl,
  });
  assert.deepEqual(slV2.revokedIndices, [12]);

  await publishStatusListToRelay({
    relayBaseUrl: RELAY_BASE,
    ownerDid: orgDid,
    listId,
    contentType: STATUS_LIST_JWT_CONTENT_TYPE,
    body: slV2.jwt,
    auth: { rootPrivateJwk: orgSign.privateJwk, rootPublicJwk: orgSign.publicJwk },
    fetchImpl: mockRelay.fetchImpl,
  });

  // Old VC (index 12) MUST now be rejected as revoked!
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: presV1,
    expectedIssuerDid: orgDid,
    expectedAudience: 'https://bank.example.jp/loan-relief',
    expectedNonce: 'nonce-bank-001',
    fetchImpl: mockRelay.fetchImpl,
  }), /revoked/i);

  // New VC (index 13) passes cleanly!
  const presV2 = await createSdJwtPresentation({
    issued: vcV2,
    discloseClaims: ['damage_level', 'inspection_date'],
    holderPrivateJwk: holderSign.privateJwk,
    aud: 'https://bank.example.jp/loan-relief',
    nonce: 'nonce-bank-002',
  });
  const verifiedV2 = await verifySdJwtPresentationWithStatusList({
    presentation: presV2,
    expectedIssuerDid: orgDid,
    expectedAudience: 'https://bank.example.jp/loan-relief',
    expectedNonce: 'nonce-bank-002',
    fetchImpl: mockRelay.fetchImpl,
  });
  assert.equal(verifiedV2.valid, true);
  assert.equal(verifiedV2.claims.damage_level, '大規模半壊');
  assert.equal(verifiedV2.statusCheck?.statusValue, 0);
});

test('Step 3.2: Tamper-evident PII-free municipal audit log chain, NDJSON export, and offline CLI verify', async () => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const orgSign = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#audit-enc', 'X-Wing');
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);
  const compiled = compileProcedureTemplate(parsed, { ownerAnchorDid: orgDid, relayUrl: RELAY_BASE });

  const ev1 = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: 'ent_aud_1',
    actorSigning: orgSign,
    hlc: 1_700_000_000_000,
    body: {
      kind: 'entry.created',
      trust_level: 'self_asserted',
      status: 'pending',
      general_values: {
        applicant_type: '本人（世帯主）',
        full_name: '山田 太郎',
        birth_date: '1980-03-10',
        pre_disaster_address: '石川県輪島市河井町1-2-3',
        disaster_name: '令和8年能登半島地震',
        disaster_date: '2026-01-01',
        assessment_method: '現地調査を希望',
      },
      restricted_envelopes: {},
      dedup_digests: [],
      vc_attested_fields: [],
    },
  });
  const ev2 = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: 'ent_aud_1',
    actorSigning: orgSign,
    hlc: 1_700_000_005_000,
    body: { kind: 'entry.status_changed', status: 'active', reason: '現地確認完了' },
  });

  const auditBundle = await buildMunicipalAuditChain({
    roster: compiled.roster,
    events: [ev1, ev2],
    actorSigning: orgSign,
    reconciliationSummary: {
      total_entries: 1,
      auto_matched: 1,
      hitl_review_required: 0,
      unmatched: 0,
      review_reason_counts: {},
      variant_data_revision: 'dict20261129d/full',
    },
  });

  assert.equal(auditBundle.record_count, 3); // 2 events + 1 reconciliation summary
  const verified = await verifyMunicipalAuditChain(auditBundle, orgDid);
  assert.equal(verified.valid, true);
  assert.equal(verified.recordCount, 3);

  // Strictly PII-free check across both JSON and NDJSON
  const jsonText = JSON.stringify(auditBundle);
  const ndjsonText = formatMunicipalAuditNdjson(auditBundle);
  for (const pii of ['山田', '太郎', '輪島市', '河井町', '1980-03-10']) {
    assert.equal(jsonText.includes(pii), false, `Audit JSON leaked PII: ${pii}`);
    assert.equal(ndjsonText.includes(pii), false, `Audit NDJSON leaked PII: ${pii}`);
  }
  assert.equal(ndjsonText.trim().split('\n').length, 4); // 3 events + chain_head line

  // Tampering a record MUST break verification
  const tamperedField = structuredClone(auditBundle);
  tamperedField.records[0].entry_id = 'ent_forged';
  await assert.rejects(verifyMunicipalAuditChain(tamperedField, orgDid), /entry_hash|mismatch/i);

  // Deleting a record MUST break verification
  const deletedRec = structuredClone(auditBundle);
  deletedRec.records.splice(1, 1);
  await assert.rejects(verifyMunicipalAuditChain(deletedRec, orgDid), /record_count|mismatch/i);

  // Offline CLI export + verify against encrypted `.sroster.cose`
  const manifest = await buildShelterRecipientManifest({
    rootSigning: orgSign,
    generalKey: { id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });
  const encryptedBundle = await exportEncryptedRosterEventsBundle({
    rosterId: compiled.roster.roster_id,
    events: [ev1, ev2],
    senderSigning: orgSign,
    recipientManifest: manifest,
  });

  const workDir = await mkdtemp(join(tmpdir(), 'sorane-audit-step3-'));
  try {
    const bundlePath = join(workDir, 'roster.sroster.cose');
    const signKeyPath = join(workDir, 'sign-key.json');
    const encKeyPath = join(workDir, 'enc-key.json');
    const outJsonPath = join(workDir, 'audit.json');
    const outNdjsonPath = join(workDir, 'audit.ndjson');

    await writeFile(bundlePath, encryptedBundle, 'utf8');
    await writeFile(signKeyPath, JSON.stringify(orgSign), 'utf8');
    await writeFile(encKeyPath, JSON.stringify(orgEnc.privateJwk), 'utf8');

    const { stdout: exportOut } = await execFileAsync(process.execPath, [
      'scripts/municipal-audit-export.mjs',
      '--bundle', bundlePath,
      '--roster-id', compiled.roster.roster_id,
      '--roster-title', compiled.roster.title,
      '--sign-key', signKeyPath,
      '--enc-key', encKeyPath,
      '--recipient-did', orgDid,
      '--out-json', outJsonPath,
      '--out-ndjson', outNdjsonPath,
    ], { cwd: process.cwd() });

    const expSummary = JSON.parse(exportOut);
    assert.equal(expSummary.bundle_encrypted, true);
    assert.equal(expSummary.record_count, 2);
    assert.equal(exportOut.includes('山田'), false);

    const { stdout: verifyOut } = await execFileAsync(process.execPath, [
      'scripts/municipal-audit-export.mjs',
      '--verify', outJsonPath,
      '--signer-did', orgDid,
    ], { cwd: process.cwd() });

    const verSummary = JSON.parse(verifyOut);
    assert.equal(verSummary.verified, true);
    assert.equal(verSummary.chain_head_hash, expSummary.chain_head_hash);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test('Step 3.3: JPKI/OID4VP request builder and fail-closed HITL roster binding bridge', async (t) => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const orgSign = await generateSigningKeyPair();
  const holderSign = await generateSigningKeyPair();
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);
  const holderDid = didJwkFromPublicJwk(holderSign.publicJwk);
  const compiled = compileProcedureTemplate(parsed, { ownerAnchorDid: orgDid, relayUrl: RELAY_BASE });

  const { session, request } = await createProcedureOid4vpRequest({
    compiled,
    verifierDid: orgDid,
    expectedHolderDid: holderDid,
    expectedOrigin: 'https://municipality.example.jp',
    clientId: 'https://municipality.example.jp',
    authorizedVerifierId: 'lg-code:172043',
  });
  assert.equal(request.protocol, 'openid4vp');
  assert.equal(request.nonce, session.bound_nonce);
  assert.equal(session.allowed_claims.length, 3);
  assert.equal(request.statutory_basis?.authorized_verifier_id, 'lg-code:172043');
  const dcql = JSON.parse(request.dcql_query_json);
  assert.equal(dcql.credentials[0].claims.length, 3);

  const makeEntry = async (entryId, fullName, birthDate, address) => {
    const ev = await createSignedRosterEvent({
      rosterId: compiled.roster.roster_id,
      entryId,
      actorSigning: orgSign,
      hlc: 1_700_000_000_000,
      body: {
        kind: 'entry.created',
        trust_level: 'self_asserted',
        status: 'pending',
        general_values: {
          applicant_type: '本人（世帯主）',
          full_name: fullName,
          birth_date: birthDate,
          pre_disaster_address: address,
          disaster_name: '令和8年能登半島地震',
          disaster_date: '2026-01-01',
          assessment_method: '現地調査を希望',
        },
        restricted_envelopes: {},
        dedup_digests: [],
        vc_attested_fields: [],
      },
    });
    return { ev, entry: materializeRosterEntries(compiled.roster, [ev])[0] };
  };

  const runBindingChecks = async (matcher) => {
    // Case A: exact match -> auto elevates to vc_attested
    const exactCase = await makeEntry('ent_jpki_exact', '山田 太郎', '1980-03-10', '石川県輪島市河井町1-2-3');
    const exactBind = await bindVerifiedIdentityToRosterEntry({
      compiled,
      entry: exactCase.entry,
      verifiedClaims: {
        'org.iso.18013.5.1': {
          family_name: '山田 太郎',
          birth_date: '1980-03-10',
          resident_address: '石川県輪島市河井町1-2-3',
        },
      },
      matcher,
      actorSigning: orgSign,
    });
    assert.equal(exactBind.decision, 'exact');
    assert.equal(exactBind.requiresStaffApproval, false);
    assert.ok(exactBind.event);
    const exactAfter = materializeRosterEntries(compiled.roster, [exactCase.ev, exactBind.event])[0];
    assert.equal(exactAfter.trust_level, 'vc_attested');
    assert.deepEqual(exactAfter.vc_attested_fields.sort(), ['birth_date', 'full_name', 'pre_disaster_address']);

    // Case B: GJS variant character (髙橋 vs 高橋) -> HITL required, NO event emitted without override
    const variantCase = await makeEntry('ent_jpki_var', '髙橋 花子', '1985-04-15', '石川県輪島市河井町2-5-8');
    const variantClaims = {
      'org.iso.18013.5.1': {
        family_name: '高橋 花子',
        birth_date: '1985-04-15',
        resident_address: '石川県輪島市河井町2-5-8',
      },
    };
    const variantBlocked = await bindVerifiedIdentityToRosterEntry({
      compiled,
      entry: variantCase.entry,
      verifiedClaims: variantClaims,
      matcher,
      actorSigning: orgSign,
    });
    assert.equal(variantBlocked.decision, 'hitl_review_required');
    assert.equal(variantBlocked.requiresStaffApproval, true);
    assert.equal(variantBlocked.event, undefined);
    assert.equal(variantBlocked.verdict.review_reasons.includes('VariantCharacter'), true);

    // After explicit staff override, emits signed event elevating to vc_attested
    const variantApproved = await bindVerifiedIdentityToRosterEntry({
      compiled,
      entry: variantCase.entry,
      verifiedClaims: variantClaims,
      matcher,
      actorSigning: orgSign,
      staffOverrideReason: '窓口でマイナンバーカード原本と照合確認済み',
    });
    assert.equal(variantApproved.decision, 'hitl_review_required');
    assert.equal(variantApproved.requiresStaffApproval, false);
    assert.ok(variantApproved.event);

    // Case C: completely different person -> mismatch, never emits event
    const mismatchRes = await bindVerifiedIdentityToRosterEntry({
      compiled,
      entry: exactCase.entry,
      verifiedClaims: {
        'org.iso.18013.5.1': {
          family_name: '別人 太郎',
          birth_date: '1999-09-09',
          resident_address: '東京都千代田区1-1-1',
        },
      },
      matcher,
      actorSigning: orgSign,
    });
    assert.equal(mismatchRes.decision, 'mismatch');
    assert.equal(mismatchRes.event, undefined);
  };

  const mockMatcher = {
    async compare(left, right) {
      if (left.name === right.name && left.birth_date === right.birth_date && left.address === right.address) {
        return {
          variant_data_revision: 'dict20261129d/full',
          has_exact_core: true,
          comparison: {
            name: { status: 'exact' },
            kana: { status: 'unavailable', reason: 'Missing' },
            birth_date: { status: 'exact' },
            address: { status: 'exact' },
          },
        };
      }
      if (left.name === '高橋 花子' && right.name === '髙橋 花子') {
        return {
          variant_data_revision: 'dict20261129d/full',
          has_exact_core: false,
          comparison: {
            name: { status: 'review', reason: 'VariantCharacter' },
            kana: { status: 'unavailable', reason: 'Missing' },
            birth_date: { status: 'exact' },
            address: { status: 'exact' },
          },
        };
      }
      return {
        variant_data_revision: 'dict20261129d/full',
        has_exact_core: false,
        comparison: {
          name: { status: 'different' },
          kana: { status: 'unavailable', reason: 'Missing' },
          birth_date: { status: 'different' },
          address: { status: 'different' },
        },
      };
    },
    async findCandidates() {
      return { variant_data_revision: 'dict20261129d/full', candidates: [] };
    },
  };

  await runBindingChecks(mockMatcher);

  await t.test('live Rust send-client match-identity wiring', async (st) => {
    const bin = resolveSendClientBinary();
    if (!bin) {
      st.skip('send-client Rust binary not built; run `cargo build -p send-client` to enable live Rust matcher test');
      return;
    }
    await runBindingChecks(createRustCliIdentityMatcher({ binaryPath: bin }));
  });
});

test('Step 3.4: Status List JWT, Municipal Audit Chain, and JPKI/OID4VP fail-closed error paths', async () => {
  const orgSign = await generateSigningKeyPair();
  const otherSign = await generateSigningKeyPair();
  const holderSign = await generateSigningKeyPair();
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);
  const otherDid = didJwkFromPublicJwk(otherSign.publicJwk);
  const sdJwtSigner = createLocalWebCryptoSdJwtSigner(orgDid, orgSign.privateJwk);
  const nowSec = Math.floor(Date.now() / 1000);
  const statusListUrl = `${RELAY_BASE}/status-lists/${'a'.repeat(64)}/edge-test`;

  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: orgDid,
    relayUrl: RELAY_BASE,
    statusListUrl,
  });

  // Invalid ttlSec & auto_revoke_on_statuses marking checked_out credential revoked
  await assert.rejects(buildRosterStatusListJwt({
    signer: sdJwtSigner,
    roster: compiled.roster,
    entries: [],
    statusListUrl,
    ttlSec: 0,
  }), /ttlSec/);

  const checkedOutEntry = {
    entry_id: 'e_auto',
    roster_id: compiled.roster.roster_id,
    trust_level: 'vc_attested',
    status: 'checked_out',
    general_values: {},
    restricted_envelopes: {},
    dedup_digests: [],
    vc_attested_fields: [],
    checkins: [],
    issued_credentials: [{
      credential_id: 'c_auto',
      template_id: 'risai-certificate-v1',
      format: 'dc+sd-jwt',
      status: 'active',
      status_list_url: statusListUrl,
      status_list_index: 5,
      issued_at: nowSec * 1000,
      expires_at: (nowSec + 3600) * 1000,
    }],
    created_at: 1,
    updated_at: 2,
  };
  const autoSl = await buildRosterStatusListJwt({
    signer: sdJwtSigner,
    roster: compiled.roster,
    entries: [checkedOutEntry],
    statusListUrl,
    nowSec,
  });
  assert.deepEqual(autoSl.revokedIndices, [5]);

  // verifyStatusListJwt error paths
  await assert.rejects(verifyStatusListJwt({ jwt: autoSl.jwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: -1 }), /statusIndex/);
  await assert.rejects(verifyStatusListJwt({ jwt: 'not.a.valid.jwt', expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0 }), /Malformed/);
  await assert.rejects(verifyStatusListJwt({ jwt: autoSl.jwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 9999 }), /out of range/);
  await assert.rejects(verifyStatusListJwt({ jwt: autoSl.jwt, expectedStatusListUrl: 'https://other.example.jp/sl', expectedIssuerDid: orgDid, statusIndex: 0, nowSec }), /subject URI/);
  await assert.rejects(verifyStatusListJwt({ jwt: autoSl.jwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0, nowSec: nowSec + 7200 }), /expired/);
  await assert.rejects(verifyStatusListJwt({ jwt: autoSl.jwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0, nowSec: nowSec - 120 }), /timestamp/);

  const makeCustomSlJwt = async (header, payload, signer = sdJwtSigner) => {
    const enc = new TextEncoder();
    const h = base64UrlEncode(enc.encode(JSON.stringify(header)));
    const p = base64UrlEncode(enc.encode(JSON.stringify(payload)));
    const sig = await signer.signEs256(enc.encode(`${h}.${p}`));
    return `${h}.${p}.${base64UrlEncode(sig)}`;
  };
  const badHeaderJwt = await makeCustomSlJwt({ alg: 'ES256', typ: 'JWT' }, { iss: orgDid, sub: statusListUrl, iat: nowSec, exp: nowSec + 60 });
  await assert.rejects(verifyStatusListJwt({ jwt: badHeaderJwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0, nowSec }), /header/);
  const wrongIssJwt = await makeCustomSlJwt({ alg: 'ES256', typ: 'statuslist+jwt' }, { iss: otherDid, sub: statusListUrl, iat: nowSec, exp: nowSec + 60 });
  await assert.rejects(verifyStatusListJwt({ jwt: wrongIssJwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0, nowSec }), /issuer mismatch/);
  const missingSlJwt = await makeCustomSlJwt({ alg: 'ES256', typ: 'statuslist+jwt' }, { iss: orgDid, sub: statusListUrl, iat: nowSec, exp: nowSec + 60 });
  await assert.rejects(verifyStatusListJwt({ jwt: missingSlJwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0, nowSec }), /Missing status_list/);
  const badBitsJwt = await makeCustomSlJwt({ alg: 'ES256', typ: 'statuslist+jwt' }, { iss: orgDid, sub: statusListUrl, iat: nowSec, exp: nowSec + 60, status_list: { bits: 2, lst: 'abc' } });
  await assert.rejects(verifyStatusListJwt({ jwt: badBitsJwt, expectedStatusListUrl: statusListUrl, expectedIssuerDid: orgDid, statusIndex: 0, nowSec }), /Unsupported status_list/);

  // publishStatusListToRelay & fetchStatusListFromRelay error paths
  await assert.rejects(publishStatusListToRelay({
    relayBaseUrl: RELAY_BASE,
    ownerDid: orgDid,
    listId: 'bad id!',
    contentType: STATUS_LIST_JWT_CONTENT_TYPE,
    body: autoSl.jwt,
    auth: { rootPrivateJwk: orgSign.privateJwk, rootPublicJwk: orgSign.publicJwk },
  }), /Invalid status list id/);
  const failFetch = async (input) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith('/challenge')) {
      return new Response(JSON.stringify({ nonce: 'n1' }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response('err', { status: 500 });
  };
  await assert.rejects(publishStatusListToRelay({
    relayBaseUrl: RELAY_BASE,
    ownerDid: orgDid,
    listId: 'ok-id',
    contentType: STATUS_LIST_JWT_CONTENT_TYPE,
    body: autoSl.jwt,
    auth: { rootPrivateJwk: orgSign.privateJwk, rootPublicJwk: orgSign.publicJwk },
    fetchImpl: failFetch,
  }), /HTTP 500/);
  await assert.rejects(fetchStatusListFromRelay({
    statusListUrl,
    fetchImpl: async () => new Response('missing', { status: 404 }),
  }), /HTTP 404/);

  // verifySdJwtPresentationWithStatusList error paths & inline statusListJwt
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: 'single', expectedIssuerDid: orgDid, expectedAudience: 'a', expectedNonce: 'n',
  }), /Malformed/);
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: 'a.b.c~', expectedIssuerDid: orgDid, expectedAudience: 'a', expectedNonce: 'n',
  }), /requires issuer JWT/);

  const validEntry = {
    ...checkedOutEntry,
    status: 'active',
    general_values: {
      disaster_name: '地震',
      disaster_date: '2026-01-01',
      damage_level: '半壊',
      inspection_date: '2026-01-10',
      certificate_no: 'C1',
      issuing_municipality: '市長',
      full_name: '山田 太郎',
      pre_disaster_address: '石川県輪島市1-1',
    },
  };
  const vc = await issueSdJwtFromRosterEntry(sdJwtSigner, {
    roster: compiled.roster,
    entry: validEntry,
    templateId: 'risai-certificate-v1',
    holderPublicJwk: holderSign.publicJwk,
    statusListIndex: 0,
    nowMs: nowSec * 1000,
  });
  const pres = await createSdJwtPresentation({
    issued: vc,
    discloseClaims: ['damage_level'],
    holderPrivateJwk: holderSign.privateJwk,
    aud: 'https://rp.example.jp',
    nonce: 'nonce-1',
    iat: nowSec,
  });
  const okInline = await verifySdJwtPresentationWithStatusList({
    presentation: pres,
    expectedIssuerDid: orgDid,
    expectedAudience: 'https://rp.example.jp',
    expectedNonce: 'nonce-1',
    statusListJwt: autoSl.jwt,
    nowSec,
  });
  assert.equal(okInline.valid, true);
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: pres, expectedIssuerDid: otherDid, expectedAudience: 'https://rp.example.jp', expectedNonce: 'nonce-1', statusListJwt: autoSl.jwt, nowSec,
  }), /signature/);
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: pres, expectedIssuerDid: orgDid, expectedAudience: 'https://wrong.example.jp', expectedNonce: 'nonce-1', statusListJwt: autoSl.jwt, nowSec,
  }), /audience/);
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: pres, expectedIssuerDid: orgDid, expectedAudience: 'https://rp.example.jp', expectedNonce: 'wrong-nonce', statusListJwt: autoSl.jwt, nowSec,
  }), /nonce/);
  await assert.rejects(verifySdJwtPresentationWithStatusList({
    presentation: pres, expectedIssuerDid: orgDid, expectedAudience: 'https://rp.example.jp', expectedNonce: 'nonce-1', statusListJwt: autoSl.jwt, nowSec: nowSec + 600,
  }), /window/);

  // Audit chain edge cases: invalid previousHeadHash, chained continuation, wrong signer/schema/prev_hash/seq
  await assert.rejects(buildMunicipalAuditChain({
    roster: compiled.roster,
    events: [],
    actorSigning: orgSign,
    previousHeadHash: 'not-hex',
  }), /64-character/);
  const ev1 = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: 'e1',
    actorSigning: orgSign,
    hlc: 1000,
    body: { kind: 'entry.status_changed', status: 'active' },
  });
  const forged = { ...ev1, entry_id: 'tampered' };
  await assert.rejects(buildMunicipalAuditChain({
    roster: compiled.roster,
    events: [forged],
    actorSigning: orgSign,
  }), /Invalid signature/);
  const chain1 = await buildMunicipalAuditChain({ roster: compiled.roster, events: [ev1], actorSigning: orgSign });
  const chain2 = await buildMunicipalAuditChain({
    roster: compiled.roster,
    events: [ev1],
    actorSigning: orgSign,
    previousHeadHash: chain1.chain_head_hash,
  });
  assert.equal((await verifyMunicipalAuditChain(chain2, orgDid)).valid, true);
  await assert.rejects(verifyMunicipalAuditChain({ ...chain1, schema: 'bad' }, orgDid), /schema/);
  await assert.rejects(verifyMunicipalAuditChain(chain1, otherDid), /signer_did/);
  const brokenSeq = structuredClone(chain1);
  brokenSeq.records[0].seq = 9;
  await assert.rejects(verifyMunicipalAuditChain(brokenSeq, orgDid), /sequence/);

  // JPKI / OID4VP bridge edge cases
  const noClaimsCompiled = { ...compiled, oid4vpSpec: { ...compiled.oid4vpSpec, dcql_claims: [] } };
  await assert.rejects(createProcedureOid4vpRequest({
    compiled: noClaimsCompiled,
    verifierDid: orgDid,
    expectedHolderDid: didJwkFromPublicJwk(holderSign.publicJwk),
    expectedOrigin: 'https://municipality.example.jp',
    clientId: 'https://municipality.example.jp',
    authorizedVerifierId: 'lg-1',
  }), /no OID4VP dcql_claims/);
  const myNumNoBasis = {
    ...compiled,
    oid4vpSpec: {
      ...compiled.oid4vpSpec,
      statutory_basis: undefined,
      dcql_claims: [{ id: 'mn', doctype: 'org.iso.18013.5.1.mDL', namespace: 'org.iso.18013.5.1', element: 'individual_number', required: true }],
    },
  };
  await assert.rejects(createProcedureOid4vpRequest({
    compiled: myNumNoBasis,
    verifierDid: orgDid,
    expectedHolderDid: didJwkFromPublicJwk(holderSign.publicJwk),
    expectedOrigin: 'https://municipality.example.jp',
    clientId: 'https://municipality.example.jp',
    authorizedVerifierId: 'lg-1',
  }), /statutory_basis/);
  await assert.rejects(bindVerifiedIdentityToRosterEntry({
    compiled,
    entry: { ...validEntry, status: 'removed' },
    verifiedClaims: {},
    matcher: { async compare() { throw new Error('unused'); }, async findCandidates() { return { variant_data_revision: 'v1', candidates: [] }; } },
    actorSigning: orgSign,
  }), /removed/);

  const mapped = mapVerifiedClaimsToIdentityRecord({
    ...compiled,
    oid4vpSpec: {
      ...compiled.oid4vpSpec,
      dcql_claims: [
        { id: 'kana', doctype: 'd', namespace: 'ns', element: 'kana', required: false },
        { id: 'former_name', doctype: 'd', namespace: 'ns', element: 'former', required: false },
      ],
    },
    template: {
      ...compiled.template,
      intake_fields: [
        { id: 'kana', label: 'カナ', type: 'text', required: false, sensitivity: 'general', from_id_claim: 'kana' },
        { id: 'former_name', label: '旧姓', type: 'text', required: false, sensitivity: 'general', from_id_claim: 'former_name' },
      ],
    },
  }, { ns: { kana: 'ヤマダ', former: 'サトウ' } });
  assert.equal(mapped.documentRecord.kana, 'ヤマダ');
  assert.equal(mapped.documentRecord.former_name, 'サトウ');
});
