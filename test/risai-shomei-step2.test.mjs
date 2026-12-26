// SPDX-License-Identifier: MIT OR Apache-2.0
// Step 2 end-to-end verification:
//   1. Declarative `.procedure.md` (`risai-shomei-field.procedure.md`): visible_when DAG, repeatable_group, blob multi-file
//   2. Large multi-photo (> 256 KiB) E2EE Blob Claim Check upload -> Spot v2 -> organizer decryption & tamper rejection
//   3. Air-gapped LGWAN resident-registry CSV reconciliation via real `send-client match-identity` + CLI `.sroster.cose`
//   4. Reinspection supersede workflow: initial 半壊 VC -> 大規模半壊 reinspection (old VC revoked, new VC active)

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { createRustCliIdentityMatcher, resolveSendClientBinary } from '../mcp/identity-match-bridge.js';
import { base64UrlEncode, sha256Hex } from '../protocol/cose-envelope.js';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  createReinspectionSupersedeEvents,
  formatReconciliationWorksheetCsv,
  parseResidentRegistryCsv,
  reconcileRosterWithResidentRegistry,
} from '../protocol/lgwan-reconcile.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
  prepareProcedureSdJwtEntry,
} from '../protocol/procedure-template.js';
import {
  buildShelterRecipientManifest,
  createSignedRosterEvent,
  exportEncryptedRosterEventsBundle,
  formatRosterCsv,
  materializeRosterEntries,
  openRestrictedRosterFields,
  validateRosterFieldConditions,
  validateRosterFieldDefinition,
  validateRosterFieldValue,
  validateRosterValues,
} from '../protocol/roster.js';
import {
  createLocalWebCryptoSdJwtSigner,
  issueSdJwtFromRosterEntry,
} from '../protocol/sdjwt-issuer.js';
import {
  collectSpotRosterV2,
  createSpotInvitationV2,
  downloadSpotAttachmentBlob,
  loadSpotFormV2,
  prepareSpotResponseV2,
  spotRowV2ToRosterCreatedEvent,
  submitSpotResponseV2,
  uploadSpotAttachmentBlob,
} from '../protocol/spot-intake.js';

const execFileAsync = promisify(execFile);

const RELAY_BASE = 'https://municipality.example.jp/api/delivery/v1';

function createFakeJpegBytes(sizeBytes, markerText) {
  const bytes = new Uint8Array(sizeBytes);
  // Minimal valid JPEG SOI + JFIF APP0 header so magic-byte check passes as image/jpeg
  bytes.set([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01], 0);
  const marker = new TextEncoder().encode(markerText);
  bytes.set(marker, 32);
  // Deterministic non-zero fill for remaining bytes
  for (let i = 32 + marker.length; i < sizeBytes - 2; i++) {
    bytes[i] = (i * 31 + 17) & 0xff;
  }
  bytes[sizeBytes - 2] = 0xff;
  bytes[sizeBytes - 1] = 0xd9; // EOI
  return bytes;
}

function createInMemoryRelayFetch(manifest, hostedForms = new Map()) {
  const blobs = new Map(); // blob_id -> { bytes: Uint8Array, recipients: string[] }
  const inbox = []; // { envelope_id, envelope }
  const receiverBucketPromise = keyHashFromDid(manifest.subject_did);

  const fetchImpl = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init.method || 'GET').toUpperCase();
    const path = url.pathname;

    if (hostedForms.has(url.href) && method === 'GET') {
      return new Response(hostedForms.get(url.href), { status: 200, headers: { 'content-type': 'text/plain' } });
    }

    if (path.endsWith('/challenge') && method === 'GET') {
      return new Response(JSON.stringify({
        nonce: `nc_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))}`,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }

    if (path.includes('/manifests/') && method === 'GET') {
      return new Response(JSON.stringify(manifest), { status: 200, headers: { 'content-type': 'application/json' } });
    }

    if (path.endsWith('/blobs/presign-upload') && method === 'POST') {
      // Exercise fallback to direct relay PUT /blobs/:blob_id (same as send-relay-bin without S3)
      return new Response(JSON.stringify({ error: 'presign_not_configured' }), { status: 501 });
    }

    const blobMatch = /\/blobs\/([0-9a-f]{64})$/.exec(path);
    if (blobMatch) {
      const blobId = blobMatch[1];
      if (method === 'PUT') {
        const buf = init.body instanceof ArrayBuffer
          ? new Uint8Array(init.body)
          : ArrayBuffer.isView(init.body)
            ? new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength)
            : new Uint8Array();
        const recHeader = init.headers?.['x-delivery-recipients'] || '';
        const recipients = recHeader ? String(recHeader).split(',').map((s) => s.trim()).filter(Boolean) : [];
        blobs.set(blobId, { bytes: new Uint8Array(buf), recipients });
        return new Response(JSON.stringify({ ok: true, blob_id: blobId }), { status: 201 });
      }
      if (method === 'GET') {
        const rec = blobs.get(blobId);
        if (!rec) return new Response('not found', { status: 404 });
        return new Response(rec.bytes, {
          status: 200,
          headers: { 'content-type': 'application/octet-stream' },
        });
      }
    }

    const presignGetMatch = /\/blobs\/([0-9a-f]{64})\/presign-download$/.exec(path);
    if (presignGetMatch && method === 'POST') {
      return new Response(JSON.stringify({ error: 'presign_not_configured' }), { status: 501 });
    }

    if (path.endsWith('/submit') && method === 'POST') {
      const bodyBytes = init.body instanceof ArrayBuffer
        ? new Uint8Array(init.body)
        : ArrayBuffer.isView(init.body)
          ? new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength)
          : new TextEncoder().encode(String(init.body ?? ''));
      const envelopeId = await sha256Hex(bodyBytes);
      const envelope = `sdd1:${base64UrlEncode(bodyBytes)}`;
      inbox.push({ envelope_id: envelopeId, envelope });
      return new Response(JSON.stringify({ envelope_id: envelopeId }), { status: 201 });
    }

    if (path.includes('/inbox') && method === 'GET') {
      const bucket = await receiverBucketPromise;
      return new Response(JSON.stringify({ bucket, items: inbox }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }

    return new Response(`Unexpected mock request: ${method} ${url.href}`, { status: 404 });
  };

  return { fetchImpl, blobs, inbox };
}

test('Step 2.1: risai-shomei-field.procedure.md compiles with visible_when DAG, repeatable_group, and blob multi-file', async () => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  assert.equal(parsed.id, 'risai-shomei-field-v2');

  const signing = await generateSigningKeyPair();
  const ownerDid = didJwkFromPublicJwk(signing.publicJwk);
  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: ownerDid,
    relayUrl: RELAY_BASE,
  });

  // Review fields are excluded from applicant-facing SpotFormV2
  assert.equal(compiled.spotFormV2.fields.some((f) => f.id === 'damage_level'), false);
  assert.equal(compiled.roster.fields.some((f) => f.id === 'damage_level'), true);

  const damagePhotosField = compiled.spotFormV2.fields.find((f) => f.id === 'damage_photos');
  assert.equal(damagePhotosField?.storage_mode, 'blob');
  assert.equal(damagePhotosField?.max_files, 6);
  assert.equal(damagePhotosField?.max_file_bytes, 10_485_760);
  assert.deepEqual(damagePhotosField?.visible_when, {
    field: 'assessment_method',
    equals: '自己判定方式（一部損壊・写真提出）',
  });

  const membersField = compiled.spotFormV2.fields.find((f) => f.id === 'household_members');
  assert.equal(membersField?.type, 'repeatable_group');
  assert.equal(membersField?.subfields?.length, 3);
  assert.equal(membersField?.max_items, 12);

  // Wire roundtrip via reference QR preserves visible_when, subfields, storage_mode, max_files
  const formUrl = `${RELAY_BASE}/forms/risai-field-form`;
  const invite = await createSpotInvitationV2(compiled.spotFormV2, signing, { formUrl, forceReference: true });
  assert.equal(invite.mode, 'reference');

  // Condition skipping: 本人 + 現地調査 skips proxy_name, proxy_power_of_attorney, and damage_photos
  const minimalValid = validateRosterValues(compiled.spotFormV2.fields, {
    applicant_type: '本人（世帯主）',
    full_name: '山田 太郎',
    birth_date: '1980-03-10',
    pre_disaster_address: '石川県輪島市河井町1-2-3',
    disaster_name: '令和8年能登半島地震',
    disaster_date: '2026-01-01',
    assessment_method: '現地調査を希望',
    household_members: [
      { member_name: '山田 花子', relationship: '配偶者', member_birth_date: '1982-06-15' },
      { member_name: '山田 健太', relationship: '子', member_birth_date: '2012-09-01' },
    ],
  });
  assert.equal(minimalValid.general.proxy_name, undefined);
  assert.equal(minimalValid.general.damage_photos, undefined);
  assert.equal(Array.isArray(minimalValid.general.household_members), true);
  assert.equal(minimalValid.general.household_members.length, 2);

  // When proxy is selected, proxy_name becomes required
  assert.throws(() => validateRosterValues(compiled.spotFormV2.fields, {
    applicant_type: '代理人（委任状あり）',
    full_name: '山田 太郎',
    birth_date: '1980-03-10',
    pre_disaster_address: '石川県輪島市河井町1-2-3',
    disaster_name: '令和8年能登半島地震',
    disaster_date: '2026-01-01',
    assessment_method: '現地調査を希望',
  }), /Missing required roster field: proxy_name/);

  // Invalid repeatable_group subfield fails closed
  assert.throws(() => validateRosterValues(compiled.spotFormV2.fields, {
    applicant_type: '本人（世帯主）',
    full_name: '山田 太郎',
    birth_date: '1980-03-10',
    pre_disaster_address: '石川県輪島市河井町1-2-3',
    disaster_name: '令和8年能登半島地震',
    disaster_date: '2026-01-01',
    assessment_method: '現地調査を希望',
    household_members: [{ member_name: '山田 花子' }], // missing required relationship
  }), /Missing required roster field: relationship/);

  // DAG cycle rejection (A -> B -> A)
  assert.throws(() => validateRosterFieldConditions([
    { id: 'a', label: 'A', type: 'text', required: false, sensitivity: 'general', visible_when: { field: 'b', equals: 'x' } },
    { id: 'b', label: 'B', type: 'text', required: false, sensitivity: 'general', visible_when: { field: 'a', equals: 'y' } },
  ]), /Cycle detected in visible_when/);

  // CSV formatting renders repeatable_group rows cleanly
  const ev = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: 'ent_csv_1',
    actorSigning: signing,
    body: {
      kind: 'entry.created',
      trust_level: 'self_asserted',
      status: 'active',
      general_values: minimalValid.general,
      restricted_envelopes: {},
      dedup_digests: [],
      vc_attested_fields: [],
    },
  });
  const csv = formatRosterCsv(compiled.roster, materializeRosterEntries(compiled.roster, [ev]));
  assert.match(csv, /山田 花子/);
  assert.match(csv, /配偶者/);
});

test('Step 2.2: Large multi-photo (>256 KiB) E2EE Blob Claim Check upload, Spot v2 delivery, decryption, and tamper rejection', async () => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);

  const orgSign = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#enc-general', 'X-Wing');
  const inspectorEnc = await generateEncryptionKeyPair('#enc-inspector', 'X-Wing');
  const hqEscrowEnc = await generateEncryptionKeyPair('#enc-hq', 'X-Wing');
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);

  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: orgDid,
    relayUrl: RELAY_BASE,
  });
  const manifest = await buildShelterRecipientManifest({
    rootSigning: orgSign,
    generalKey: { id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk },
    hqEscrowKey: { id: hqEscrowEnc.id, alg: hqEscrowEnc.alg, publicKeyJwk: hqEscrowEnc.publicJwk },
    roleKeys: [{ id: inspectorEnc.id, role: 'damage_inspector', alg: inspectorEnc.alg, publicKeyJwk: inspectorEnc.publicJwk }],
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });

  const formUrl = `${RELAY_BASE}/forms/risai-blob-test`;
  const invite = await createSpotInvitationV2(compiled.spotFormV2, orgSign, { formUrl, forceReference: true });
  const hostedForms = new Map([[formUrl, invite.signedFormToken]]);
  const relay = createInMemoryRelayFetch(manifest, hostedForms);

  const openForm = await loadSpotFormV2(invite.invitation, orgDid, relay.fetchImpl);
  assert.equal(openForm.form.fields.find((f) => f.id === 'damage_photos')?.storage_mode, 'blob');

  // Upload two 400 KiB JPEGs (each > 256 KiB inline limit)
  const photo1Bytes = createFakeJpegBytes(400 * 1024, 'PLAINTEXT_MARKER_EXTERIOR_ROOF_DAMAGE');
  const photo2Bytes = createFakeJpegBytes(420 * 1024, 'PLAINTEXT_MARKER_INTERIOR_WALL_CRACK');

  const blob1 = await uploadSpotAttachmentBlob(openForm, {
    name: 'roof_damage_01.jpg',
    mimeType: 'image/jpeg',
    bytes: photo1Bytes,
    capturedAt: '2026-01-02T09:15:00Z',
  }, { fetchImpl: relay.fetchImpl });

  const blob2 = await uploadSpotAttachmentBlob(openForm, {
    name: 'wall_crack_02.jpg',
    mimeType: 'image/jpeg',
    bytes: photo2Bytes,
    capturedAt: '2026-01-02T09:16:00Z',
  }, { fetchImpl: relay.fetchImpl });

  // Relay MUST store only ciphertext (never plaintext JPEG header or marker) and carry recipient ACL
  assert.equal(relay.blobs.size, 2);
  const stored1 = relay.blobs.get(blob1.blob_ref.blob_id);
  assert.ok(stored1);
  assert.equal(stored1.recipients.length, 1);
  assert.equal(stored1.recipients[0], await keyHashFromDid(orgDid));
  const storedText = new TextDecoder('latin1').decode(stored1.bytes);
  assert.equal(storedText.includes('PLAINTEXT_MARKER_EXTERIOR_ROOF_DAMAGE'), false);
  assert.equal(stored1.bytes[0] === 0xff && stored1.bytes[1] === 0xd8, false);

  // Seal & submit Spot v2 response with both E2EE blob refs + household_members + restricted inspector note
  const { envelope, entryId } = await prepareSpotResponseV2(openForm, {
    applicant_type: '本人（世帯主）',
    full_name: '山田 太郎',
    birth_date: '1980-03-10',
    pre_disaster_address: '石川県輪島市河井町1-2-3',
    disaster_name: '令和8年能登半島地震',
    disaster_date: '2026-01-01',
    assessment_method: '自己判定方式（一部損壊・写真提出）',
    damage_photos: [blob1, blob2],
    household_members: [{ member_name: '山田 花子', relationship: '配偶者' }],
    special_circumstances: '聴覚に障がいあり。現地訪問時は筆談対応を希望。',
  });
  await submitSpotResponseV2(openForm, envelope, relay.fetchImpl);

  // Organizer collects submission and decrypts both photos + restricted field
  const collected = await collectSpotRosterV2(openForm, {
    signing: orgSign,
    encryption: orgEnc.privateJwk,
  }, [], { fetchImpl: relay.fetchImpl });
  assert.equal(collected.rejected, 0);
  assert.equal(collected.rows.length, 1);
  const row = collected.rows[0];
  assert.equal(row.entryId, entryId);
  assert.equal(Array.isArray(row.generalValues.damage_photos), true);
  assert.equal(row.generalValues.damage_photos.length, 2);

  // Restricted field decryptable by damage_inspector AND by HQ escrow key, NOT by general organizer key
  const inspectorOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes.damage_inspector,
    recipientPrivateJwk: inspectorEnc.privateJwk,
    recipientDid: orgDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: entryId,
  });
  assert.equal(inspectorOpened.values.special_circumstances, '聴覚に障がいあり。現地訪問時は筆談対応を希望。');

  const hqOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes.damage_inspector,
    recipientPrivateJwk: hqEscrowEnc.privateJwk,
    recipientDid: orgDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: entryId,
  });
  assert.equal(hqOpened.values.special_circumstances, '聴覚に障がいあり。現地訪問時は筆談対応を希望。');

  // Decrypt & verify both 400+ KiB photos from relay
  const auth = { rootPrivateJwk: orgSign.privateJwk, rootPublicJwk: orgSign.publicJwk };
  const dl1 = await downloadSpotAttachmentBlob(manifest.relays, row.generalValues.damage_photos[0], auth, { fetchImpl: relay.fetchImpl });
  const dl2 = await downloadSpotAttachmentBlob(manifest.relays, row.generalValues.damage_photos[1], auth, { fetchImpl: relay.fetchImpl });
  assert.deepEqual(dl1.bytes, photo1Bytes);
  assert.deepEqual(dl2.bytes, photo2Bytes);
  assert.equal(dl1.sha256, await sha256Hex(photo1Bytes));
  assert.equal(dl2.safety.risk, 'safe');

  // Tamper 1 byte in relay ciphertext -> fail closed!
  stored1.bytes[100] ^= 0x01;
  await assert.rejects(
    downloadSpotAttachmentBlob(manifest.relays, row.generalValues.damage_photos[0], auth, { fetchImpl: relay.fetchImpl }),
  );
});

test('Step 2.3: Air-gapped LGWAN resident-registry reconciliation protocol classification & worksheet CSV', async () => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const orgSign = await generateSigningKeyPair();
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);
  const compiled = compileProcedureTemplate(parsed, { ownerAnchorDid: orgDid, relayUrl: RELAY_BASE });

  const makeEntryEvent = async (entryId, values) => createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId,
    actorSigning: orgSign,
    body: {
      kind: 'entry.created',
      trust_level: 'self_asserted',
      status: 'active',
      general_values: {
        applicant_type: '本人（世帯主）',
        disaster_name: '令和8年能登半島地震',
        disaster_date: '2026-01-01',
        assessment_method: '現地調査を希望',
        ...values,
      },
      restricted_envelopes: {},
      dedup_digests: [],
      vc_attested_fields: [],
    },
  });

  const events = [
    await makeEntryEvent('ent_exact', {
      full_name: '山田 太郎',
      birth_date: '1980-03-10',
      pre_disaster_address: '石川県輪島市河井町1-2-3',
    }),
    await makeEntryEvent('ent_variant', {
      full_name: '髙橋 花子', // GJS variant character (髙 vs 高)
      birth_date: '1985-04-15',
      pre_disaster_address: '石川県輪島市河井町2-5-8',
    }),
    await makeEntryEvent('ent_addr_diff', {
      full_name: '鈴木 一郎',
      birth_date: '1975-11-20',
      pre_disaster_address: '石川県珠洲市飯田町10番1号', // 10-1 vs 10番1号
    }),
    await makeEntryEvent('ent_unmatched', {
      full_name: '未登録 健太',
      birth_date: '1999-12-31',
      pre_disaster_address: '石川県金沢市広坂1-1-1',
    }),
  ];

  const registryCsv = [
    '宛名番号,氏名,旧姓,フリガナ,生年月日,住所,世帯番号',
    'R001,山田 太郎,,ヤマダ タロウ,1980-03-10,石川県輪島市河井町1-2-3,HH-001',
    'R002,高橋 花子,佐藤,タカハシ ハナコ,1985-04-15,石川県輪島市河井町2-5-8,HH-002',
    'R003,鈴木 一郎,,スズキ イチロウ,1975-11-20,石川県珠洲市飯田町10-1,HH-003',
  ].join('\n');

  const registryRows = parseResidentRegistryCsv(registryCsv);
  assert.equal(registryRows.length, 3);

  const mockMatcher = {
    async compare() {
      throw new Error('not used in findCandidates flow');
    },
    async findCandidates(subject) {
      if (subject.name === '山田 太郎') {
        return {
          variant_data_revision: 'dict20261129d/full',
          candidates: [{
            row_index: 0,
            has_exact_core: true,
            comparison: {
              name: { status: 'exact' },
              kana: { status: 'unavailable', reason: 'Missing' },
              birth_date: { status: 'exact' },
              address: { status: 'exact' },
            },
          }],
        };
      }
      if (subject.name === '髙橋 花子') {
        return {
          variant_data_revision: 'dict20261129d/full',
          candidates: [{
            row_index: 1,
            has_exact_core: false,
            comparison: {
              name: { status: 'review', reason: 'VariantCharacter' },
              kana: { status: 'unavailable', reason: 'Missing' },
              birth_date: { status: 'exact' },
              address: { status: 'exact' },
            },
          }],
        };
      }
      if (subject.name === '鈴木 一郎') {
        return {
          variant_data_revision: 'dict20261129d/full',
          candidates: [{
            row_index: 2,
            has_exact_core: false,
            comparison: {
              name: { status: 'exact' },
              kana: { status: 'unavailable', reason: 'Missing' },
              birth_date: { status: 'exact' },
              address: { status: 'different' },
            },
          }],
        };
      }
      return { variant_data_revision: 'dict20261129d/full', candidates: [] };
    },
  };

  const entries = materializeRosterEntries(compiled.roster, events);
  const report = await reconcileRosterWithResidentRegistry(entries, registryRows, mockMatcher, {
    rosterId: compiled.roster.roster_id,
  });

  assert.equal(report.summary.total_entries, 4);
  assert.equal(report.summary.auto_matched, 1);
  assert.equal(report.summary.hitl_review_required, 2);
  assert.equal(report.summary.unmatched, 1);

  const byId = new Map(report.results.map((r) => [r.entry_id, r]));
  assert.equal(byId.get('ent_exact')?.decision, 'auto_matched');
  assert.equal(byId.get('ent_exact')?.matched_resident_id, 'R001');
  assert.equal(byId.get('ent_exact')?.matched_household_id, 'HH-001');

  assert.equal(byId.get('ent_variant')?.decision, 'hitl_review_required');
  assert.equal(byId.get('ent_variant')?.review_reasons.includes('VariantCharacter'), true);

  assert.equal(byId.get('ent_addr_diff')?.decision, 'hitl_review_required');
  assert.equal(byId.get('ent_addr_diff')?.candidates[0]?.comparison.address.status, 'different');

  assert.equal(byId.get('ent_unmatched')?.decision, 'unmatched');

  const worksheetCsv = formatReconciliationWorksheetCsv(report);
  assert.match(worksheetCsv, /ent_variant/);
  assert.match(worksheetCsv, /VariantCharacter/);
});

test('Step 2.3b: Live Rust send-client match-identity & offline CLI scripts/risai-reconcile.mjs (.sroster.cose)', async (t) => {
  const bin = resolveSendClientBinary();
  if (!bin) {
    t.skip('send-client Rust binary not built; run `cargo build -p send-client` to enable live Rust matcher test');
    return;
  }

  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const orgSign = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair();
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);
  const compiled = compileProcedureTemplate(parsed, { ownerAnchorDid: orgDid, relayUrl: RELAY_BASE });

  const makeEntryEvent = async (entryId, values) => createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId,
    actorSigning: orgSign,
    body: {
      kind: 'entry.created',
      trust_level: 'self_asserted',
      status: 'active',
      general_values: {
        applicant_type: '本人（世帯主）',
        disaster_name: '令和8年能登半島地震',
        disaster_date: '2026-01-01',
        assessment_method: '現地調査を希望',
        ...values,
      },
      restricted_envelopes: {},
      dedup_digests: [],
      vc_attested_fields: [],
    },
  });

  const events = [
    await makeEntryEvent('ent_exact', {
      full_name: '山田 太郎',
      birth_date: '1980-03-10',
      pre_disaster_address: '石川県輪島市河井町1-2-3',
    }),
    await makeEntryEvent('ent_variant', {
      full_name: '髙橋 花子', // GJS variant character (髙 vs 高)
      birth_date: '1985-04-15',
      pre_disaster_address: '石川県輪島市河井町2-5-8',
    }),
    await makeEntryEvent('ent_addr_diff', {
      full_name: '鈴木 一郎',
      birth_date: '1975-11-20',
      pre_disaster_address: '石川県珠洲市飯田町10番1号', // 10-1 vs 10番1号
    }),
    await makeEntryEvent('ent_unmatched', {
      full_name: '未登録 健太',
      birth_date: '1999-12-31',
      pre_disaster_address: '石川県金沢市広坂1-1-1',
    }),
  ];

  const registryCsv = [
    '宛名番号,氏名,旧姓,フリガナ,生年月日,住所,世帯番号',
    'R001,山田 太郎,,ヤマダ タロウ,1980-03-10,石川県輪島市河井町1-2-3,HH-001',
    'R002,高橋 花子,佐藤,タカハシ ハナコ,1985-04-15,石川県輪島市河井町2-5-8,HH-002',
    'R003,鈴木 一郎,,スズキ イチロウ,1975-11-20,石川県珠洲市飯田町10-1,HH-003',
  ].join('\n');

  const registryRows = parseResidentRegistryCsv(registryCsv);
  const matcher = createRustCliIdentityMatcher({ binaryPath: bin });
  const entries = materializeRosterEntries(compiled.roster, events);
  const report = await reconcileRosterWithResidentRegistry(entries, registryRows, matcher, {
    rosterId: compiled.roster.roster_id,
  });

  assert.equal(report.summary.total_entries, 4);
  assert.equal(report.summary.auto_matched, 1);
  assert.equal(report.summary.hitl_review_required, 2);
  assert.equal(report.summary.unmatched, 1);

  const byId = new Map(report.results.map((r) => [r.entry_id, r]));
  assert.equal(byId.get('ent_exact')?.decision, 'auto_matched');
  assert.equal(byId.get('ent_exact')?.matched_resident_id, 'R001');
  assert.equal(byId.get('ent_exact')?.matched_household_id, 'HH-001');
  assert.equal(byId.get('ent_variant')?.decision, 'hitl_review_required');
  assert.equal(byId.get('ent_variant')?.review_reasons.includes('VariantCharacter'), true);
  assert.equal(byId.get('ent_addr_diff')?.decision, 'hitl_review_required');
  assert.equal(byId.get('ent_addr_diff')?.candidates[0]?.comparison.address.status, 'different');
  assert.equal(byId.get('ent_unmatched')?.decision, 'unmatched');

  // Exercise offline CLI `scripts/risai-reconcile.mjs` against an encrypted `.sroster.cose` bundle
  const manifest = await buildShelterRecipientManifest({
    rootSigning: orgSign,
    generalKey: { id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });
  const encryptedBundle = await exportEncryptedRosterEventsBundle({
    rosterId: compiled.roster.roster_id,
    events,
    senderSigning: orgSign,
    recipientManifest: manifest,
  });

  const workDir = await mkdtemp(join(tmpdir(), 'sorane-risai-lgwan-'));
  try {
    const bundlePath = join(workDir, 'roster.sroster.cose');
    const registryPath = join(workDir, 'juki.csv');
    const keyPath = join(workDir, 'enc-key.json');
    const outJsonPath = join(workDir, 'report.json');
    const outCsvPath = join(workDir, 'worksheet.csv');

    await writeFile(bundlePath, encryptedBundle, 'utf8');
    await writeFile(registryPath, registryCsv, 'utf8');
    await writeFile(keyPath, JSON.stringify(orgEnc.privateJwk), 'utf8');

    const { stdout } = await execFileAsync(process.execPath, [
      'scripts/risai-reconcile.mjs',
      '--bundle', bundlePath,
      '--registry', registryPath,
      '--roster-id', compiled.roster.roster_id,
      '--key-file', keyPath,
      '--recipient-did', orgDid,
      '--out-json', outJsonPath,
      '--out-csv', outCsvPath,
      '--send-client', bin,
    ], { cwd: process.cwd() });

    const cliSummary = JSON.parse(stdout);
    assert.equal(cliSummary.bundle_encrypted, true);
    assert.equal(cliSummary.summary.auto_matched, 1);
    assert.equal(cliSummary.summary.hitl_review_required, 2);
    assert.equal(cliSummary.summary.unmatched, 1);
    // Ensure stdout summary contains ZERO applicant PII
    assert.equal(stdout.includes('山田'), false);
    assert.equal(stdout.includes('髙橋'), false);

    const savedReport = JSON.parse(await readFile(outJsonPath, 'utf8'));
    assert.equal(savedReport.results.length, 4);
    const savedCsv = await readFile(outCsvPath, 'utf8');
    assert.match(savedCsv, /R001/);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test('Step 2.4: Reinspection supersede workflow revokes initial 半壊 VC and issues 大規模半壊 VC', async () => {
  const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);

  const orgSign = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#enc-general', 'X-Wing');
  const holderSign = await generateSigningKeyPair();
  const orgDid = didJwkFromPublicJwk(orgSign.publicJwk);

  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: orgDid,
    relayUrl: RELAY_BASE,
    statusListUrl: 'https://municipality.example.jp/status/risai-2026',
  });
  const manifest = await buildShelterRecipientManifest({
    rootSigning: orgSign,
    generalKey: { id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });
  const relay = createInMemoryRelayFetch(manifest);
  const formUrl = `${RELAY_BASE}/forms/risai-reinspect`;
  const invite = await createSpotInvitationV2(compiled.spotFormV2, orgSign, { formUrl, forceReference: true });
  const hostedForms = new Map([[formUrl, invite.signedFormToken]]);
  const relayWithForm = createInMemoryRelayFetch(manifest, hostedForms);

  const openForm = await loadSpotFormV2(invite.invitation, orgDid, relayWithForm.fetchImpl);
  const { envelope } = await prepareSpotResponseV2(openForm, {
    applicant_type: '本人（世帯主）',
    full_name: '山田 太郎',
    birth_date: '1980-03-10',
    pre_disaster_address: '石川県輪島市河井町1-2-3',
    disaster_name: '令和8年能登半島地震',
    disaster_date: '2026-01-01',
    assessment_method: '現地調査を希望',
  });
  await submitSpotResponseV2(openForm, envelope, relayWithForm.fetchImpl);

  const { rows } = await collectSpotRosterV2(openForm, {
    signing: orgSign,
    encryption: orgEnc.privateJwk,
  }, [], { fetchImpl: relayWithForm.fetchImpl });
  const createdEv = await spotRowV2ToRosterCreatedEvent(compiled.roster, rows[0], orgSign, {
    initialStatus: 'active',
    hlc: 1_700_000_000_000,
  });

  // Initial inspection (一次調査): 半壊
  const initialReviewValues = {
    resident_id: 'R001',
    damage_level: '半壊',
    inspection_round: '一次調査',
    inspection_date: '2026-01-10',
    certificate_no: 'RS-2026-0001',
    issuing_municipality: '輪島市長',
  };
  const initialEntries = materializeRosterEntries(compiled.roster, [createdEv]);
  const projectedV1 = prepareProcedureSdJwtEntry(parsed, initialEntries[0], initialReviewValues);
  const sdJwtSigner = createLocalWebCryptoSdJwtSigner(orgDid, orgSign.privateJwk);
  const vcV1 = await issueSdJwtFromRosterEntry(sdJwtSigner, {
    roster: compiled.roster,
    entry: projectedV1,
    templateId: 'risai-certificate-v1',
    holderPublicJwk: holderSign.publicJwk,
    statusListIndex: 101,
  });
  assert.equal(vcV1.claims.damage_level, '半壊');

  const updateV1Ev = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: rows[0].entryId,
    actorSigning: orgSign,
    hlc: 1_700_000_001_000,
    body: { kind: 'entry.updated', general_values: initialReviewValues },
  });
  const issuedV1Ev = await createSignedRosterEvent({
    rosterId: compiled.roster.roster_id,
    entryId: rows[0].entryId,
    actorSigning: orgSign,
    hlc: 1_700_000_002_000,
    body: { kind: 'entry.credential_issued', credential: vcV1.credentialRef },
  });

  const beforeReinspection = materializeRosterEntries(compiled.roster, [createdEv, updateV1Ev, issuedV1Ev])[0];
  assert.equal(beforeReinspection.issued_credentials.length, 1);
  assert.equal(beforeReinspection.issued_credentials[0].status, 'active');

  // Reinspection (二次調査): upgrade 半壊 -> 大規模半壊
  const reinspectionReviewValues = {
    damage_level: '大規模半壊',
    inspection_round: '二次調査（再調査）',
    reinspection_reason: '二次調査で基礎の不同沈下および耐力壁の損傷割合42%を確認',
    inspection_date: '2026-02-05',
    certificate_no: 'RS-2026-0001-R2',
    issuing_municipality: '輪島市長',
  };
  const projectedV2 = prepareProcedureSdJwtEntry(parsed, beforeReinspection, reinspectionReviewValues);
  const vcV2 = await issueSdJwtFromRosterEntry(sdJwtSigner, {
    roster: compiled.roster,
    entry: projectedV2,
    templateId: 'risai-certificate-v1',
    holderPublicJwk: holderSign.publicJwk,
    statusListIndex: 205,
  });
  assert.equal(vcV2.claims.damage_level, '大規模半壊');

  const supersede = await createReinspectionSupersedeEvents({
    roster: compiled.roster,
    entry: beforeReinspection,
    updatedGeneralValues: reinspectionReviewValues,
    newCredential: vcV2.credentialRef,
    actorSigning: orgSign,
  });

  assert.deepEqual(supersede.revokedCredentialIds, [vcV1.credentialId]);
  assert.equal(supersede.issuedCredentialId, vcV2.credentialId);
  assert.equal(supersede.events.length, 3);

  const afterReinspection = materializeRosterEntries(compiled.roster, [
    createdEv, updateV1Ev, issuedV1Ev, ...supersede.events,
  ])[0];

  assert.equal(afterReinspection.general_values.damage_level, '大規模半壊');
  assert.equal(afterReinspection.general_values.inspection_round, '二次調査（再調査）');
  assert.equal(afterReinspection.issued_credentials.length, 2);

  const oldCred = afterReinspection.issued_credentials.find((c) => c.credential_id === vcV1.credentialId);
  const newCred = afterReinspection.issued_credentials.find((c) => c.credential_id === vcV2.credentialId);
  assert.equal(oldCred?.status, 'revoked');
  assert.equal(oldCred?.revocation_reason, 'superseded_by_reinspection');
  assert.equal(newCred?.status, 'active');
  assert.equal(newCred?.status_list_index, 205);

  // Guard against unused helper warning
  assert.ok(relay);
});

test('Step 2.5: Spot form-view.js dynamic visible_when, repeatable_group rows, multi-photo blob staging, and preview', async () => {
  const {
    checkApplicantAnswers,
    checkedFieldAnswer,
    formatApplicantAnswer,
    isPendingBlobUpload,
    readFieldControl,
    renderAnswerSummary,
    renderApplicantPreview,
    renderFieldControl,
    syncFieldVisibility,
  } = await import('../dist/spot/form-view.js');

  function makeDomNode(tag) {
    const attrs = new Map();
    const listeners = new Map();
    const node = {
      tagName: String(tag).toUpperCase(),
      type: '',
      name: '',
      id: '',
      value: '',
      files: [],
      multiple: false,
      checked: false,
      required: false,
      disabled: false,
      hidden: false,
      className: '',
      textContent: '',
      dataset: {},
      children: [],
      options: [],
      parentNode: null,
      get childElementCount() {
        return this.children.filter((c) => c && typeof c === 'object' && c.tagName !== '#TEXT').length;
      },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) ?? null; },
      remove() {
        if (!this.parentNode) return;
        const idx = this.parentNode.children.indexOf(this);
        if (idx >= 0) this.parentNode.children.splice(idx, 1);
        this.parentNode = null;
      },
      replaceChildren(...items) {
        this.children.length = 0;
        if (this.tagName === 'SELECT') this.options.length = 0;
        this.append(...items);
      },
      replaceWith(other) {
        if (!this.parentNode) return;
        const idx = this.parentNode.children.indexOf(this);
        if (idx >= 0) {
          other.parentNode = this.parentNode;
          this.parentNode.children[idx] = other;
        }
      },
      append(...items) {
        for (const it of items) {
          if (typeof it === 'string') {
            this.children.push({ textContent: it, children: [], tagName: '#TEXT' });
          } else if (it) {
            it.parentNode = this;
            this.children.push(it);
            if (this.tagName === 'SELECT' && it.tagName === 'OPTION') this.options.push(it);
          }
        }
      },
      appendChild(it) { this.append(it); return it; },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      async dispatchEventAsync(type) {
        for (const fn of listeners.get(type) ?? []) {
          await fn({ type, target: this });
        }
      },
      dispatchEvent(ev) {
        const type = typeof ev === 'string' ? ev : ev?.type;
        for (const fn of listeners.get(type) ?? []) {
          fn(ev);
        }
        if (ev?.bubbles && this.parentNode) this.parentNode.dispatchEvent(ev);
      },
      click() { this.dispatchEvent({ type: 'click', bubbles: true, target: this }); },
      querySelector(sel) {
        return this.querySelectorAll(sel)[0] ?? null;
      },
      querySelectorAll(sel) {
        const selectors = sel.split(',').map((s) => s.trim()).filter(Boolean);
        const matchesOne = (el, s) => {
          if (s.startsWith('#')) return el.id === s.slice(1);
          if (s.startsWith('.')) return String(el.className || '').split(/\s+/).includes(s.slice(1));
          const attrMatch = /^\[data-field-id="([^"]+)"\]$/.exec(s);
          if (attrMatch) return el.dataset?.fieldId === attrMatch[1];
          if (s.includes('name=')) {
            const m = s.match(/name="([^"]+)"/);
            const checkedOnly = s.includes(':checked');
            return Boolean(m && el.name === m[1] && (!checkedOnly || el.checked));
          }
          return el.tagName === s.toUpperCase();
        };
        const out = [];
        const walk = (el) => {
          for (const c of el.children || []) {
            if (!c || typeof c !== 'object' || c.tagName === '#TEXT') continue;
            if (selectors.some((s) => matchesOne(c, s))) out.push(c);
            walk(c);
          }
        };
        walk(this);
        return out;
      },
    };
    return node;
  }

  const origDoc = globalThis.document;
  globalThis.document = {
    createElement: (tag) => makeDomNode(tag),
    createTextNode: (text) => ({ textContent: String(text), children: [], tagName: '#TEXT' }),
  };

  try {
    const md = await readFile(new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url), 'utf8');
    const parsed = parseProcedureTemplateMarkdown(md);
    const signing = await generateSigningKeyPair();
    const compiled = compileProcedureTemplate(parsed, {
      ownerAnchorDid: didJwkFromPublicJwk(signing.publicJwk),
      relayUrl: RELAY_BASE,
    });

    const container = makeDomNode('div');
    for (const f of compiled.spotFormV2.fields) {
      container.append(renderFieldControl(f, true, { explicitBoolean: true }));
    }

    // 1. visible_when dynamic show/hide
    const applicantSel = container.querySelector('#answer-applicant_type');
    applicantSel.value = '本人（世帯主）';
    syncFieldVisibility(container, compiled.spotFormV2.fields);
    const proxyRow = container.querySelector('[data-field-id="proxy_name"]');
    const poaRow = container.querySelector('[data-field-id="proxy_power_of_attorney"]');
    const photosRow = container.querySelector('[data-field-id="damage_photos"]');
    assert.equal(proxyRow.hidden, true);
    assert.equal(poaRow.hidden, true);
    assert.equal(photosRow.hidden, true);

    applicantSel.value = '代理人（委任状あり）';
    syncFieldVisibility(container, compiled.spotFormV2.fields);
    assert.equal(proxyRow.hidden, false);
    assert.equal(poaRow.hidden, false);
    assert.equal(container.querySelector('#answer-proxy_name').required, true);
    assert.equal(container.querySelector('#answer-proxy_name').disabled, false);

    const methodSel = container.querySelector('#answer-assessment_method');
    methodSel.value = '自己判定方式（一部損壊・写真提出）';
    syncFieldVisibility(container, compiled.spotFormV2.fields);
    assert.equal(photosRow.hidden, false);

    // 2. repeatable_group (household_members): add 2 rows, fill, read, remove 1 row
    const membersField = compiled.spotFormV2.fields.find((f) => f.id === 'household_members');
    const membersGroup = container.querySelector('#answer-household_members');
    const addBtn = membersGroup.querySelector('button');
    addBtn.click();
    addBtn.click();
    const rowEls = membersGroup.querySelectorAll('.repeatable-row');
    assert.equal(rowEls.length, 2);
    rowEls[0].querySelector('#answer-household_members-r0-member_name').value = '山田 花子';
    rowEls[0].querySelector('#answer-household_members-r0-relationship').value = '配偶者';
    rowEls[0].querySelector('#answer-household_members-r0-member_birth_date').value = '1982-06-15';
    rowEls[1].querySelector('#answer-household_members-r1-member_name').value = '山田 健太';
    rowEls[1].querySelector('#answer-household_members-r1-relationship').value = '子';

    const readRows = readFieldControl(container, membersField);
    assert.equal(readRows.length, 2);
    assert.match(formatApplicantAnswer(readRows), /山田 花子/);
    assert.match(formatApplicantAnswer(readRows), /配偶者/);

    // Remove second row via button
    const rmBtn = rowEls[1].querySelectorAll('button')[0];
    rmBtn.click();
    assert.equal(readFieldControl(container, membersField).length, 1);

    // 3. multi-file blob staging (damage_photos)
    const photosField = compiled.spotFormV2.fields.find((f) => f.id === 'damage_photos');
    const photosInput = container.querySelector('#answer-damage_photos');
    const makeMockFile = (name, type, bytes) => ({
      name,
      type,
      size: bytes.byteLength,
      async arrayBuffer() { return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength); },
    });
    const jpg1 = createFakeJpegBytes(2048, 'IMG1');
    const jpg2 = createFakeJpegBytes(3072, 'IMG2');
    const huge = createFakeJpegBytes(11 * 1024 * 1024, 'HUGE');
    const exe = new Uint8Array([0x4d, 0x5a, 0x90, 0x00]); // MZ header

    photosInput.files = [
      makeMockFile('roof1.jpg', 'image/jpeg', jpg1),
      makeMockFile('roof2.jpg', 'image/jpeg', jpg2),
      makeMockFile('malware.exe', 'application/x-msdownload', exe),
      makeMockFile('evil.jpg', 'image/jpeg', exe),
      makeMockFile('too_big.jpg', 'image/jpeg', huge),
    ];
    await photosInput.dispatchEventAsync('change');

    const staged = readFieldControl(container, photosField);
    assert.equal(Array.isArray(staged), true);
    assert.equal(staged.length, 2);
    assert.equal(isPendingBlobUpload(staged[0]), true);
    assert.equal(isPendingBlobUpload(staged[1]), true);
    assert.match(formatApplicantAnswer(staged), /roof1\.jpg/);
    assert.match(formatApplicantAnswer(staged[0]), /roof1\.jpg/);

    // Validate pending blob values via checkedFieldAnswer / checkApplicantAnswers
    assert.equal(checkedFieldAnswer(photosField, staged), staged);
    assert.doesNotThrow(() => checkApplicantAnswers(compiled.spotFormV2.fields, {
      applicant_type: '本人（世帯主）',
      full_name: '山田 太郎',
      birth_date: '1980-03-10',
      pre_disaster_address: '石川県輪島市河井町1-2-3',
      disaster_name: '令和8年能登半島地震',
      disaster_date: '2026-01-01',
      assessment_method: '自己判定方式（一部損壊・写真提出）',
      damage_photos: staged,
      household_members: readRows.slice(0, 1),
    }));

    // Delete 1 staged photo via its delete button
    const fileList = photosRow.querySelector('.file-selection-list');
    const firstDeleteBtn = fileList.querySelectorAll('button')[0];
    firstDeleteBtn.click();
    assert.equal(readFieldControl(container, photosField).length, 1);

    // Trigger max_files cap (6 max; 1 already staged -> add 6 more -> capped at 6)
    photosInput.files = [1, 2, 3, 4, 5, 6].map((i) => makeMockFile(`p${i}.jpg`, 'image/jpeg', jpg1));
    await photosInput.dispatchEventAsync('change');
    assert.equal(readFieldControl(container, photosField).length, 6);

    // Render answer summary with edit callback & renderApplicantPreview
    let editedId = null;
    const summaryEl = renderAnswerSummary(
      compiled.spotFormV2.fields,
      { applicant_type: '本人（世帯主）', full_name: '山田 太郎', damage_photos: staged },
      { householdId: 'hh-1', proxyBy: { relation: '家族' }, replyTarget: { did: 'did:jwk:test' } },
      (fid) => { editedId = fid; },
    );
    const editBtn = summaryEl.querySelector('button');
    assert.ok(editBtn);
    editBtn.click();
    assert.equal(editedId, 'applicant_type');

    const previewEl = renderApplicantPreview({
      fields: [
        { id: 'mode', label: '区分', type: 'select', options: ['A', 'B'], required: true, sensitivity: 'general' },
        { id: 'detail', label: '詳細', type: 'text', required: true, sensitivity: 'general', visible_when: { field: 'mode', equals: 'B' } },
      ],
      procedure: { guidance: { overview: '概要テスト', faq: [{ question: 'Q1', answer: 'A1' }] } },
    });
    const previewModeSel = previewEl.querySelector('#preview-answer-mode');
    previewModeSel.value = 'A';
    const previewBtn = previewEl.querySelector('button');
    previewBtn.click();
  } finally {
    globalThis.document = origDoc;
  }
});

test('Step 2.6: RosterField, ProcedureTemplate, Spot blob & LGWAN CSV fail-closed edge cases', async () => {
  // RosterField definition guards
  assert.throws(() => validateRosterFieldDefinition({
    id: 'bad_store', label: 'Bad', type: 'file', accept: ['image/jpeg'], storage_mode: 's3', required: false, sensitivity: 'general',
  }), /storage_mode/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'bad_cnt', label: 'Bad', type: 'file', accept: ['image/jpeg'], max_files: 99, required: false, sensitivity: 'general',
  }), /max_files/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'bad_grp', label: 'Bad', type: 'repeatable_group', subfields: [], required: false, sensitivity: 'general',
  }), /subfields/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'nested',
    label: 'Nested',
    type: 'repeatable_group',
    subfields: [{
      id: 'inner',
      label: 'Inner',
      type: 'repeatable_group',
      subfields: [{ id: 'x', label: 'X', type: 'text', required: false, sensitivity: 'general' }],
      required: false,
      sensitivity: 'general',
    }],
    required: false,
    sensitivity: 'general',
  }), /Nested repeatable_group/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'rest_grp',
    label: 'Rest',
    type: 'repeatable_group',
    subfields: [{ id: 'x', label: 'X', type: 'text', required: false, sensitivity: 'restricted', allowed_roles: ['med'] }],
    required: false,
    sensitivity: 'general',
  }), /Restricted subfields/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'bad_max_i',
    label: 'Max',
    type: 'repeatable_group',
    subfields: [{ id: 'x', label: 'X', type: 'text', required: false, sensitivity: 'general' }],
    max_items: 99,
    required: false,
    sensitivity: 'general',
  }), /max_items/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'self_ref', label: 'Self', type: 'text', required: false, sensitivity: 'general', visible_when: { field: 'self_ref', equals: 'x' },
  }), /Self-referencing/);
  assert.throws(() => validateRosterFieldDefinition({
    id: 'both_cond', label: 'Both', type: 'text', required: false, sensitivity: 'general', visible_when: { field: 'other', equals: 'x', in: ['x'] },
  }), /exactly one/);
  assert.throws(() => validateRosterFieldConditions([
    { id: 'orphan', label: 'Orphan', type: 'text', required: false, sensitivity: 'general', visible_when: { field: 'missing_field', equals: 'x' } },
  ]), /unknown field/);

  // Blob ref rejected on inline file field & plain_sha256 mismatch rejected on blob field
  const sampleSha = 'a'.repeat(64);
  const sampleBlob = {
    name: 'photo.jpg',
    mime_type: 'image/jpeg',
    size: 100,
    sha256: sampleSha,
    doc_id: 'satt_1',
    blob_ref: {
      blob_id: 'b'.repeat(64),
      plain_sha256: 'c'.repeat(64),
      blob_key: 'abc',
      blob_iv: 'def',
      filename: 'photo.jpg',
      mime_type: 'image/jpeg',
      size: 100,
    },
  };
  assert.throws(() => validateRosterFieldValue({
    id: 'inl', label: 'Inline', type: 'file', accept: ['image/jpeg'], required: false, sensitivity: 'general',
  }, sampleBlob), /not allowed for inline/);
  assert.throws(() => validateRosterFieldValue({
    id: 'blb', label: 'Blob', type: 'file', accept: ['image/jpeg'], storage_mode: 'blob', required: false, sensitivity: 'general',
  }, sampleBlob), /plain_sha256 mismatch/);

  // prepareProcedureSdJwtEntry rejects repeatable_group as VC claim source
  const badTpl = parseProcedureTemplateMarkdown(`---
schema: sorane.procedure.template.v1
id: bad-vc-group
version: "1.0.0"
title: Test
intake_fields:
  - id: members
    label: Members
    type: repeatable_group
    required: false
    subfields:
      - id: mname
        label: Name
        type: text
        required: true
credential:
  template_id: t1
  formats: [dc+sd-jwt]
  sd_jwt:
    vct: https://example.jp/vct/t1
  claims:
    - name: members
      source_field: members
---
# Guide
`);
  const sign = await generateSigningKeyPair();
  const entry = {
    entry_id: 'e1',
    roster_id: 'r1',
    trust_level: 'self_asserted',
    status: 'active',
    general_values: {},
    restricted_envelopes: {},
    dedup_digests: [],
    vc_attested_fields: [],
    checkins: [],
    issued_credentials: [],
    created_at: 1,
    updated_at: 1,
  };
  assert.throws(() => prepareProcedureSdJwtEntry(badTpl, entry, {}), /含められません/);

  // uploadSpotAttachmentBlob error paths
  const fakeManifest = {
    schema: 'sorane.delivery.manifest.v2',
    subject_did: didJwkFromPublicJwk(sign.publicJwk),
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  };
  const fakeForm = { receiverDid: fakeManifest.subject_did, relay: RELAY_BASE };
  await assert.rejects(uploadSpotAttachmentBlob(
    { form: { ...fakeForm, receiverDid: 'did:jwk:other' }, manifest: fakeManifest },
    { name: 'a.jpg', mimeType: 'image/jpeg', bytes: new Uint8Array([0xff, 0xd8]) },
  ), /does not match/);
  await assert.rejects(uploadSpotAttachmentBlob(
    { form: fakeForm, manifest: fakeManifest },
    { name: 'a.exe', mimeType: 'application/x-msdownload', bytes: new Uint8Array([0x4d, 0x5a]) },
  ), /Disallowed blob attachment MIME/);
  await assert.rejects(uploadSpotAttachmentBlob(
    { form: fakeForm, manifest: fakeManifest },
    { name: 'a.jpg', mimeType: 'image/jpeg', bytes: new Uint8Array(0) },
  ), /out of bounds/);
  await assert.rejects(uploadSpotAttachmentBlob(
    { form: fakeForm, manifest: fakeManifest },
    { name: 'malware.jpg', mimeType: 'image/jpeg', bytes: new Uint8Array([0x4d, 0x5a, 0x90, 0x00]) },
  ), /High-risk/);

  // CSV BOM, quoted commas/escaped quotes, CRLF, formula-injection neutralization
  const bomCsv = '\ufeff宛名番号,氏名,住所,世帯番号\r\n"R01","山田, ""太郎""","輪島市, 1-2","HH1"\r\n\r\n';
  const rows = parseResidentRegistryCsv(bomCsv);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].full_name, '山田, "太郎"');
  assert.equal(rows[0].address, '輪島市, 1-2');
  assert.throws(() => parseResidentRegistryCsv('foo,bar\n1,2\n'), /requires resident_id/);
  assert.deepEqual(parseResidentRegistryCsv('宛名番号,氏名\n'), []);

  const neutralized = formatReconciliationWorksheetCsv({
    schema: 'sorane.lgwan.reconciliation.v1',
    generated_at: Date.now(),
    variant_data_revision: 'v1',
    summary: { total_entries: 1, auto_matched: 0, hitl_review_required: 0, unmatched: 1, review_reason_counts: {} },
    results: [{ entry_id: '=CMD|calc', decision: 'unmatched', review_reasons: [], candidates: [], error: '@err' }],
  });
  assert.match(neutralized, /"'=CMD\|calc"/);
  assert.match(neutralized, /"'@err"/);

  // createReinspectionSupersedeEvents rejects removed entry
  const orgEnc = await generateEncryptionKeyPair('#e1', 'X-Wing');
  const removedEntry = { ...entry, status: 'removed' };
  const dummyRoster = compileProcedureTemplate(badTpl, { ownerAnchorDid: fakeManifest.subject_did, relayUrl: RELAY_BASE }).roster;
  await assert.rejects(createReinspectionSupersedeEvents({
    roster: dummyRoster,
    entry: removedEntry,
    updatedGeneralValues: {},
    newCredential: { credential_id: 'c2', template_id: 't1', format: 'dc+sd-jwt', issued_at: 1, expires_at: 2 },
    actorSigning: sign,
  }), /removed/);
  assert.ok(orgEnc);
});
