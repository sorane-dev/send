// SPDX-License-Identifier: MIT OR Apache-2.0
// Cross-language byte-for-byte parity test between TypeScript (`protocol/application-payload.ts`)
// and Rust (`crates/send-crypto/src/application_payload.rs`) for CDDL compilation and dCBOR pins.

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  APPLICATION_PAYLOAD_SCHEMA,
  applicationPayloadFromSpotFormV2,
  compileSpotFormToCddl,
} from '../protocol/application-payload.js';
import { base64UrlEncodeBytes } from '../protocol/base64url.js';
import { verifySpotRowApplicationPayload } from '../protocol/spot-intake.js';

export const INTEROP_FORM = {
  id: 'spot-interop-1',
  rosterId: 'roster_interop_01',
  receiverDid: 'did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEiLCJ5IjoiQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkIifQ',
  procedure: {
    id: 'interop-sample-v1',
    version: '1.0.0',
  },
  fields: [
    { id: 'full_name', type: 'text', required: true, sensitivity: 'general' },
    { id: 'birth_date', type: 'date', required: true, sensitivity: 'general' },
    { id: 'child_count', type: 'number', required: true, sensitivity: 'general' },
    { id: 'has_consent', type: 'boolean', required: true, sensitivity: 'general' },
    { id: 'bank_kind', type: 'select', required: true, options: ['domestic', 'yucho'], sensitivity: 'general' },
    { id: 'tags', type: 'multiselect', required: false, options: ['urgent', 'mail'], sensitivity: 'general' },
    { id: 'my_number_secret', type: 'text', required: false, sensitivity: 'restricted', allowed_roles: ['my_number_officer'] },
  ],
};

export const INTEROP_ANSWERS = {
  full_name: 'Sorane Taro',
  birth_date: '1990-04-01',
  child_count: 2,
  has_consent: true,
  bank_kind: 'domestic',
  tags: ['mail'],
  individual_number: '123456789012',
  my_number_secret: 'should-never-enter-public-fields',
};

const INTEROP_ENTRY_ID = 'ent_interop_01';
const INTEROP_SUBMITTED_AT = 1_780_000_000;

test('mobile Rust <-> TS CDDL and dCBOR pin byte-for-byte parity', async () => {
  const compiled = await compileSpotFormToCddl(INTEROP_FORM);
  const built = await applicationPayloadFromSpotFormV2(INTEROP_FORM, INTEROP_ANSWERS, {
    submittedAt: INTEROP_SUBMITTED_AT,
    submissionId: INTEROP_ENTRY_ID,
    organizerDid: INTEROP_FORM.receiverDid,
  });

  // Shared cross-language parity vector (also asserted verbatim in crates/send-crypto/src/application_payload.rs).
  assert.equal(compiled.cddlSha256Hex, 'ecaba74ac0b1b2dbfffc197c67659f0aca238057e158eb6e6d32427fb4378499');
  assert.equal(built.payloadSha256Hex, 'b6cc175ab7f64de0d4616e11b1eec297298eee777672c4dd74314d7d15899edf');

  // Verify My Number and restricted fields never enter public dCBOR fields.
  assert.equal('individual_number' in built.payload.fields, false);
  assert.equal('my_number_secret' in built.payload.fields, false);
  assert.equal(Object.keys(built.payload.fields).length, 6);

  // Verify TS verifySpotRowApplicationPayload accepts the generated pin.
  const pin = {
    schema: APPLICATION_PAYLOAD_SCHEMA,
    schema_uri: compiled.schemaUri,
    schema_version: compiled.schemaVersion,
    cddl_sha256: compiled.cddlSha256Hex,
    payload_sha256: built.payloadSha256Hex,
    cbor_b64u: base64UrlEncodeBytes(built.cborBytes),
  };
  const verified = await verifySpotRowApplicationPayload(INTEROP_FORM, {
    envelopeId: 'env_interop',
    entryId: INTEROP_ENTRY_ID,
    generalValues: {},
    restrictedEnvelopes: {},
    trustLevel: 'self_asserted',
    vcAttestedFields: [],
    submittedAt: INTEROP_SUBMITTED_AT,
    applicationPayload: pin,
  });
  assert.equal(verified.compiledCddl.cddlSha256Hex, compiled.cddlSha256Hex);
  assert.equal(verified.payload.procedure_id, 'interop-sample-v1');
});
