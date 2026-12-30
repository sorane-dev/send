// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import {
  didJwkFromPublicJwk,
  generateSigningKeyPair,
} from '../protocol/delivery-envelope.js';
import {
  createSignedGitHubOwnershipAttestation,
  GITHUB_OWNERSHIP_SCHEMA,
  GITHUB_OWNERSHIP_VCT,
  isValidGitHubLogin,
  toGitHubOwnershipAttachment,
  verifyGitHubOwnershipAttestation,
} from '../protocol/github-ownership.js';
import { parseProcedureTemplateMarkdown } from '../protocol/procedure-template.js';
import { validateRosterFieldValue } from '../protocol/roster.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';
import { handleGitHubAppOAuthRequest } from '../worker/github-oauth.js';

const VALID_VERIFIER = 'a'.repeat(43);
const VALID_NONCE = '0123456789abcdef0123456789abcdef';

test('github ownership attestation signs, verifies, converts to attachment, and fails closed', async () => {
  const issuer = await generateSigningKeyPair();
  const other = await generateSigningKeyPair();
  const audience = await generateSigningKeyPair();
  const issuerDid = didJwkFromPublicJwk(issuer.publicJwk);
  const otherDid = didJwkFromPublicJwk(other.publicJwk);
  const audienceDid = didJwkFromPublicJwk(audience.publicJwk);
  const nowSec = Math.floor(Date.now() / 1000);

  assert.equal(isValidGitHubLogin('octocat'), true);
  assert.equal(isValidGitHubLogin('sorane-dev'), true);
  assert.equal(isValidGitHubLogin('-bad'), false);
  assert.equal(isValidGitHubLogin('bad user'), false);

  const issued = await createSignedGitHubOwnershipAttestation({
    github_login: 'SoraneDev',
    github_user_id: 424242,
    audience_did: audienceDid,
    nonce: VALID_NONCE,
    nowSec,
    ttlSec: 1800,
  }, issuer);
  assert.equal(issued.attestation.schema, GITHUB_OWNERSHIP_SCHEMA);
  assert.equal(issued.attestation.alias_key, 'github:soranedev');
  assert.equal(issued.attestation.trust_level, 'idp_verified');

  const verified = await verifyGitHubOwnershipAttestation(issued.token, issuerDid, {
    expectedAudienceDid: audienceDid,
    expectedNonce: VALID_NONCE,
    expectedLogin: 'soranedev',
    nowSec,
  });
  assert.equal(verified.attestation.github_login, 'SoraneDev');
  assert.equal(verified.sha256, issued.sha256);

  // Fail-closed checks
  await assert.rejects(() => verifyGitHubOwnershipAttestation(issued.token, otherDid, { nowSec }));
  await assert.rejects(() => verifyGitHubOwnershipAttestation(issued.token, issuerDid, { expectedAudienceDid: otherDid, nowSec }), /audience_did/);
  await assert.rejects(() => verifyGitHubOwnershipAttestation(issued.token, issuerDid, { expectedNonce: 'ffffffffffffffffffffffffffffffff', nowSec }), /nonce/);
  await assert.rejects(() => verifyGitHubOwnershipAttestation(issued.token, issuerDid, { expectedLogin: 'attacker', nowSec }), /login/);
  await assert.rejects(() => verifyGitHubOwnershipAttestation(issued.token, issuerDid, { nowSec: nowSec + 2000 }), /expired/);

  // Tampered token fails closed
  const tampered = issued.token.slice(0, -4) + (issued.token.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  await assert.rejects(() => verifyGitHubOwnershipAttestation(tampered, issuerDid, { nowSec }));

  // Attachment validates against sorane-contributor-onboarding.procedure.md
  const md = await readFile(new URL('../docs/templates/sorane-contributor-onboarding.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const proofField = parsed.intake_fields.find((f) => f.id === 'github_ownership_proof');
  assert.ok(proofField);
  assert.equal(proofField.accept_credentials?.[0]?.vct, GITHUB_OWNERSHIP_VCT);

  const attachment = await toGitHubOwnershipAttachment(issued.token, verified.attestation);
  const validated = validateRosterFieldValue(proofField, attachment);
  assert.equal(validated.kind, 'credential_presentation');
  assert.equal(validated.disclosed_claims.alias_key, 'github:soranedev');
  assert.equal(validated.disclosed_claims.trust_level, 'idp_verified');
});

test('relay github oauth config & attestation exchange omits access_token and verifies against receipt-issuer', async () => {
  const store = createMemoryDeliveryRelayStore();
  const redirectUri = 'http://127.0.0.1:8787/app/guide/';
  const audience = await generateSigningKeyPair();
  const audienceDid = didJwkFromPublicJwk(audience.publicJwk);

  // Unconfigured config endpoint
  const unconf = await handleGitHubAppOAuthRequest(
    new Request('https://send.sorane.dev/api/delivery/v1/oauth/github/config'),
    '/api/delivery/v1/oauth/github/config',
    undefined,
    {},
  );
  assert.equal(unconf.status, 200);
  assert.deepEqual(await unconf.json(), { configured: false });

  // Configured relay with mocked GitHub upstream
  const mockUpstream = async (input) => {
    const url = String(input);
    if (url === 'https://github.com/login/oauth/access_token') {
      return new Response(JSON.stringify({
        access_token: 'ghu_secret_must_not_leak',
        token_type: 'bearer',
        expires_in: 28800,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url === 'https://api.github.com/user') {
      return new Response(JSON.stringify({
        login: 'octocat-verified',
        id: 583231,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected upstream URL: ${url}`);
  };
  const oauthConfig = {
    clientId: 'Iv1.testclientid',
    clientSecret: 'super-secret-must-not-leak',
    allowedRedirectUris: new Set([redirectUri]),
  };

  // Config exposes only public fields (no client_secret!)
  const cfgRes = await dispatchDeliveryRelay(
    new Request('https://send.sorane.dev/api/delivery/v1/oauth/github/config'),
    store,
    { githubAppOAuth: oauthConfig, fetchImpl: mockUpstream },
  );
  assert.equal(cfgRes.status, 200);
  const cfgBody = await cfgRes.json();
  assert.equal(cfgBody.configured, true);
  assert.equal(cfgBody.client_id, 'Iv1.testclientid');
  assert.deepEqual(cfgBody.allowed_redirect_uris, [redirectUri]);
  assert.equal(Object.hasOwn(cfgBody, 'client_secret'), false);

  // Invalid attestation request rejected BEFORE upstream call
  const badRes = await dispatchDeliveryRelay(
    new Request('https://send.sorane.dev/api/delivery/v1/oauth/github/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        code: 'code123',
        code_verifier: VALID_VERIFIER,
        redirect_uri: redirectUri,
        issue_attestation: true,
        audience_did: 'not-a-did',
        nonce: 'short',
      }),
    }),
    store,
    { githubAppOAuth: oauthConfig, fetchImpl: mockUpstream },
  );
  assert.equal(badRes.status, 400);

  // Exchange with issue_attestation + omit_access_token
  const exRes = await dispatchDeliveryRelay(
    new Request('https://send.sorane.dev/api/delivery/v1/oauth/github/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        code: 'code123',
        code_verifier: VALID_VERIFIER,
        redirect_uri: redirectUri,
        issue_attestation: true,
        omit_access_token: true,
        audience_did: audienceDid,
        nonce: VALID_NONCE,
      }),
    }),
    store,
    { githubAppOAuth: oauthConfig, fetchImpl: mockUpstream },
  );
  assert.equal(exRes.status, 200);
  const exBody = await exRes.json();
  assert.equal(exBody.login, 'octocat-verified');
  assert.equal(exBody.github_user_id, 583231);
  assert.equal(Object.hasOwn(exBody, 'access_token'), false, 'access_token must be omitted');
  assert.equal(Object.hasOwn(exBody, 'refresh_token'), false, 'refresh_token must be omitted');
  assert.ok(exBody.ownership_attestation?.token);

  // Verify signature against GET /api/delivery/v1/receipt-issuer
  const issuerRes = await dispatchDeliveryRelay(
    new Request('https://send.sorane.dev/api/delivery/v1/receipt-issuer'),
    store,
    { githubAppOAuth: oauthConfig },
  );
  assert.equal(issuerRes.status, 200);
  const { issuer } = await issuerRes.json();
  const verified = await verifyGitHubOwnershipAttestation(
    exBody.ownership_attestation.token,
    issuer,
    { expectedAudienceDid: audienceDid, expectedNonce: VALID_NONCE, expectedLogin: 'octocat-verified' },
  );
  assert.equal(verified.attestation.alias_key, 'github:octocat-verified');
  assert.equal(verified.attestation.trust_level, 'idp_verified');
});
