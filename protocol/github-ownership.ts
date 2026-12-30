// SPDX-License-Identifier: MIT OR Apache-2.0
// Stateless GitHub OAuth ownership attestation (`sorane.github.ownership.v1`).
// Minted by the relay's receipt-issuer key after PKCE code exchange so applicants
// can prove ownership of `github:<login>` (`idp_verified`) inside E2EE procedure
// forms without exposing any GitHub OAuth access token to the browser or organizer.

import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import {
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  signCoseSign1,
  verifyCoseSign1,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
} from './delivery-envelope.js';

/** Structurally compatible with `RosterCredentialAttachmentValue` without pulling DOM types into Worker builds. */
export interface GitHubOwnershipAttachmentValue {
  kind: 'credential_presentation';
  format: 'dc+sd-jwt';
  label?: string;
  vct: string;
  disclosed_claims: Record<string, string | number | boolean>;
  presentation_token: string;
  presented_at: number;
  sha256: string;
}

export const GITHUB_OWNERSHIP_SCHEMA = 'sorane.github.ownership.v1';
export const GITHUB_OWNERSHIP_VCT = 'https://send.sorane.dev/vct/github-ownership/v1';
export const GITHUB_OWNERSHIP_TOKEN_PREFIX = 'sorane-gh-att:';
export const GITHUB_OWNERSHIP_DEFAULT_TTL_SEC = 3600;
const GITHUB_OWNERSHIP_MIN_TTL_SEC = 60;
const GITHUB_OWNERSHIP_MAX_TTL_SEC = 86_400;

const GITHUB_LOGIN_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const B64U_RE = /^[A-Za-z0-9_-]+$/;
const TE = new TextEncoder();
const TD = new TextDecoder('utf-8', { fatal: true });

export interface GitHubOwnershipAttestation {
  schema: typeof GITHUB_OWNERSHIP_SCHEMA;
  provider: 'github';
  github_login: string;
  github_user_id?: number;
  alias_key: string;
  trust_level: 'idp_verified';
  issuer_did: string;
  audience_did: string;
  nonce: string;
  verified_at: number;
  expires_at: number;
}

export function isValidGitHubLogin(login: unknown): login is string {
  return typeof login === 'string' && GITHUB_LOGIN_RE.test(login);
}

function sortJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortJson);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) out[key] = sortJson(v);
    }
    return out;
  }
  return value;
}

function validateAttestationPayload(raw: unknown): GitHubOwnershipAttestation {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('GitHub ownership attestation must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schema !== GITHUB_OWNERSHIP_SCHEMA) {
    throw new Error(`Unsupported GitHub ownership schema: ${String(obj.schema)}`);
  }
  if (obj.provider !== 'github' || obj.trust_level !== 'idp_verified') {
    throw new Error('Invalid GitHub ownership provider or trust_level');
  }
  if (!isValidGitHubLogin(obj.github_login)) {
    throw new Error('Invalid GitHub login format');
  }
  const expectedAlias = `github:${obj.github_login.toLowerCase()}`;
  if (obj.alias_key !== expectedAlias) {
    throw new Error('GitHub ownership alias_key does not match github_login');
  }
  let githubUserId: number | undefined;
  if (obj.github_user_id !== undefined) {
    if (typeof obj.github_user_id !== 'number' || !Number.isSafeInteger(obj.github_user_id) || obj.github_user_id <= 0) {
      throw new Error('Invalid github_user_id in ownership attestation');
    }
    githubUserId = obj.github_user_id;
  }
  if (typeof obj.issuer_did !== 'string' || !obj.issuer_did.startsWith('did:jwk:')) {
    throw new Error('Invalid issuer_did in ownership attestation');
  }
  if (typeof obj.audience_did !== 'string' || !obj.audience_did.startsWith('did:jwk:')) {
    throw new Error('Invalid audience_did in ownership attestation');
  }
  if (typeof obj.nonce !== 'string' || !NONCE_RE.test(obj.nonce)) {
    throw new Error('Invalid nonce in ownership attestation');
  }
  if (typeof obj.verified_at !== 'number' || !Number.isSafeInteger(obj.verified_at) || obj.verified_at <= 0
    || typeof obj.expires_at !== 'number' || !Number.isSafeInteger(obj.expires_at) || obj.expires_at <= obj.verified_at) {
    throw new Error('Invalid timestamps in ownership attestation');
  }
  return {
    schema: GITHUB_OWNERSHIP_SCHEMA,
    provider: 'github',
    github_login: obj.github_login,
    ...(githubUserId !== undefined ? { github_user_id: githubUserId } : {}),
    alias_key: expectedAlias,
    trust_level: 'idp_verified',
    issuer_did: obj.issuer_did,
    audience_did: obj.audience_did,
    nonce: obj.nonce,
    verified_at: obj.verified_at,
    expires_at: obj.expires_at,
  };
}

export async function createSignedGitHubOwnershipAttestation(
  input: {
    github_login: string;
    github_user_id?: number;
    audience_did: string;
    nonce: string;
    nowSec?: number;
    ttlSec?: number;
  },
  signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk },
): Promise<{ attestation: GitHubOwnershipAttestation; token: string; sha256: string }> {
  if (!isValidGitHubLogin(input.github_login)) {
    throw new Error('Invalid GitHub login format');
  }
  if (typeof input.audience_did !== 'string' || !input.audience_did.startsWith('did:jwk:')) {
    throw new Error('audience_did must be a did:jwk identifier');
  }
  if (typeof input.nonce !== 'string' || !NONCE_RE.test(input.nonce)) {
    throw new Error('nonce must be 16..128 base64url characters');
  }
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const rawTtl = input.ttlSec ?? GITHUB_OWNERSHIP_DEFAULT_TTL_SEC;
  const ttlSec = Math.min(GITHUB_OWNERSHIP_MAX_TTL_SEC, Math.max(GITHUB_OWNERSHIP_MIN_TTL_SEC, Math.floor(rawTtl)));
  const issuerDid = didJwkFromPublicJwk(signing.publicJwk);
  const attestation = validateAttestationPayload({
    schema: GITHUB_OWNERSHIP_SCHEMA,
    provider: 'github',
    github_login: input.github_login,
    ...(input.github_user_id !== undefined ? { github_user_id: input.github_user_id } : {}),
    alias_key: `github:${input.github_login.toLowerCase()}`,
    trust_level: 'idp_verified',
    issuer_did: issuerDid,
    audience_did: input.audience_did,
    nonce: input.nonce,
    verified_at: nowSec,
    expires_at: nowSec + ttlSec,
  });
  const signed = await signCoseSign1(
    TE.encode(JSON.stringify(sortJson(attestation))),
    signing.privateJwk,
    { kid: `${issuerDid}#root` },
  );
  const token = `${GITHUB_OWNERSHIP_TOKEN_PREFIX}${base64UrlEncode(signed)}`;
  const sha256 = await sha256Hex(TE.encode(token));
  return { attestation, token, sha256 };
}

export async function verifyGitHubOwnershipAttestation(
  token: string,
  expectedIssuerDid: string,
  options: {
    expectedAudienceDid?: string;
    expectedNonce?: string;
    expectedLogin?: string;
    nowSec?: number;
  } = {},
): Promise<{ attestation: GitHubOwnershipAttestation; sha256: string }> {
  if (typeof token !== 'string' || !token.startsWith(GITHUB_OWNERSHIP_TOKEN_PREFIX)) {
    throw new Error('Invalid GitHub ownership attestation token prefix');
  }
  const encoded = token.slice(GITHUB_OWNERSHIP_TOKEN_PREFIX.length);
  if (!encoded || !B64U_RE.test(encoded)) {
    throw new Error('Invalid GitHub ownership attestation encoding');
  }
  const verified = await verifyCoseSign1(
    base64UrlDecode(encoded),
    publicJwkFromDidJwk(expectedIssuerDid),
  );
  if (verified.kid !== `${expectedIssuerDid}#root`) {
    throw new Error('GitHub ownership attestation kid mismatch');
  }
  const attestation = validateAttestationPayload(JSON.parse(TD.decode(verified.payload)));
  if (attestation.issuer_did !== expectedIssuerDid) {
    throw new Error('GitHub ownership attestation issuer_did mismatch');
  }
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (attestation.expires_at <= nowSec) {
    throw new Error('GitHub ownership attestation has expired');
  }
  if (options.expectedAudienceDid !== undefined && attestation.audience_did !== options.expectedAudienceDid) {
    throw new Error('GitHub ownership attestation audience_did mismatch');
  }
  if (options.expectedNonce !== undefined && attestation.nonce !== options.expectedNonce) {
    throw new Error('GitHub ownership attestation nonce mismatch');
  }
  if (options.expectedLogin !== undefined
    && attestation.github_login.toLowerCase() !== options.expectedLogin.toLowerCase()) {
    throw new Error('GitHub ownership attestation login mismatch');
  }
  const sha256 = await sha256Hex(TE.encode(token));
  return { attestation, sha256 };
}

export async function toGitHubOwnershipAttachment(
  token: string,
  attestation: GitHubOwnershipAttestation,
): Promise<GitHubOwnershipAttachmentValue> {
  const checked = validateAttestationPayload(attestation);
  const sha256 = await sha256Hex(TE.encode(token));
  return {
    kind: 'credential_presentation',
    format: 'dc+sd-jwt',
    label: `GitHub 所有証明 (${checked.alias_key})`,
    vct: GITHUB_OWNERSHIP_VCT,
    disclosed_claims: {
      github_login: checked.github_login,
      alias_key: checked.alias_key,
      trust_level: checked.trust_level,
      ...(checked.github_user_id !== undefined ? { github_user_id: checked.github_user_id } : {}),
    },
    presentation_token: token,
    presented_at: checked.verified_at,
    sha256,
  };
}
