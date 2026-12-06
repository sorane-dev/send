// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import * as Bls12381Multikey from '@digitalbazaar/bls12-381-multikey';
import {
  createDiscloseCryptosuite, createSignCryptosuite, createVerifyCryptosuite,
} from '@digitalbazaar/bbs-2023-cryptosuite';
import { DataIntegrityProof } from '@digitalbazaar/data-integrity';
import * as credentialContexts from '@digitalbazaar/credentials-context';
import * as diContexts from '@digitalbazaar/data-integrity-context';
import * as multikeyContexts from '@digitalbazaar/multikey-context';
import jsigs from 'jsonld-signatures';

const algorithm = Bls12381Multikey.ALGORITHMS.BBS_BLS12381_SHA256;
const proofPurpose = () => new jsigs.purposes.AssertionProofPurpose();
const vc2 = 'https://www.w3.org/ns/credentials/v2';
const ageType = 'https://sorane.dev/ns/credentials#SyntheticAgeAttestation';
const credentialType = ['VerifiableCredential', ageType];
const context = [vc2, {
  ageOver18: 'https://sorane.dev/ns/credentials#ageOver18',
  syntheticReference: 'https://sorane.dev/ns/credentials#syntheticReference',
}];
const contextDocs = new Map([
  ...credentialContexts.contexts, ...diContexts.contexts, ...multikeyContexts.contexts,
]);
const challengeLifetime = 300_000;

function origin(value) {
  const parsed = new URL(value);
  if (parsed.protocol !== 'https:' || value !== parsed.origin) throw new Error('Expected an exact HTTPS verifier origin');
  return parsed.origin;
}

function loader(publicKey) {
  if (!publicKey || typeof publicKey.controller !== 'string' || typeof publicKey.id !== 'string' ||
      !publicKey.id.startsWith(publicKey.controller + '#') || typeof publicKey.publicKeyMultibase !== 'string') {
    throw new Error('Invalid pinned BBS issuer key');
  }
  const verificationMethod = {
    '@context': 'https://w3id.org/security/multikey/v1',
    id: publicKey.id, type: 'Multikey', controller: publicKey.controller,
    publicKeyMultibase: publicKey.publicKeyMultibase,
  };
  const controller = {
    '@context': ['https://w3id.org/security/v2', 'https://w3id.org/security/multikey/v1'],
    id: publicKey.controller,
    assertionMethod: [verificationMethod],
  };
  return async (url) => {
    if (url === publicKey.id) return { documentUrl: url, document: structuredClone(verificationMethod) };
    if (url === publicKey.controller) return { documentUrl: url, document: structuredClone(controller) };
    if (contextDocs.has(url)) return { documentUrl: url, document: structuredClone(contextDocs.get(url)) };
    // jsonld-signatures' loader supplies its built-in security contexts only.
    if (url === 'https://w3id.org/security/v2' || url === 'https://w3id.org/security/v1') {
      return jsigs.strictDocumentLoader(url);
    }
    throw new Error('Unpinned BBS verification document');
  };
}

export async function generateBbsAgeIssuer(controller) {
  if (typeof controller !== 'string' || !/^https:\/\/[^#\s]+$/.test(controller)) {
    throw new Error('Expected an HTTPS issuer identifier');
  }
  const key = await Bls12381Multikey.generateBbsKeyPair({ controller, algorithm });
  return {
    privateKey: await key.export({ publicKey: true, secretKey: true, includeContext: true }),
    publicKey: await key.export({ publicKey: true, includeContext: true }),
  };
}

export async function issueSyntheticBbsAge({ privateKey, now = Date.now() }) {
  const key = await Bls12381Multikey.from(privateKey, { algorithm });
  const publicKey = await key.export({ publicKey: true, includeContext: true });
  // Shared end-of-day expiry avoids per-credential issuance-time fingerprints.
  const validUntil = new Date((Math.floor(now / 86_400_000) + 1) * 86_400_000).toISOString();
  return jsigs.sign({
    '@context': structuredClone(context),
    type: [...credentialType],
    issuer: publicKey.controller,
    validUntil,
    credentialSubject: { ageOver18: true, syntheticReference: randomBytes(32).toString('base64url') },
  }, {
    suite: new DataIntegrityProof({
      date: null, signer: key.signer(),
      cryptosuite: createSignCryptosuite({ mandatoryPointers: ['/issuer', '/type', '/validUntil'] }),
    }),
    purpose: proofPurpose(),
    documentLoader: loader(publicKey),
  });
}

export function newBbsAgeChallenge(verifierOrigin, now = Date.now()) {
  return {
    origin: origin(verifierOrigin),
    nonce: randomBytes(32).toString('base64url'),
    expiresAt: now + challengeLifetime,
  };
}

function presentationHeader(challenge, expectedOrigin, now) {
  if (challenge?.origin !== origin(expectedOrigin) || typeof challenge.nonce !== 'string' ||
      !/^[\w-]{43}$/.test(challenge.nonce) || !Number.isSafeInteger(challenge.expiresAt) ||
      challenge.expiresAt <= now || challenge.expiresAt > now + challengeLifetime) {
    throw new Error('BBS challenge is invalid, expired or for a different RP');
  }
  return Buffer.from(JSON.stringify(['send.synthetic-age.v1', challenge.origin, challenge.nonce, challenge.expiresAt]));
}

export async function deriveBbsAgeProof({ credential, publicKey, challenge, verifierOrigin, now = Date.now() }) {
  const header = presentationHeader(challenge, verifierOrigin, now);
  return jsigs.derive(structuredClone(credential), {
    suite: new DataIntegrityProof({
      cryptosuite: createDiscloseCryptosuite({
        selectivePointers: ['/credentialSubject/ageOver18'], presentationHeader: header,
      }),
    }),
    purpose: proofPurpose(),
    documentLoader: loader(publicKey),
  });
}

export async function verifyBbsAgeProof({ proof, publicKey, challenge, verifierOrigin, now = Date.now() }) {
  const header = presentationHeader(challenge, verifierOrigin, now);
  if (!proof || typeof proof !== 'object' ||
      Object.keys(proof).sort().join(',') !== '@context,credentialSubject,issuer,proof,type,validUntil' ||
      proof.issuer !== publicKey.controller || !Number.isFinite(Date.parse(proof.validUntil)) ||
      Date.parse(proof.validUntil) <= now || proof.proof?.type !== 'DataIntegrityProof' ||
      proof.proof.cryptosuite !== 'bbs-2023' || proof.proof.verificationMethod !== publicKey.id ||
      proof.proof.created !== undefined || proof.credentialSubject?.ageOver18 !== true ||
      Object.keys(proof.credentialSubject).length !== 1) throw new Error('Unexpected disclosure in BBS age presentation');
  assert.deepEqual(proof['@context'], context);
  assert.deepEqual(proof.type, credentialType);
  const result = await jsigs.verify(structuredClone(proof), {
    suite: new DataIntegrityProof({ cryptosuite: createVerifyCryptosuite({ expectedPresentationHeader: header }) }),
    purpose: proofPurpose(),
    documentLoader: loader(publicKey),
  });
  if (!result.verified) throw new Error('BBS age proof failed verification');
  return true;
}
