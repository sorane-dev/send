#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Post-Quantum Release Artifact Signing & Verification CLI (NSA PP-26-4956 / CNSA 2.0).
// Supports:
//   - ML-DSA-87 (FIPS 204, NIST Category 5, CNSA 2.0)
//   - SLH-DSA-SHA2-256f (FIPS 205, NIST Category 5 non-lattice hash-based backup)
//   - SLH-DSA-SHAKE-256f (FIPS 205, NIST Category 5 SHA-2-free non-lattice backup)

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';

export const RELEASE_PQC_SIG_SCHEMA = 'sorane.send.release.pqc-sig.v1';
const DOMAIN_PREFIX = new TextEncoder().encode(`${RELEASE_PQC_SIG_SCHEMA}\n`);

function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function b64urlDecode(str) {
  return new Uint8Array(Buffer.from(str, 'base64url'));
}

async function getPqcImpl(alg) {
  switch (alg) {
    case 'ML-DSA-87': {
      const { ml_dsa87 } = await import('../protocol/vendor/ml-dsa.mjs');
      return ml_dsa87;
    }
    case 'SLH-DSA-SHA2-256f': {
      const { slh_dsa_sha2_256f } = await import('../protocol/vendor/slh-dsa.mjs');
      return slh_dsa_sha2_256f;
    }
    case 'SLH-DSA-SHAKE-256f': {
      const { slh_dsa_shake_256f } = await import('../protocol/vendor/slh-dsa.mjs');
      return slh_dsa_shake_256f;
    }
    default:
      throw new Error(
        `Unsupported release PQC signing algorithm: ${alg} (expected ML-DSA-87, SLH-DSA-SHA2-256f, or SLH-DSA-SHAKE-256f)`,
      );
  }
}

function canonicalPayloadBytes(meta) {
  const canonical = JSON.stringify({
    alg: meta.alg,
    schema: RELEASE_PQC_SIG_SCHEMA,
    sha384: meta.sha384,
    sha512: meta.sha512,
    signed_at: meta.signed_at,
    subject_file: meta.subject_file,
  });
  const body = new TextEncoder().encode(canonical);
  const out = new Uint8Array(DOMAIN_PREFIX.length + body.length);
  out.set(DOMAIN_PREFIX, 0);
  out.set(body, DOMAIN_PREFIX.length);
  return out;
}

export async function generateReleasePqcKeyPair(alg = 'ML-DSA-87') {
  const impl = await getPqcImpl(alg);
  const { publicKey, secretKey } = impl.keygen();
  const publicJwk = {
    kty: 'AKP',
    alg,
    pub: b64urlEncode(publicKey),
  };
  const privateJwk = {
    ...publicJwk,
    priv: b64urlEncode(secretKey),
  };
  return { alg, publicJwk, privateJwk };
}

export async function signReleaseBytes({
  subjectFile,
  subjectBytes,
  privateJwk,
  signedAt = new Date().toISOString(),
}) {
  if (!privateJwk || privateJwk.kty !== 'AKP' || typeof privateJwk.alg !== 'string' || typeof privateJwk.priv !== 'string') {
    throw new Error('Invalid PQC signing private JWK (expected kty="AKP", alg, pub, priv)');
  }
  const impl = await getPqcImpl(privateJwk.alg);
  const sha384 = createHash('sha384').update(subjectBytes).digest('hex');
  const sha512 = createHash('sha512').update(subjectBytes).digest('hex');
  const meta = {
    schema: RELEASE_PQC_SIG_SCHEMA,
    alg: privateJwk.alg,
    subject_file: basename(subjectFile),
    sha384,
    sha512,
    signed_at: signedAt,
  };
  const payload = canonicalPayloadBytes(meta);
  const sig = impl.sign(payload, b64urlDecode(privateJwk.priv));
  return {
    ...meta,
    public_jwk: {
      kty: 'AKP',
      alg: privateJwk.alg,
      pub: privateJwk.pub,
    },
    signature: b64urlEncode(sig),
  };
}

export async function verifyReleaseBytes({
  subjectBytes,
  signatureBundle,
  expectedPublicJwk,
}) {
  if (!signatureBundle || signatureBundle.schema !== RELEASE_PQC_SIG_SCHEMA) {
    return { ok: false, reason: 'invalid_schema' };
  }
  const pubJwk = signatureBundle.public_jwk;
  if (!pubJwk || pubJwk.kty !== 'AKP' || pubJwk.alg !== signatureBundle.alg || typeof pubJwk.pub !== 'string') {
    return { ok: false, reason: 'invalid_public_jwk' };
  }
  if (!expectedPublicJwk || typeof expectedPublicJwk !== 'object' || expectedPublicJwk.kty !== 'AKP' || 'priv' in expectedPublicJwk) {
    return { ok: false, reason: 'trusted_public_key_required' };
  }
  if (expectedPublicJwk.alg !== pubJwk.alg || expectedPublicJwk.pub !== pubJwk.pub) {
    return { ok: false, reason: 'public_key_mismatch' };
  }
  const actualSha384 = createHash('sha384').update(subjectBytes).digest('hex');
  const actualSha512 = createHash('sha512').update(subjectBytes).digest('hex');
  if (actualSha384 !== signatureBundle.sha384 || actualSha512 !== signatureBundle.sha512) {
    return { ok: false, reason: 'digest_mismatch' };
  }
  const impl = await getPqcImpl(signatureBundle.alg);
  const payload = canonicalPayloadBytes(signatureBundle);
  const valid = impl.verify(
    b64urlDecode(signatureBundle.signature),
    payload,
    b64urlDecode(pubJwk.pub),
  );
  return valid ? { ok: true } : { ok: false, reason: 'invalid_signature' };
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      args[a.slice(2)] = argv[i + 1];
      i++;
    }
  }
  return args;
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);

  if (cmd === 'keygen') {
    const alg = args.alg || 'ML-DSA-87';
    const pair = await generateReleasePqcKeyPair(alg);
    if (!args['key-file'] || !args['pubkey-file']) {
      throw new Error('Supply --key-file and --pubkey-file with new paths outside the checkout');
    }
    const options = { mode: 0o600, flag: 'wx' };
    writeFileSync(args['key-file'], JSON.stringify(pair.privateJwk) + '\n', options);
    writeFileSync(args['pubkey-file'], JSON.stringify(pair.publicJwk) + '\n', options);
    return;
  }

  if (cmd === 'sign') {
    if (!args.in || !args.out) {
      throw new Error('Usage: release-pqc-sign.mjs sign --in <file> --out <sig.json> [--key-env VAR | --key-file path]');
    }
    let rawKey;
    if (args['key-file']) {
      rawKey = readFileSync(args['key-file'], 'utf8');
    } else {
      const envName = args['key-env'] || 'RELEASE_PQC_SIGNING_KEY_JWK';
      rawKey = process.env[envName];
    }
    if (!rawKey || !rawKey.trim()) {
      throw new Error('Missing release PQC signing key (provide --key-file or set RELEASE_PQC_SIGNING_KEY_JWK)');
    }
    let privateJwk;
    try {
      privateJwk = JSON.parse(rawKey);
    } catch {
      throw new Error('Invalid signing key JSON');
    }
    const subjectBytes = readFileSync(args.in);
    const bundle = await signReleaseBytes({
      subjectFile: args.in,
      subjectBytes,
      privateJwk,
      signedAt: args['signed-at'] || new Date().toISOString(),
    });
    writeFileSync(args.out, `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
    console.log(`Signed ${args.in} with ${bundle.alg} -> ${args.out}`);
    return;
  }

  if (cmd === 'verify') {
    if (!args.in || !args.sig || !args['pubkey-file']) {
      throw new Error('Usage: release-pqc-sign.mjs verify --in <file> --sig <sig.json> --pubkey-file path');
    }
    const subjectBytes = readFileSync(args.in);
    const signatureBundle = JSON.parse(readFileSync(args.sig, 'utf8'));
    if (signatureBundle.subject_file !== basename(args.in)) throw new Error('Signed filename mismatch');
    const expectedPublicJwk = JSON.parse(readFileSync(args['pubkey-file'], 'utf8'));
    const result = await verifyReleaseBytes({ subjectBytes, signatureBundle, expectedPublicJwk });
    if (!result.ok) {
      console.error(`PQC release signature verification failed: ${result.reason}`);
      process.exit(1);
    }
    console.log(`Verified ${args.in} (${signatureBundle.alg}, SHA-384 + SHA-512 OK)`);
    return;
  }

  throw new Error('Usage: release-pqc-sign.mjs <keygen|sign|verify> [options]');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
