// SPDX-License-Identifier: MIT OR Apache-2.0
// DID Name Resolution (Alias Resolution) Step 1:
// Variant normalization for Japanese corporate numbers, org names, and Basic 4 Info,
// plus HMAC-SHA256 blind person alias derivation.

import { encodeCbor, toArrayBuffer } from './cose-envelope.js';
import {
  normalizeBasic4Info,
  type Basic4InfoInput,
  type NormalizedBasic4Info,
} from './alias-normalization.js';

export * from './alias-normalization.js';

export async function derivePersonBlindAlias(
  input: Basic4InfoInput,
  tenantPepper: Uint8Array | string,
): Promise<{ aliasKey: string; normalized: NormalizedBasic4Info }> {
  const normalized = normalizeBasic4Info(input);
  const msg = encodeCbor([
    'sorane.person.v1',
    normalized.name,
    normalized.birthDate,
    normalized.address,
    normalized.sex,
  ]);
  const pepperBytes = typeof tenantPepper === 'string'
    ? new TextEncoder().encode(tenantPepper)
    : tenantPepper;
  if (pepperBytes.byteLength < 16) {
    throw new Error('tenantPepper must be at least 16 bytes');
  }
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(pepperBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, toArrayBuffer(msg)));
  const hex = Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('');
  return {
    aliasKey: `person:blind:${hex}`,
    normalized,
  };
}
