// SPDX-License-Identifier: MIT OR Apache-2.0
import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';

export const ONLINE_FORM_API = '/api/delivery/v1/forms/';
export const ONLINE_FORM_PAGE = '/app/form/';
export const ONLINE_FORM_TOKEN_MAX_BYTES = 64 * 1024;

// An opaque reference to a signed review event. It never authorizes a change.
export function isCorrectionRequestId(value: unknown): value is string {
  return typeof value === 'string' && /^rev_[A-Za-z0-9_-]{16}$/.test(value);
}

export function parseOnlineFormFragment(fragment: string) {
  const parts = fragment.split('~');
  const [id, correctionRequestId] = parts;
  if (!id || !parseOnlineFormId(id) || parts.length > 2
    || (parts.length === 2 && !isCorrectionRequestId(correctionRequestId))) return null;
  return { id, correctionRequestId };
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function parseOnlineFormId(id: string): { owner: string; digest: string } | null {
  if (!/^[A-Za-z0-9_-]{86}$/.test(id)) return null;
  const bytes = base64UrlDecode(id);
  if (bytes.length !== 64 || base64UrlEncode(bytes) !== id) return null;
  return { owner: bytesToHex(bytes.subarray(0, 32)), digest: bytesToHex(bytes.subarray(32)) };
}

export async function onlineFormDigest(token: string): Promise<string> {
  return sha256Hex(new TextEncoder().encode(token));
}

export async function makeOnlineFormId(owner: string, token: string): Promise<string> {
  if (!/^[a-f0-9]{64}$/.test(owner)) throw new Error('Invalid online form owner');
  const hex = owner + await onlineFormDigest(token);
  const bytes = new Uint8Array(64);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return base64UrlEncode(bytes);
}
