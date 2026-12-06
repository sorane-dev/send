// SPDX-License-Identifier: MIT OR Apache-2.0
import { validateSafeHttpsUrl, type FetchLike } from './delivery-client.js';
import { keyHashFromDid, publicJwkFromDidJwk } from './delivery-envelope.js';
import { createSpotInvitationV2, loadSpotFormV2, SPOT_QR_MAX_BYTES } from './spot-intake.js';
import type { RosterField } from './roster.js';

const FORM_ID = 'legal-intake-v1';
export const LEGAL_REQUEST_TYPES = ['legal_order', 'copyright', 'privacy', 'abuse', 'other'] as const;

const fields: RosterField[] = [
  { id: 'kind', label: 'Request type', type: 'select', options: [...LEGAL_REQUEST_TYPES], required: true, sensitivity: 'general' },
  { id: 'requester', label: 'Name or organization', type: 'text', required: false, sensitivity: 'general' },
  { id: 'reference', label: 'Case or delivery reference', type: 'text', required: false, sensitivity: 'general' },
  { id: 'details', label: 'Details', type: 'textarea', required: true, sensitivity: 'general' },
];

export interface LegalIntakeConfig {
  invitation: string;
  receiverDid: string;
  relay: string;
}

export function parseLegalIntakeConfig(input: unknown): LegalIntakeConfig {
  const { invitation, receiverDid, relay } = (input ?? {}) as Partial<LegalIntakeConfig>;
  if (typeof invitation !== 'string' || invitation.length > SPOT_QR_MAX_BYTES || !/^sorane-spot:[A-Za-z0-9_-]+$/.test(invitation)
      || typeof receiverDid !== 'string' || typeof relay !== 'string') {
    throw new Error('Expected a signed legal intake invitation, receiver DID and relay');
  }
  publicJwkFromDidJwk(receiverDid);
  const base = validateSafeHttpsUrl(relay);
  if (base.protocol !== 'https:' || base.pathname !== '/api/delivery/v1' || base.search || base.hash) {
    throw new Error('Legal intake requires an HTTPS Send relay API base URL');
  }
  return { invitation, receiverDid, relay: base.href };
}

export async function createLegalIntakeConfig(
  relay: string,
  signing: Parameters<typeof createSpotInvitationV2>[1],
): Promise<LegalIntakeConfig> {
  const { form, invitation } = await createSpotInvitationV2({
    id: FORM_ID,
    rosterId: FORM_ID,
    title: 'soraneSend Legal Intake',
    relay,
    fields,
    allowReplyChannel: true,
    allowOid4vp: false,
    allowProxy: false,
  }, signing);
  return parseLegalIntakeConfig({ invitation, receiverDid: form.receiverDid, relay: form.relay });
}

export async function loadLegalIntake(config: LegalIntakeConfig, fetchImpl: FetchLike = fetch) {
  const manifestUrl = config.relay + '/manifests/' + await keyHashFromDid(config.receiverDid);
  const open = await loadSpotFormV2(config.invitation, config.receiverDid, (url, init) => {
    if (String(url) !== manifestUrl) throw new Error('Legal intake manifest URL mismatch');
    return fetchImpl(url, { ...init, credentials: 'omit', cache: 'no-store' });
  });
  if (open.form.id !== FORM_ID || open.form.rosterId !== FORM_ID || open.form.relay !== config.relay
      || open.form.fields.length !== fields.length || !open.form.fields.every((field, i) => {
        const expected = fields[i];
        return field.id === expected.id && field.type === expected.type && field.required === expected.required
          && field.sensitivity === expected.sensitivity
          && JSON.stringify(field.options) === JSON.stringify(expected.options);
      })) {
    throw new Error('Legal intake form mismatch');
  }
  return open;
}
