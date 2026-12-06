// SPDX-License-Identifier: MIT OR Apache-2.0

/** Synthetic employment confirmation workflow, encrypted inside a Send envelope. */
export const EMPLOYMENT_MESSAGE_SCHEMA = 'sorane.employment.v1';
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CASE_REF_PATTERN = /^demo-[A-Za-z0-9_-]{1,64}$/;

type EmploymentBody =
  | { kind: 'employment.request'; employment_start?: string }
  | { kind: 'employment.correction_requested'; in_reply_to: string; missing: 'employment_start' }
  | { kind: 'employment.resubmission'; in_reply_to: string; employment_start: string }
  | { kind: 'employment.accepted'; in_reply_to: string };

export type EmploymentMessage = EmploymentBody & {
  schema: typeof EMPLOYMENT_MESSAGE_SCHEMA;
  case_ref: string;
  message_id: string;
};

function isDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

export function parseEmploymentMessage(value: unknown): EmploymentMessage {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid_employment_message');
  const data = value as Record<string, unknown>;
  const { schema, case_ref, message_id, kind, in_reply_to, employment_start, missing } = data;
  if (schema !== EMPLOYMENT_MESSAGE_SCHEMA || typeof case_ref !== 'string' || !CASE_REF_PATTERN.test(case_ref)
    || typeof message_id !== 'string' || !UUID_PATTERN.test(message_id)) throw new Error('invalid_employment_message');
  const common = { schema, case_ref, message_id } as const;
  let body: EmploymentBody;
  if (kind === 'employment.request' && (employment_start === undefined || isDate(employment_start))) {
    body = { kind, ...(employment_start === undefined ? {} : { employment_start }) };
  } else if (typeof in_reply_to === 'string' && UUID_PATTERN.test(in_reply_to) && in_reply_to !== message_id) {
    if (kind === 'employment.resubmission' && isDate(employment_start)) body = { kind, in_reply_to, employment_start };
    else if (kind === 'employment.correction_requested' && missing === 'employment_start') body = { kind, in_reply_to, missing };
    else if (kind === 'employment.accepted') body = { kind, in_reply_to };
    else throw new Error('invalid_employment_message');
  } else {
    throw new Error('invalid_employment_message');
  }
  const message = { ...common, ...body };
  // Send's delegated ActorClaim lives in the envelope payload alongside this schema.
  if (Object.keys(data).some((key) => !Object.hasOwn(message, key) && key !== 'act' && key !== 'doc_sha256')) {
    throw new Error('invalid_employment_message');
  }
  return message;
}
