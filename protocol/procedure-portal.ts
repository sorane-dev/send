// SPDX-License-Identifier: MIT OR Apache-2.0
// URL-scoped Procedure Portal (`sorane.procedure.portal.v1`):
// Signed closed-world bundles of custom FAQs, deterministic eligibility triage questions,
// and procedure recommendations that launch SpotFormV2 applications in-chat with shared prefill
// and on-demand Wallet attribute / credential attachment retrieval.

import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import type { FetchLike } from './delivery-client.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  publicJwkFromDidJwk,
  signCoseSign1,
  verifyCoseSign1,
  type DeliveryPrivateJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import { safeExternalHttpUrl, safeTelHref } from './knowledge-pack.js';
import { GITHUB_OWNERSHIP_VCT } from './github-ownership.js';
import { loadOnlineForm, publishOnlineForm } from './online-form.js';
import {
  makeOnlineFormId,
  ONLINE_FORM_TOKEN_MAX_BYTES,
  onlineFormDigest,
  parseOnlineFormId,
} from './online-form-link.js';
import { isRosterFieldVisible, validateRosterFieldValue, type RosterFieldValue } from './roster.js';
import {
  createSignedSpotFormV2,
  openSignedSpotFormV2,
  spotOrganizerCode,
  type OpenSpotFormV2,
  type SpotFormV2,
} from './spot-intake.js';

export const PROCEDURE_PORTAL_SCHEMA = 'sorane.procedure.portal.v1';
export const PORTAL_TOKEN_PREFIX = 'sorane-portal:';
export const PORTAL_GUIDE_PAGE = '/app/guide/';
export const PORTAL_TOKEN_MAX_BYTES = ONLINE_FORM_TOKEN_MAX_BYTES;
export const PORTAL_POINTER_SCHEMA = 'sorane.procedure.portal.pointer.v1';
export const PORTAL_POINTER_WELL_KNOWN_PATH = '/.well-known/sorane-portal.json';
export const PORTAL_POINTER_MAX_BYTES = 65_536;
export const PORTAL_FAQ_PACK_MAX_BYTES = 1_048_576;
export const PORTAL_EXTERNAL_FAQ_MAX = 512;
export const OKFC_CONTENT_SHA256_META_KEY = 'sorane.content_sha256';
export const OKFC_SEND_META_KEYS = {
  organizerDid: 'sorane.send.organizer_did',
  portalId: 'sorane.send.portal_id',
  portalToken: 'sorane.send.portal_token',
} as const;
export const DISASTER_DEMO_PORTAL_ID = 'disaster-bcp';
export const SORANE_ONBOARDING_DEMO_PORTAL_ID = 'sorane-onboarding';

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/i;
const QUESTION_ID_RE = /^[a-z][a-z0-9_]{0,31}$/;
const DEMO_SLUG_RE = /^[a-z0-9-]{1,32}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const PACK_VERSION_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const PORTAL_SITE_RE = /^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?(?::\d{1,5})?(?:\/[a-zA-Z0-9._-]+)*$/i;
const TE = new TextEncoder();
const TD = new TextDecoder('utf-8', { fatal: true });

export type PortalEligibilityCondition =
  | { all: PortalEligibilityCondition[] }
  | { any: PortalEligibilityCondition[] }
  | { question: string; equals: string | boolean }
  | { question: string; in: string[] };

export interface PortalFaqContact {
  label: string;
  phone?: string;
  hours?: string;
  url?: string;
}

export interface PortalFaqEntry {
  id: string;
  question: string;
  answer: string;
  answer_markdown?: string;
  keywords?: string[];
  category?: string;
  related_procedure_ids?: string[];
  contact?: PortalFaqContact;
  updated_at?: string;
  source_url?: string;
}

export interface PortalTriageQuestion {
  id: string;
  prompt: string;
  type: 'boolean' | 'select' | 'multiselect';
  options?: string[];
  prefill_key?: string;
}

export interface PortalFormRef {
  kind: 'online_form_id' | 'inline_spot_v2';
  value: string;
}

export interface PortalDepartmentDelegation {
  department_id: string;
  department_name: string;
  department_did: string;
  allowed_procedure_ids: string[];
  expires_at: number;
}

export interface PortalProcedureEntry {
  procedure_id: string;
  title: string;
  summary: string;
  estimated_minutes?: number;
  form_ref: PortalFormRef;
  department_id?: string;
  triggers: string[];
  eligibility?: PortalEligibilityCondition;
  match_reason: string;
  ineligible_reason?: string;
  related_faq_ids?: string[];
  shared_prefill_keys?: string[];
  wallet_hints?: string[];
}

export interface PortalFallbackGuidance {
  out_of_scope_message: string;
  contact_label?: string;
  contact_phone?: string;
  external_faq_url?: string;
}

export interface PortalFaqPackRef {
  url: string;
  sha256: string;
  version?: string;
  entry_count?: number;
}

export interface PortalOkfcPackRef {
  url?: string;
  sha256?: string;
  content_sha256: string;
  bundle_id?: string;
}

export interface ProcedurePortalV1 {
  schema: typeof PROCEDURE_PORTAL_SCHEMA;
  portal_id: string;
  version: string;
  title: string;
  organizer_name: string;
  organizer_did: string;
  welcome_message: string;
  quick_prompts: string[];
  fallback_guidance: PortalFallbackGuidance;
  faqs: PortalFaqEntry[];
  faq_pack_ref?: PortalFaqPackRef;
  okfc_pack_ref?: PortalOkfcPackRef;
  delegated_departments?: PortalDepartmentDelegation[];
  triage_questions: PortalTriageQuestion[];
  procedures: PortalProcedureEntry[];
  issued_at: number;
  expires_at: number;
}

export interface PortalSearchHit {
  faq: PortalFaqEntry;
  score: number;
}

export type PortalEligibilityStatus = 'matched' | 'ineligible' | 'needs_input';

export interface PortalProcedureEvaluation {
  procedure: PortalProcedureEntry;
  status: PortalEligibilityStatus;
  missingQuestions: string[];
  triggerMatches: string[];
  score: number;
}

export interface PortalConciergeReply {
  faqHits: PortalSearchHit[];
  nextQuestions: PortalTriageQuestion[];
  recommendations: PortalProcedureEvaluation[];
  outOfScope: boolean;
  fallbackGuidance?: PortalFallbackGuidance;
}

export type SharedPrefillSource = 'wallet' | 'previous_submission' | 'triage';

export interface SharedPrefillCandidate {
  fieldId: string;
  label: string;
  value: RosterFieldValue;
  source: SharedPrefillSource;
  sourceLabel: string;
}

export interface LoadedProcedurePortal {
  portal: ProcedurePortalV1;
  signedPortalToken: string;
  portalId: string;
  organizerCode: string;
}

export interface DemoPortalBundle {
  portal: ProcedurePortalV1;
  signedPortalToken: string;
  portalId: string;
  organizerCode: string;
  organizerDid: string;
  manifest: EndpointManifest;
  formsByProcedureId: Record<string, OpenSpotFormV2>;
  syntheticKeys: {
    signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
    generalEncryption: { privateJwk: DeliveryPrivateJwk };
    roleEncryption: Record<string, { privateJwk: DeliveryPrivateJwk }>;
  };
}

export interface DisasterDemoPortalBundle extends DemoPortalBundle {
  syntheticKeys: DemoPortalBundle['syntheticKeys'] & {
    medicalEncryption: { privateJwk: DeliveryPrivateJwk };
  };
}

function asObject(raw: unknown, label: string): Record<string, unknown> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${label} must be an object`);
  }
  return raw as Record<string, unknown>;
}

function requireNonEmptyString(value: unknown, label: string, maxLen: number): string {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > maxLen) {
    throw new Error(`${label} must be a non-empty string (max ${maxLen} chars)`);
  }
  return value.trim();
}

function optionalString(value: unknown, label: string, maxLen: number): string | undefined {
  if (value === undefined) return undefined;
  return requireNonEmptyString(value, label, maxLen);
}

function validateSafeUrl(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  const safe = safeExternalHttpUrl(value);
  if (!safe) throw new Error(`${label} must be a valid http(s) URL`);
  return safe;
}

function validateSafePhone(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  const text = requireNonEmptyString(value, label, 32);
  if (!safeTelHref(text)) throw new Error(`${label} must be a valid phone number`);
  return text;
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

function validateCondition(raw: unknown, validQuestionIds: Set<string>, depth = 0): PortalEligibilityCondition {
  if (depth > 8) throw new Error('eligibility condition nesting is too deep');
  const obj = asObject(raw, 'eligibility');
  const keys = Object.keys(obj);
  if (keys.length === 1 && keys[0] === 'all') {
    if (!Array.isArray(obj.all) || obj.all.length === 0 || obj.all.length > 12) {
      throw new Error('eligibility.all must be a non-empty array (max 12)');
    }
    return { all: obj.all.map((item) => validateCondition(item, validQuestionIds, depth + 1)) };
  }
  if (keys.length === 1 && keys[0] === 'any') {
    if (!Array.isArray(obj.any) || obj.any.length === 0 || obj.any.length > 12) {
      throw new Error('eligibility.any must be a non-empty array (max 12)');
    }
    return { any: obj.any.map((item) => validateCondition(item, validQuestionIds, depth + 1)) };
  }
  const question = requireNonEmptyString(obj.question, 'eligibility.question', 32);
  if (!validQuestionIds.has(question)) {
    throw new Error(`eligibility references unknown triage question: ${question}`);
  }
  const hasEquals = Object.hasOwn(obj, 'equals');
  const hasIn = Object.hasOwn(obj, 'in');
  if (hasEquals === hasIn) {
    throw new Error('eligibility leaf must specify exactly one of equals or in');
  }
  if (hasEquals) {
    if (typeof obj.equals !== 'string' && typeof obj.equals !== 'boolean') {
      throw new Error('eligibility.equals must be a string or boolean');
    }
    return { question, equals: obj.equals };
  }
  if (!Array.isArray(obj.in) || obj.in.length === 0 || obj.in.length > 16
    || obj.in.some((item) => typeof item !== 'string' || !item.trim())) {
    throw new Error('eligibility.in must be a non-empty array of strings');
  }
  return { question, in: obj.in.map((item) => (item as string).trim()) };
}

/** Validates a `ProcedurePortalV1` object strictly (fail-closed on unsafe URLs or broken references). */
export function validateProcedurePortal(raw: unknown): ProcedurePortalV1 {
  const data = asObject(raw, 'portal');
  if (data.schema !== PROCEDURE_PORTAL_SCHEMA) {
    throw new Error(`Unsupported procedure portal schema: ${String(data.schema)}`);
  }
  const portalId = requireNonEmptyString(data.portal_id, 'portal_id', 64);
  if (!ID_RE.test(portalId)) throw new Error('Invalid portal_id format');
  const version = requireNonEmptyString(data.version, 'version', 64);
  const title = requireNonEmptyString(data.title, 'title', 120);
  const organizerName = requireNonEmptyString(data.organizer_name, 'organizer_name', 120);
  const organizerDid = requireNonEmptyString(data.organizer_did, 'organizer_did', 4096);
  if (!organizerDid.startsWith('did:jwk:')) throw new Error('organizer_did must be a did:jwk identifier');
  const welcomeMessage = requireNonEmptyString(data.welcome_message, 'welcome_message', 600);

  if (!Array.isArray(data.quick_prompts) || data.quick_prompts.length < 1 || data.quick_prompts.length > 6) {
    throw new Error('quick_prompts must contain 1 to 6 entries');
  }
  const quickPrompts = data.quick_prompts.map((item, idx) => requireNonEmptyString(item, `quick_prompts[${idx}]`, 80));

  const fbRaw = asObject(data.fallback_guidance, 'fallback_guidance');
  const fallbackGuidance: PortalFallbackGuidance = {
    out_of_scope_message: requireNonEmptyString(fbRaw.out_of_scope_message, 'fallback_guidance.out_of_scope_message', 400),
    ...(fbRaw.contact_label !== undefined ? { contact_label: requireNonEmptyString(fbRaw.contact_label, 'fallback_guidance.contact_label', 120) } : {}),
    ...(fbRaw.contact_phone !== undefined ? { contact_phone: validateSafePhone(fbRaw.contact_phone, 'fallback_guidance.contact_phone') } : {}),
    ...(fbRaw.external_faq_url !== undefined ? { external_faq_url: validateSafeUrl(fbRaw.external_faq_url, 'fallback_guidance.external_faq_url') } : {}),
  };

  if (!Array.isArray(data.triage_questions) || data.triage_questions.length > 16) {
    throw new Error('triage_questions must be an array (max 16)');
  }
  const triageIds = new Set<string>();
  const triageQuestions: PortalTriageQuestion[] = data.triage_questions.map((item, idx) => {
    const q = asObject(item, `triage_questions[${idx}]`);
    const id = requireNonEmptyString(q.id, `triage_questions[${idx}].id`, 32);
    if (!QUESTION_ID_RE.test(id) || triageIds.has(id)) {
      throw new Error(`Invalid or duplicate triage question id: ${id}`);
    }
    triageIds.add(id);
    const type = q.type;
    if (type !== 'boolean' && type !== 'select' && type !== 'multiselect') {
      throw new Error(`Unsupported triage question type for ${id}`);
    }
    let options: string[] | undefined;
    if (type === 'select' || type === 'multiselect') {
      if (!Array.isArray(q.options) || q.options.length < 2 || q.options.length > 12) {
        throw new Error(`triage question ${id} requires 2 to 12 options`);
      }
      options = q.options.map((opt, oi) => requireNonEmptyString(opt, `triage_questions[${idx}].options[${oi}]`, 64));
      if (new Set(options).size !== options.length) {
        throw new Error(`triage question ${id} has duplicate options`);
      }
    }
    const prefillKey = optionalString(q.prefill_key, `triage_questions[${idx}].prefill_key`, 32);
    if (prefillKey && !QUESTION_ID_RE.test(prefillKey)) {
      throw new Error(`Invalid prefill_key on triage question ${id}`);
    }
    return {
      id,
      prompt: requireNonEmptyString(q.prompt, `triage_questions[${idx}].prompt`, 240),
      type,
      ...(options ? { options } : {}),
      ...(prefillKey ? { prefill_key: prefillKey } : {}),
    };
  });

  if (!Array.isArray(data.procedures) || data.procedures.length < 1 || data.procedures.length > 12) {
    throw new Error('procedures must contain 1 to 12 entries');
  }
  const procIds = new Set<string>();
  const rawProcFaqRefs: Array<{ procId: string; faqIds: string[] }> = [];
  const procedures: PortalProcedureEntry[] = data.procedures.map((item, idx) => {
    const p = asObject(item, `procedures[${idx}]`);
    const procedureId = requireNonEmptyString(p.procedure_id, `procedures[${idx}].procedure_id`, 64);
    if (!ID_RE.test(procedureId) || procIds.has(procedureId)) {
      throw new Error(`Invalid or duplicate procedure_id: ${procedureId}`);
    }
    procIds.add(procedureId);

    const refObj = asObject(p.form_ref, `procedures[${idx}].form_ref`);
    const refKind = refObj.kind;
    const refVal = requireNonEmptyString(refObj.value, `procedures[${idx}].form_ref.value`, PORTAL_TOKEN_MAX_BYTES);
    if (refKind === 'online_form_id') {
      if (!parseOnlineFormId(refVal)) {
        throw new Error(`Invalid online_form_id in procedure ${procedureId}`);
      }
    } else if (refKind === 'inline_spot_v2') {
      if (!refVal.startsWith('sorane-spot:') || !/^[A-Za-z0-9_-]+$/.test(refVal.slice('sorane-spot:'.length))) {
        throw new Error(`Invalid inline_spot_v2 token in procedure ${procedureId}`);
      }
    } else {
      throw new Error(`Unsupported form_ref.kind in procedure ${procedureId}`);
    }

    if (!Array.isArray(p.triggers) || p.triggers.length < 1 || p.triggers.length > 24) {
      throw new Error(`procedure ${procedureId} requires 1 to 24 triggers`);
    }
    const triggers = p.triggers.map((t, ti) => requireNonEmptyString(t, `procedures[${idx}].triggers[${ti}]`, 64));

    const eligibility = p.eligibility === undefined ? undefined : validateCondition(p.eligibility, triageIds);

    let estimatedMinutes: number | undefined;
    if (p.estimated_minutes !== undefined) {
      if (typeof p.estimated_minutes !== 'number' || !Number.isSafeInteger(p.estimated_minutes)
        || p.estimated_minutes < 1 || p.estimated_minutes > 180) {
        throw new Error(`Invalid estimated_minutes in procedure ${procedureId}`);
      }
      estimatedMinutes = p.estimated_minutes;
    }

    const relatedFaqIds = p.related_faq_ids === undefined
      ? undefined
      : (Array.isArray(p.related_faq_ids)
          ? p.related_faq_ids.map((fid, fi) => requireNonEmptyString(fid, `procedures[${idx}].related_faq_ids[${fi}]`, 64))
          : (() => { throw new Error(`related_faq_ids must be an array in procedure ${procedureId}`); })());
    if (relatedFaqIds) rawProcFaqRefs.push({ procId: procedureId, faqIds: relatedFaqIds });

    const sharedPrefillKeys = p.shared_prefill_keys === undefined
      ? undefined
      : (Array.isArray(p.shared_prefill_keys)
          ? p.shared_prefill_keys.map((k, ki) => requireNonEmptyString(k, `procedures[${idx}].shared_prefill_keys[${ki}]`, 32))
          : (() => { throw new Error(`shared_prefill_keys must be an array in procedure ${procedureId}`); })());

    const walletHints = p.wallet_hints === undefined
      ? undefined
      : (Array.isArray(p.wallet_hints)
          ? p.wallet_hints.map((h, hi) => requireNonEmptyString(h, `procedures[${idx}].wallet_hints[${hi}]`, 80))
          : (() => { throw new Error(`wallet_hints must be an array in procedure ${procedureId}`); })());

    const departmentId = optionalString(p.department_id, `procedures[${idx}].department_id`, 64);
    if (departmentId && !ID_RE.test(departmentId)) {
      throw new Error(`Invalid department_id on procedure ${procedureId}: ${departmentId}`);
    }

    return {
      procedure_id: procedureId,
      title: requireNonEmptyString(p.title, `procedures[${idx}].title`, 120),
      summary: requireNonEmptyString(p.summary, `procedures[${idx}].summary`, 320),
      ...(estimatedMinutes !== undefined ? { estimated_minutes: estimatedMinutes } : {}),
      form_ref: { kind: refKind, value: refVal },
      ...(departmentId ? { department_id: departmentId } : {}),
      triggers,
      ...(eligibility ? { eligibility } : {}),
      match_reason: requireNonEmptyString(p.match_reason, `procedures[${idx}].match_reason`, 240),
      ...(p.ineligible_reason !== undefined ? { ineligible_reason: requireNonEmptyString(p.ineligible_reason, `procedures[${idx}].ineligible_reason`, 240) } : {}),
      ...(relatedFaqIds ? { related_faq_ids: relatedFaqIds } : {}),
      ...(sharedPrefillKeys ? { shared_prefill_keys: sharedPrefillKeys } : {}),
      ...(walletHints ? { wallet_hints: walletHints } : {}),
    };
  });

  let faqPackRef: PortalFaqPackRef | undefined;
  if (data.faq_pack_ref !== undefined) {
    const r = asObject(data.faq_pack_ref, 'faq_pack_ref');
    const url = validateSafeUrl(r.url, 'faq_pack_ref.url')!;
    if (!url) throw new Error('faq_pack_ref.url is required');
    const sha256 = requireNonEmptyString(r.sha256, 'faq_pack_ref.sha256', 64);
    if (!SHA256_HEX_RE.test(sha256)) {
      throw new Error('faq_pack_ref.sha256 must be a lowercase 64-character hex SHA-256 digest');
    }
    const refVersion = optionalString(r.version, 'faq_pack_ref.version', 64);
    if (refVersion && !PACK_VERSION_RE.test(refVersion)) {
      throw new Error('faq_pack_ref.version contains unsupported characters');
    }
    let entryCount: number | undefined;
    if (r.entry_count !== undefined) {
      if (typeof r.entry_count !== 'number' || !Number.isSafeInteger(r.entry_count)
        || r.entry_count < 1 || r.entry_count > PORTAL_EXTERNAL_FAQ_MAX) {
        throw new Error(`faq_pack_ref.entry_count must be an integer between 1 and ${PORTAL_EXTERNAL_FAQ_MAX}`);
      }
      entryCount = r.entry_count;
    }
    faqPackRef = {
      url,
      sha256,
      ...(refVersion ? { version: refVersion } : {}),
      ...(entryCount !== undefined ? { entry_count: entryCount } : {}),
    };
  }

  let okfcPackRef: PortalOkfcPackRef | undefined;
  if (data.okfc_pack_ref !== undefined) {
    const r = asObject(data.okfc_pack_ref, 'okfc_pack_ref');
    const contentSha256 = requireNonEmptyString(r.content_sha256, 'okfc_pack_ref.content_sha256', 64);
    if (!SHA256_HEX_RE.test(contentSha256)) {
      throw new Error('okfc_pack_ref.content_sha256 must be a lowercase 64-character hex SHA-256 digest');
    }
    const url = validateSafeUrl(r.url, 'okfc_pack_ref.url');
    const sha256 = optionalString(r.sha256, 'okfc_pack_ref.sha256', 64);
    if (sha256 && !SHA256_HEX_RE.test(sha256)) {
      throw new Error('okfc_pack_ref.sha256 must be a lowercase 64-character hex SHA-256 digest');
    }
    if (url && !sha256) {
      throw new Error('okfc_pack_ref.sha256 is required when okfc_pack_ref.url is specified');
    }
    const bundleId = optionalString(r.bundle_id, 'okfc_pack_ref.bundle_id', 256);
    okfcPackRef = {
      content_sha256: contentSha256,
      ...(url ? { url } : {}),
      ...(sha256 ? { sha256 } : {}),
      ...(bundleId ? { bundle_id: bundleId } : {}),
    };
  }

  if (!Array.isArray(data.faqs) || data.faqs.length > 64 || (!faqPackRef && data.faqs.length < 1)) {
    throw new Error(faqPackRef
      ? 'faqs must be an array (max 64 inline entries when faq_pack_ref is set)'
      : 'faqs must contain 1 to 64 entries');
  }
  const faqIds = new Set<string>();
  const faqs: PortalFaqEntry[] = data.faqs.map((item, idx) => {
    const f = asObject(item, `faqs[${idx}]`);
    const id = requireNonEmptyString(f.id, `faqs[${idx}].id`, 64);
    if (!ID_RE.test(id) || faqIds.has(id)) {
      throw new Error(`Invalid or duplicate faq id: ${id}`);
    }
    faqIds.add(id);

    const keywords = f.keywords === undefined
      ? undefined
      : (Array.isArray(f.keywords)
          ? f.keywords.map((kw, ki) => requireNonEmptyString(kw, `faqs[${idx}].keywords[${ki}]`, 64))
          : (() => { throw new Error(`faqs[${idx}].keywords must be an array`); })());

    const relatedProcIds = f.related_procedure_ids === undefined
      ? undefined
      : (Array.isArray(f.related_procedure_ids)
          ? f.related_procedure_ids.map((pid, pi) => {
              const idStr = requireNonEmptyString(pid, `faqs[${idx}].related_procedure_ids[${pi}]`, 64);
              if (!procIds.has(idStr)) {
                throw new Error(`faq ${id} references unknown procedure: ${idStr}`);
              }
              return idStr;
            })
          : (() => { throw new Error(`faqs[${idx}].related_procedure_ids must be an array`); })());

    let contact: PortalFaqContact | undefined;
    if (f.contact !== undefined) {
      const c = asObject(f.contact, `faqs[${idx}].contact`);
      contact = {
        label: requireNonEmptyString(c.label, `faqs[${idx}].contact.label`, 120),
        ...(c.phone !== undefined ? { phone: validateSafePhone(c.phone, `faqs[${idx}].contact.phone`) } : {}),
        ...(c.hours !== undefined ? { hours: requireNonEmptyString(c.hours, `faqs[${idx}].contact.hours`, 120) } : {}),
        ...(c.url !== undefined ? { url: validateSafeUrl(c.url, `faqs[${idx}].contact.url`) } : {}),
      };
    }

    const updatedAt = optionalString(f.updated_at, `faqs[${idx}].updated_at`, 10);
    if (updatedAt && !DATE_RE.test(updatedAt)) {
      throw new Error(`faqs[${idx}].updated_at must be YYYY-MM-DD`);
    }

    return {
      id,
      question: requireNonEmptyString(f.question, `faqs[${idx}].question`, 200),
      answer: requireNonEmptyString(f.answer, `faqs[${idx}].answer`, 1200),
      ...(f.answer_markdown !== undefined
        ? { answer_markdown: requireNonEmptyString(f.answer_markdown, `faqs[${idx}].answer_markdown`, 8000) }
        : {}),
      ...(keywords ? { keywords } : {}),
      ...(f.category !== undefined ? { category: requireNonEmptyString(f.category, `faqs[${idx}].category`, 64) } : {}),
      ...(relatedProcIds ? { related_procedure_ids: relatedProcIds } : {}),
      ...(contact ? { contact } : {}),
      ...(updatedAt ? { updated_at: updatedAt } : {}),
      ...(f.source_url !== undefined ? { source_url: validateSafeUrl(f.source_url, `faqs[${idx}].source_url`) } : {}),
    };
  });

  for (const ref of rawProcFaqRefs) {
    for (const fid of ref.faqIds) {
      if (!ID_RE.test(fid)) {
        throw new Error(`procedure ${ref.procId} has invalid faq id: ${fid}`);
      }
      if (!faqPackRef && !faqIds.has(fid)) {
        throw new Error(`procedure ${ref.procId} references unknown faq: ${fid}`);
      }
    }
  }

  const issuedAt = data.issued_at;
  const expiresAt = data.expires_at;
  if (typeof issuedAt !== 'number' || !Number.isSafeInteger(issuedAt) || issuedAt <= 0
    || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt <= issuedAt) {
    throw new Error('Portal requires valid integer issued_at < expires_at timestamps');
  }

  let delegatedDepartments: PortalDepartmentDelegation[] | undefined;
  const depMap = new Map<string, PortalDepartmentDelegation>();
  if (data.delegated_departments !== undefined) {
    if (!Array.isArray(data.delegated_departments) || data.delegated_departments.length > 16) {
      throw new Error('delegated_departments must be an array (max 16)');
    }
    delegatedDepartments = data.delegated_departments.map((item, idx) => {
      const d = asObject(item, `delegated_departments[${idx}]`);
      const departmentId = requireNonEmptyString(d.department_id, `delegated_departments[${idx}].department_id`, 64);
      if (!ID_RE.test(departmentId) || depMap.has(departmentId)) {
        throw new Error(`Invalid or duplicate department_id: ${departmentId}`);
      }
      const departmentName = requireNonEmptyString(d.department_name, `delegated_departments[${idx}].department_name`, 120);
      const departmentDid = requireNonEmptyString(d.department_did, `delegated_departments[${idx}].department_did`, 4096);
      if (!departmentDid.startsWith('did:jwk:')) {
        throw new Error(`delegated_departments[${idx}].department_did must be a did:jwk identifier`);
      }
      if (!Array.isArray(d.allowed_procedure_ids) || d.allowed_procedure_ids.length < 1 || d.allowed_procedure_ids.length > 12) {
        throw new Error(`delegated_departments[${idx}].allowed_procedure_ids must contain 1 to 12 procedure IDs`);
      }
      const allowedProcIds = d.allowed_procedure_ids.map((pid, pi) => {
        const s = requireNonEmptyString(pid, `delegated_departments[${idx}].allowed_procedure_ids[${pi}]`, 64);
        if (!procIds.has(s)) {
          throw new Error(`delegated department ${departmentId} references unknown procedure: ${s}`);
        }
        return s;
      });
      if (new Set(allowedProcIds).size !== allowedProcIds.length) {
        throw new Error(`delegated department ${departmentId} has duplicate allowed_procedure_ids`);
      }
      const depExp = d.expires_at;
      if (typeof depExp !== 'number' || !Number.isSafeInteger(depExp) || depExp <= issuedAt || depExp > expiresAt) {
        throw new Error(`delegated department ${departmentId} requires issued_at < expires_at <= portal.expires_at`);
      }
      const entry: PortalDepartmentDelegation = {
        department_id: departmentId,
        department_name: departmentName,
        department_did: departmentDid,
        allowed_procedure_ids: allowedProcIds,
        expires_at: depExp,
      };
      depMap.set(departmentId, entry);
      return entry;
    });
  }

  for (const proc of procedures) {
    if (!proc.department_id) continue;
    const dep = depMap.get(proc.department_id);
    if (!dep) {
      throw new Error(`Procedure ${proc.procedure_id} references unknown delegated department: ${proc.department_id}`);
    }
    if (!dep.allowed_procedure_ids.includes(proc.procedure_id)) {
      throw new Error(`Delegated department ${proc.department_id} is not authorized for procedure ${proc.procedure_id}`);
    }
  }

  return {
    schema: PROCEDURE_PORTAL_SCHEMA,
    portal_id: portalId,
    version,
    title,
    organizer_name: organizerName,
    organizer_did: organizerDid,
    welcome_message: welcomeMessage,
    quick_prompts: quickPrompts,
    fallback_guidance: fallbackGuidance,
    faqs,
    ...(faqPackRef ? { faq_pack_ref: faqPackRef } : {}),
    ...(okfcPackRef ? { okfc_pack_ref: okfcPackRef } : {}),
    ...(delegatedDepartments && delegatedDepartments.length > 0 ? { delegated_departments: delegatedDepartments } : {}),
    triage_questions: triageQuestions,
    procedures,
    issued_at: issuedAt,
    expires_at: expiresAt,
  };
}

export interface PortalPointerV1 {
  schema: typeof PORTAL_POINTER_SCHEMA;
  organizer_did: string;
  seq: number;
  portal_id: string;
  okfc_url?: string;
  okfc_sha256?: string;
  updated_at: number;
  proof: string;
}

export type ParsedPortalFragment =
  | { mode: 'demo'; demoId: string }
  | { mode: 'portal'; id: string }
  | { mode: 'site'; site: string; owner: string };

export function parsePortalFragment(fragment: string): ParsedPortalFragment | null {
  const clean = (fragment || '').trim();
  if (!clean) return null;
  if (clean.startsWith('demo=')) {
    const demoId = clean.slice('demo='.length);
    if (!DEMO_SLUG_RE.test(demoId)) return null;
    return { mode: 'demo', demoId };
  }
  if (clean.includes('site=') && clean.includes('owner=')) {
    const params = new URLSearchParams(clean);
    const site = (params.get('site') || '').trim();
    const owner = (params.get('owner') || '').trim();
    if (!site || !PORTAL_SITE_RE.test(site) || site.includes('..') || site.includes('//')) {
      return null;
    }
    if (!SHA256_HEX_RE.test(owner)) return null;
    return { mode: 'site', site, owner };
  }
  if (parseOnlineFormId(clean)) {
    return { mode: 'portal', id: clean };
  }
  return null;
}

export function portalPointerUrlForSite(
  site: string,
  options?: { allowLocalHttp?: boolean },
): string {
  const trimmed = (site || '').trim().replace(/\/+$/, '');
  if (!trimmed || !PORTAL_SITE_RE.test(trimmed) || trimmed.includes('..') || trimmed.includes('//')) {
    throw new Error('Invalid portal site identifier');
  }
  const authority = trimmed.split('/')[0] ?? '';
  const hostname = (authority.split(':')[0] ?? '').toLowerCase();
  const scheme = options?.allowLocalHttp === true && (hostname === 'localhost' || hostname === '127.0.0.1')
    ? 'http'
    : 'https';
  return `${scheme}://${trimmed}${PORTAL_POINTER_WELL_KNOWN_PATH}`;
}

export async function createSignedPortalPointer(
  input: {
    seq: number;
    portal_id: string;
    okfc_url?: string;
    okfc_sha256?: string;
    updated_at?: number;
  },
  signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk },
): Promise<PortalPointerV1> {
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const ownerHash = await keyHashFromDid(organizerDid);
  if (!Number.isSafeInteger(input.seq) || input.seq < 1) {
    throw new Error('Portal pointer seq must be an integer >= 1');
  }
  const parsedPortal = parseOnlineFormId(input.portal_id);
  if (!parsedPortal || parsedPortal.owner !== ownerHash) {
    throw new Error('Portal pointer portal_id owner does not match signing DID');
  }
  const okfcUrl = input.okfc_url !== undefined ? validateSafeUrl(input.okfc_url, 'okfc_url') : undefined;
  const okfcSha = input.okfc_sha256 !== undefined
    ? requireNonEmptyString(input.okfc_sha256, 'okfc_sha256', 64)
    : undefined;
  if (okfcSha && !SHA256_HEX_RE.test(okfcSha)) {
    throw new Error('okfc_sha256 must be a lowercase 64-character hex SHA-256 digest');
  }
  if (okfcUrl && !okfcSha) {
    throw new Error('okfc_sha256 is required when okfc_url is specified');
  }
  const updatedAt = input.updated_at ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error('Portal pointer updated_at must be a positive integer timestamp');
  }
  const body: Omit<PortalPointerV1, 'proof'> = {
    schema: PORTAL_POINTER_SCHEMA,
    organizer_did: organizerDid,
    seq: input.seq,
    portal_id: input.portal_id,
    ...(okfcUrl ? { okfc_url: okfcUrl } : {}),
    ...(okfcSha ? { okfc_sha256: okfcSha } : {}),
    updated_at: updatedAt,
  };
  const signed = await signCoseSign1(
    TE.encode(JSON.stringify(sortJson(body))),
    signing.privateJwk,
    { kid: `${organizerDid}#root` },
  );
  return {
    ...body,
    proof: base64UrlEncode(signed),
  };
}

export async function verifySignedPortalPointer(
  raw: unknown,
  expectedOwnerHash: string,
  options?: { minSeq?: number },
): Promise<PortalPointerV1> {
  if (!SHA256_HEX_RE.test(expectedOwnerHash)) {
    throw new Error('expectedOwnerHash must be a lowercase 64-character hex SHA-256 digest');
  }
  const obj = asObject(raw, 'portal_pointer');
  if (obj.schema !== PORTAL_POINTER_SCHEMA) {
    throw new Error(`Unsupported portal pointer schema: ${String(obj.schema)}`);
  }
  const organizerDid = requireNonEmptyString(obj.organizer_did, 'portal_pointer.organizer_did', 4096);
  if (!organizerDid.startsWith('did:jwk:')) {
    throw new Error('portal_pointer.organizer_did must be a did:jwk identifier');
  }
  if (await keyHashFromDid(organizerDid) !== expectedOwnerHash) {
    throw new Error('ポータルポインタの発行者 DID が指定された owner と一致しません。');
  }
  const seq = obj.seq;
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
    throw new Error('portal_pointer.seq must be an integer >= 1');
  }
  const portalId = requireNonEmptyString(obj.portal_id, 'portal_pointer.portal_id', 128);
  const parsedPortal = parseOnlineFormId(portalId);
  if (!parsedPortal || parsedPortal.owner !== expectedOwnerHash) {
    throw new Error('portal_pointer.portal_id does not belong to expected owner');
  }
  const okfcUrl = obj.okfc_url !== undefined ? validateSafeUrl(obj.okfc_url, 'portal_pointer.okfc_url') : undefined;
  const okfcSha = obj.okfc_sha256 !== undefined
    ? requireNonEmptyString(obj.okfc_sha256, 'portal_pointer.okfc_sha256', 64)
    : undefined;
  if (okfcSha && !SHA256_HEX_RE.test(okfcSha)) {
    throw new Error('portal_pointer.okfc_sha256 must be a lowercase 64-character hex SHA-256 digest');
  }
  if (okfcUrl && !okfcSha) {
    throw new Error('portal_pointer.okfc_sha256 is required when okfc_url is specified');
  }
  const updatedAt = obj.updated_at;
  if (typeof updatedAt !== 'number' || !Number.isSafeInteger(updatedAt) || updatedAt <= 0) {
    throw new Error('portal_pointer.updated_at must be a positive integer timestamp');
  }
  const proof = requireNonEmptyString(obj.proof, 'portal_pointer.proof', PORTAL_POINTER_MAX_BYTES);
  if (!/^[A-Za-z0-9_-]+$/.test(proof)) {
    throw new Error('portal_pointer.proof must be base64url encoded');
  }
  const body: Omit<PortalPointerV1, 'proof'> = {
    schema: PORTAL_POINTER_SCHEMA,
    organizer_did: organizerDid,
    seq,
    portal_id: portalId,
    ...(okfcUrl ? { okfc_url: okfcUrl } : {}),
    ...(okfcSha ? { okfc_sha256: okfcSha } : {}),
    updated_at: updatedAt,
  };
  const verified = await verifyCoseSign1(
    base64UrlDecode(proof),
    publicJwkFromDidJwk(organizerDid),
  );
  if (verified.kid !== `${organizerDid}#root`) {
    throw new Error('Portal pointer signature key id does not match organizer DID');
  }
  const signedPayload = JSON.parse(TD.decode(verified.payload));
  if (JSON.stringify(sortJson(signedPayload)) !== JSON.stringify(sortJson(body))) {
    throw new Error('Portal pointer payload does not match signed proof');
  }
  if (options?.minSeq !== undefined && seq < options.minSeq) {
    throw new Error('ポータルの世代番号（seq）が前回より巻き戻っているため拒否しました。');
  }
  return { ...body, proof };
}

export async function loadProcedurePortalFromSite(
  base: string,
  site: string,
  expectedOwnerHash: string,
  fetchImpl: FetchLike = fetch,
  nowSec = Math.floor(Date.now() / 1000),
  options?: { packFetch?: FetchLike; minSeq?: number; allowLocalHttp?: boolean },
): Promise<LoadedProcedurePortal & { pointer: PortalPointerV1 }> {
  const pointerUrl = portalPointerUrlForSite(site, { allowLocalHttp: options?.allowLocalHttp });
  const pFetch = options?.packFetch ?? fetchImpl;
  const response = await pFetch(pointerUrl, {
    method: 'GET',
    headers: { accept: 'application/json' },
    redirect: 'error',
  });
  if (!response.ok) {
    throw new Error(`窓口ポータルポインタの取得に失敗しました（HTTP ${response.status}）。`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.byteLength > PORTAL_POINTER_MAX_BYTES) {
    throw new Error('窓口ポータルポインタのサイズが上限を超えています。');
  }
  const pointer = await verifySignedPortalPointer(
    JSON.parse(TD.decode(bytes)),
    expectedOwnerHash,
    { minSeq: options?.minSeq },
  );
  const loaded = await loadProcedurePortal(base, pointer.portal_id, fetchImpl, nowSec, {
    packFetch: options?.packFetch,
  });
  return { ...loaded, pointer };
}

export interface PortalProcedureTarget {
  signerDid: string;
  departmentName: string;
  departmentId?: string;
  delegated: boolean;
  expiresAt: number;
}

/**
 * Resolves the authoritative expected signer DID for a portal procedure entry:
 * - Undelegated procedures MUST be signed by `portal.organizer_did`.
 * - Delegated procedures (`department_id` set) MUST match an explicitly declared,
 *   non-expired entry in `portal.delegated_departments` authorizing `entry.procedure_id`.
 */
export function expectedSignerForPortalProcedure(
  portal: ProcedurePortalV1,
  entry: PortalProcedureEntry,
  nowSec?: number,
): PortalProcedureTarget {
  if (!entry.department_id) {
    return {
      signerDid: portal.organizer_did,
      departmentName: portal.organizer_name,
      delegated: false,
      expiresAt: portal.expires_at,
    };
  }
  const dep = (portal.delegated_departments ?? []).find((d) => d.department_id === entry.department_id);
  if (!dep) {
    throw new Error(`Procedure ${entry.procedure_id} references unknown delegated department: ${entry.department_id}`);
  }
  if (!dep.allowed_procedure_ids.includes(entry.procedure_id)) {
    throw new Error(`Delegated department ${dep.department_id} is not authorized for procedure ${entry.procedure_id}`);
  }
  if (nowSec !== undefined && dep.expires_at < nowSec) {
    throw new Error(`Delegated department ${dep.department_id} authorization has expired`);
  }
  return {
    signerDid: dep.department_did,
    departmentName: dep.department_name,
    departmentId: dep.department_id,
    delegated: true,
    expiresAt: dep.expires_at,
  };
}

/** Resolves department metadata and organizer confirmation code for UI display before submission. */
export async function resolvePortalProcedureTarget(
  portal: ProcedurePortalV1,
  procedureId: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<PortalProcedureTarget & { organizerCode: string }> {
  const entry = portal.procedures.find((p) => p.procedure_id === procedureId);
  if (!entry) throw new Error(`Portal does not contain procedure: ${procedureId}`);
  const target = expectedSignerForPortalProcedure(portal, entry, nowSec);
  const organizerCode = await spotOrganizerCode(target.signerDid);
  return { ...target, organizerCode };
}

export async function createSignedProcedurePortal(
  definition: Omit<ProcedurePortalV1, 'schema' | 'organizer_did'>,
  signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk },
): Promise<{ portal: ProcedurePortalV1; signedPortalToken: string; portalId: string }> {
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const portal = validateProcedurePortal({
    ...definition,
    schema: PROCEDURE_PORTAL_SCHEMA,
    organizer_did: organizerDid,
  });
  const ownerHash = await keyHashFromDid(organizerDid);
  for (const proc of portal.procedures) {
    const target = expectedSignerForPortalProcedure(portal, proc);
    const expectedOwnerHash = target.delegated ? await keyHashFromDid(target.signerDid) : ownerHash;
    if (proc.form_ref.kind === 'online_form_id') {
      const parsed = parseOnlineFormId(proc.form_ref.value);
      if (!parsed || parsed.owner !== expectedOwnerHash) {
        throw new Error(
          target.delegated
            ? `Procedure ${proc.procedure_id} form_ref owner does not match delegated department ${target.departmentId} DID`
            : `Procedure ${proc.procedure_id} form_ref owner does not match portal organizer DID`,
        );
      }
    }
  }
  const signed = await signCoseSign1(
    TE.encode(JSON.stringify(sortJson(portal))),
    signing.privateJwk,
    { kid: `${organizerDid}#root` },
  );
  const signedPortalToken = `${PORTAL_TOKEN_PREFIX}${base64UrlEncode(signed)}`;
  if (signedPortalToken.length > PORTAL_TOKEN_MAX_BYTES) {
    throw new Error(`Signed portal exceeds ${PORTAL_TOKEN_MAX_BYTES} byte limit (${signedPortalToken.length})`);
  }
  const portalId = await makeOnlineFormId(ownerHash, signedPortalToken);
  return { portal, signedPortalToken, portalId };
}

export async function publishProcedurePortal(
  base: string,
  signedPortalToken: string,
  signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk },
  owner: string,
  fetchImpl: FetchLike = fetch,
): Promise<string> {
  if (!signedPortalToken.startsWith(PORTAL_TOKEN_PREFIX)) {
    throw new Error('Invalid procedure portal token prefix');
  }
  return publishOnlineForm(base, signedPortalToken, signing, owner, fetchImpl);
}

export async function openSignedProcedurePortal(
  signedPortalToken: string,
  expectedOrganizerDid: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<ProcedurePortalV1> {
  if (!signedPortalToken.startsWith(PORTAL_TOKEN_PREFIX)
    || signedPortalToken.length > PORTAL_TOKEN_MAX_BYTES
    || !/^[A-Za-z0-9_-]+$/.test(signedPortalToken.slice(PORTAL_TOKEN_PREFIX.length))) {
    throw new Error('Invalid procedure portal token format');
  }
  const verified = await verifyCoseSign1(
    base64UrlDecode(signedPortalToken.slice(PORTAL_TOKEN_PREFIX.length)),
    publicJwkFromDidJwk(expectedOrganizerDid),
  );
  if (verified.kid !== `${expectedOrganizerDid}#root`) {
    throw new Error('Portal signature key id does not match organizer DID');
  }
  const portal = validateProcedurePortal(JSON.parse(TD.decode(verified.payload)));
  if (portal.organizer_did !== expectedOrganizerDid) {
    throw new Error('Portal organizer_did does not match expected organizer');
  }
  if (portal.expires_at <= nowSec) {
    throw new Error('Procedure portal has expired');
  }
  const organizerOwnerHash = await keyHashFromDid(expectedOrganizerDid);
  for (const proc of portal.procedures) {
    const target = expectedSignerForPortalProcedure(portal, proc);
    const expectedOwnerHash = target.delegated ? await keyHashFromDid(target.signerDid) : organizerOwnerHash;
    if (proc.form_ref.kind === 'online_form_id') {
      const parsedRef = parseOnlineFormId(proc.form_ref.value);
      if (!parsedRef || parsedRef.owner !== expectedOwnerHash) {
        throw new Error(
          target.delegated
            ? `Procedure ${proc.procedure_id} references a form whose owner does not match delegated department ${target.departmentId}`
            : `Procedure ${proc.procedure_id} references a form owned by a different organizer`,
        );
      }
    }
  }
  return portal;
}

/**
 * Deterministic SHA-256 over OKFC concept identities and source hashes,
 * byte-for-byte compatible with `@sorane/okf` `computeOkfcContentSha256`.
 */
export async function computeCanonicalOkfcContentSha256(
  entries: ReadonlyArray<{ id: string; type: string; source_hash: string }>,
): Promise<string> {
  const sorted = [...entries].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
  const payload = sorted.map((e) => `${e.id}\0${e.type}\0${e.source_hash}\n`).join('');
  return sha256Hex(TE.encode(payload));
}

/** Parses and validates a `sites` `data/faq.json` export into `PortalFaqEntry` records. */
export function parseSitesFaqDataJson(
  raw: unknown,
  options?: {
    validProcedureIds?: ReadonlySet<string>;
    unknownProcedurePolicy?: 'filter' | 'error';
    maxEntries?: number;
  },
): { version?: string; faqs: PortalFaqEntry[] } {
  const obj = asObject(raw, 'faq_pack');
  const version = optionalString(obj.version, 'faq_pack.version', 64);
  if (version && !PACK_VERSION_RE.test(version)) {
    throw new Error('faq_pack.version contains unsupported characters');
  }
  const maxEntries = options?.maxEntries ?? PORTAL_EXTERNAL_FAQ_MAX;
  if (!Array.isArray(obj.entries) || obj.entries.length < 1 || obj.entries.length > maxEntries) {
    throw new Error(`faq_pack.entries must contain 1 to ${maxEntries} entries`);
  }
  const usedIds = new Set<string>();
  const validProcIds = options?.validProcedureIds;
  const unknownPolicy = options?.unknownProcedurePolicy ?? 'filter';

  const faqs: PortalFaqEntry[] = obj.entries.map((item, idx) => {
    const e = asObject(item, `faq_pack.entries[${idx}]`);
    const rawId = typeof e.id === 'string' ? e.id.trim() : '';
    let id: string;
    if (rawId && ID_RE.test(rawId) && !usedIds.has(rawId)) {
      id = rawId;
    } else {
      const base = `faq-${idx + 1}`;
      id = base;
      let suffix = 2;
      while (usedIds.has(id)) {
        id = `${base}-${suffix++}`;
      }
    }
    usedIds.add(id);

    const question = requireNonEmptyString(e.question, `faq_pack.entries[${idx}].question`, 200);
    const answer = requireNonEmptyString(e.answer, `faq_pack.entries[${idx}].answer`, 2400);
    const answerMarkdown = typeof e.answer_markdown === 'string' && e.answer_markdown.trim()
      ? requireNonEmptyString(e.answer_markdown, `faq_pack.entries[${idx}].answer_markdown`, 8000)
      : undefined;

    let keywords: string[] | undefined;
    if (Array.isArray(e.keywords)) {
      const cleaned = e.keywords
        .filter((kw): kw is string => typeof kw === 'string')
        .map((kw) => kw.trim())
        .filter((kw) => kw.length > 0 && kw.length <= 64);
      if (cleaned.length > 0) keywords = cleaned;
    }

    const category = typeof e.category === 'string' && e.category.trim() && e.category.trim().length <= 64
      ? e.category.trim()
      : undefined;

    let relatedProcIds: string[] | undefined;
    if (Array.isArray(e.related_procedure_ids)) {
      const cleaned: string[] = [];
      for (const pid of e.related_procedure_ids) {
        if (typeof pid !== 'string') continue;
        const trimmed = pid.trim();
        if (!trimmed || !ID_RE.test(trimmed)) continue;
        if (validProcIds && !validProcIds.has(trimmed)) {
          if (unknownPolicy === 'error') {
            throw new Error(`faq_pack.entries[${idx}] references unknown procedure: ${trimmed}`);
          }
          continue;
        }
        if (!cleaned.includes(trimmed)) cleaned.push(trimmed);
      }
      if (cleaned.length > 0) relatedProcIds = cleaned;
    }

    let updatedAt: string | undefined;
    if (typeof e.updated === 'string') {
      const m = /^(\d{4}-\d{2}-\d{2})/.exec(e.updated.trim());
      if (m) updatedAt = m[1];
    }

    let sourceUrl: string | undefined;
    if (typeof e.url === 'string' && e.url.trim()) {
      sourceUrl = safeExternalHttpUrl(e.url.trim()) ?? undefined;
    }

    return {
      id,
      question,
      answer,
      ...(answerMarkdown ? { answer_markdown: answerMarkdown } : {}),
      ...(keywords ? { keywords } : {}),
      ...(category ? { category } : {}),
      ...(relatedProcIds ? { related_procedure_ids: relatedProcIds } : {}),
      ...(updatedAt ? { updated_at: updatedAt } : {}),
      ...(sourceUrl ? { source_url: sourceUrl } : {}),
    };
  });

  return { ...(version ? { version } : {}), faqs };
}

/**
 * Fetches, SHA-256-verifies, and merges an external `faq_pack_ref` into a verified portal.
 * Fails closed on HTTP errors, size limit overflow, hash/version/entry_count mismatch, or empty result.
 */
export async function resolvePortalFaqPack(
  portal: ProcedurePortalV1,
  fetchImpl: FetchLike = fetch,
): Promise<ProcedurePortalV1> {
  const ref = portal.faq_pack_ref;
  if (!ref) return portal;
  const response = await fetchImpl(ref.url, {
    method: 'GET',
    headers: { accept: 'application/json' },
    redirect: 'error',
  });
  if (!response.ok) {
    throw new Error(`外部 FAQ パックの取得に失敗しました（HTTP ${response.status}）。`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.byteLength > PORTAL_FAQ_PACK_MAX_BYTES) {
    throw new Error(`外部 FAQ パックのサイズが上限（${PORTAL_FAQ_PACK_MAX_BYTES} bytes）を超えています。`);
  }
  const actualSha256 = await sha256Hex(bytes);
  if (actualSha256 !== ref.sha256) {
    throw new Error('外部 FAQ パックの SHA-256 ダイジェストが署名と一致しません。');
  }
  const parsedPack = parseSitesFaqDataJson(JSON.parse(TD.decode(bytes)), {
    validProcedureIds: new Set(portal.procedures.map((p) => p.procedure_id)),
    unknownProcedurePolicy: 'filter',
  });
  if (ref.version && parsedPack.version !== ref.version) {
    throw new Error('外部 FAQ パックのバージョンが署名と一致しません。');
  }
  if (ref.entry_count !== undefined && parsedPack.faqs.length !== ref.entry_count) {
    throw new Error('外部 FAQ パックの件数が署名と一致しません。');
  }
  const merged: PortalFaqEntry[] = [];
  const seenIds = new Set<string>();
  for (const faq of [...portal.faqs, ...parsedPack.faqs]) {
    if (seenIds.has(faq.id)) continue;
    seenIds.add(faq.id);
    merged.push(faq);
    if (merged.length > PORTAL_EXTERNAL_FAQ_MAX) {
      throw new Error(`統合 FAQ 件数が上限（${PORTAL_EXTERNAL_FAQ_MAX}）を超えています。`);
    }
  }
  if (merged.length === 0) {
    throw new Error('外部 FAQ パックの統合結果が空です。');
  }
  return { ...portal, faqs: merged };
}

export async function loadProcedurePortal(
  base: string,
  portalId: string,
  fetchImpl: FetchLike = fetch,
  nowSec = Math.floor(Date.now() / 1000),
  options?: { packFetch?: FetchLike },
): Promise<LoadedProcedurePortal> {
  const target = parseOnlineFormId(portalId);
  if (!target) throw new Error('窓口ポータルリンクの形式が正しくありません。');
  const response = await fetchImpl(`${base}/forms/${portalId}`, { redirect: 'error' });
  if (!response.ok) {
    throw new Error('窓口ポータルが見つからないか、有効期限が切れています。');
  }
  const record = await response.json() as { did?: unknown; token?: unknown };
  if (typeof record.did !== 'string'
    || typeof record.token !== 'string'
    || record.token.length > PORTAL_TOKEN_MAX_BYTES
    || await keyHashFromDid(record.did) !== target.owner
    || await onlineFormDigest(record.token) !== target.digest) {
    throw new Error('窓口ポータルリンクと署名情報が一致しません。');
  }
  const portal = await openSignedProcedurePortal(record.token, record.did, nowSec);
  const hydratedPortal = await resolvePortalFaqPack(portal, options?.packFetch ?? fetchImpl);
  const organizerCode = await spotOrganizerCode(portal.organizer_did);
  return { portal: hydratedPortal, signedPortalToken: record.token, portalId, organizerCode };
}

export async function resolvePortalProcedureForm(
  portal: ProcedurePortalV1,
  procedureId: string,
  base: string,
  fetchImpl: FetchLike = fetch,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<OpenSpotFormV2> {
  const entry = portal.procedures.find((p) => p.procedure_id === procedureId);
  if (!entry) throw new Error(`Portal does not contain procedure: ${procedureId}`);
  const target = expectedSignerForPortalProcedure(portal, entry, nowSec);
  let openForm: OpenSpotFormV2;
  if (entry.form_ref.kind === 'online_form_id') {
    const parsed = parseOnlineFormId(entry.form_ref.value);
    const expectedOwner = await keyHashFromDid(target.signerDid);
    if (!parsed || parsed.owner !== expectedOwner) {
      throw new Error(
        target.delegated
          ? `Procedure ${procedureId} owner does not match delegated department ${target.departmentId}`
          : `Procedure ${procedureId} owner does not match portal organizer`,
      );
    }
    openForm = await loadOnlineForm(base, entry.form_ref.value, fetchImpl);
  } else {
    openForm = await openSignedSpotFormV2(entry.form_ref.value, target.signerDid, fetchImpl, nowSec);
  }
  if (openForm.form.receiverDid !== target.signerDid) {
    throw new Error(
      target.delegated
        ? `Procedure ${procedureId} receiver DID does not match delegated department ${target.departmentId}`
        : `Procedure ${procedureId} receiver DID does not match portal organizer`,
    );
  }
  return openForm;
}

function normalizeJa(text: string): string {
  return text
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[\u30a1-\u30f6]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0x60))
    .replace(/[\s、。！？・,.:;!?'"()（）「」『』\[\]{}]+/g, ' ')
    .trim();
}

function charBigrams(text: string): Set<string> {
  const compact = text.replace(/\s+/g, '');
  const out = new Set<string>();
  if (compact.length < 2) {
    if (compact) out.add(compact);
    return out;
  }
  for (let i = 0; i < compact.length - 1; i++) {
    out.add(compact.slice(i, i + 2));
  }
  return out;
}

function scoreTextMatch(queryNorm: string, queryBigrams: Set<string>, fieldText: string, weight: number): number {
  const fieldNorm = normalizeJa(fieldText);
  if (!fieldNorm || !queryNorm) return 0;
  let score = 0;
  if (fieldNorm.includes(queryNorm)) score += weight * 3;
  const queryTerms = queryNorm.split(' ').filter((t) => t.length >= 2);
  for (const term of queryTerms) {
    if (fieldNorm.includes(term)) score += weight * 1.5;
  }
  const fieldBigrams = charBigrams(fieldNorm);
  let overlap = 0;
  for (const bg of queryBigrams) {
    if (fieldBigrams.has(bg)) overlap++;
  }
  if (overlap > 0 && queryBigrams.size > 0) {
    score += weight * (overlap / queryBigrams.size) * 2.2;
  }
  return score;
}

/** Closed-world search strictly over the verified portal's custom FAQs. */
export function searchPortalFaqs(portal: ProcedurePortalV1, query: string, limit = 3): PortalSearchHit[] {
  const qNorm = normalizeJa(query);
  if (!qNorm) return [];
  const qBigrams = charBigrams(qNorm);
  const hits: PortalSearchHit[] = [];
  for (const faq of portal.faqs) {
    let score = 0;
    score += scoreTextMatch(qNorm, qBigrams, faq.question, 3.0);
    score += scoreTextMatch(qNorm, qBigrams, faq.answer, 1.4);
    if (faq.keywords?.length) {
      for (const kw of faq.keywords) {
        const kwNorm = normalizeJa(kw);
        if (kwNorm && (qNorm.includes(kwNorm) || kwNorm.includes(qNorm))) {
          score += 4.0;
        }
      }
      score += scoreTextMatch(qNorm, qBigrams, faq.keywords.join(' '), 2.2);
    }
    if (faq.category) {
      score += scoreTextMatch(qNorm, qBigrams, faq.category, 1.2);
    }
    if (score >= 1.6) {
      hits.push({ faq, score });
    }
  }
  hits.sort((a, b) => b.score - a.score);
  return hits.slice(0, limit);
}

/** 3-valued Kleene deterministic eligibility evaluation. */
export function evaluateEligibility(
  condition: PortalEligibilityCondition | undefined,
  answers: Readonly<Record<string, string | boolean | string[] | undefined>>,
): PortalEligibilityStatus {
  if (!condition) return 'matched';
  if ('all' in condition) {
    let hasNeedsInput = false;
    for (const sub of condition.all) {
      const r = evaluateEligibility(sub, answers);
      if (r === 'ineligible') return 'ineligible';
      if (r === 'needs_input') hasNeedsInput = true;
    }
    return hasNeedsInput ? 'needs_input' : 'matched';
  }
  if ('any' in condition) {
    let hasNeedsInput = false;
    for (const sub of condition.any) {
      const r = evaluateEligibility(sub, answers);
      if (r === 'matched') return 'matched';
      if (r === 'needs_input') hasNeedsInput = true;
    }
    return hasNeedsInput ? 'needs_input' : 'ineligible';
  }
  const actual = Object.hasOwn(answers, condition.question) ? answers[condition.question] : undefined;
  if (actual === undefined || actual === '' || (Array.isArray(actual) && actual.length === 0)) {
    return 'needs_input';
  }
  if ('equals' in condition) {
    if (Array.isArray(actual)) return actual.includes(String(condition.equals)) ? 'matched' : 'ineligible';
    return actual === condition.equals ? 'matched' : 'ineligible';
  }
  if (Array.isArray(actual)) {
    return actual.some((item) => condition.in.includes(item)) ? 'matched' : 'ineligible';
  }
  return condition.in.includes(String(actual)) ? 'matched' : 'ineligible';
}

export function collectMissingTriageQuestions(
  condition: PortalEligibilityCondition | undefined,
  answers: Readonly<Record<string, string | boolean | string[] | undefined>>,
): string[] {
  if (!condition) return [];
  const out = new Set<string>();
  const walk = (node: PortalEligibilityCondition) => {
    if ('all' in node) {
      for (const sub of node.all) walk(sub);
    } else if ('any' in node) {
      for (const sub of node.any) walk(sub);
    } else {
      const actual = Object.hasOwn(answers, node.question) ? answers[node.question] : undefined;
      if (actual === undefined || actual === '' || (Array.isArray(actual) && actual.length === 0)) {
        out.add(node.question);
      }
    }
  };
  walk(condition);
  return [...out];
}

function findTriggerMatches(procedure: PortalProcedureEntry, queryNorm: string): { matched: string[]; score: number } {
  if (!queryNorm) return { matched: [], score: 0 };
  const qBigrams = charBigrams(queryNorm);
  const matched: string[] = [];
  let score = 0;
  for (const trigger of procedure.triggers) {
    const tNorm = normalizeJa(trigger);
    if (!tNorm) continue;
    if (queryNorm.includes(tNorm) || tNorm.includes(queryNorm)) {
      matched.push(trigger);
      score += 5.0;
    } else {
      const sub = scoreTextMatch(queryNorm, qBigrams, trigger, 1.5);
      if (sub >= 1.5) {
        matched.push(trigger);
        score += sub;
      }
    }
  }
  const titleScore = scoreTextMatch(queryNorm, qBigrams, procedure.title, 2.0);
  if (titleScore >= 2.0) score += titleScore;
  return { matched: [...new Set(matched)], score };
}

export function evaluatePortalProcedures(
  portal: ProcedurePortalV1,
  triageAnswers: Readonly<Record<string, string | boolean | string[] | undefined>>,
  query = '',
): PortalProcedureEvaluation[] {
  const qNorm = normalizeJa(query);
  const evaluations: PortalProcedureEvaluation[] = portal.procedures.map((procedure) => {
    const status = evaluateEligibility(procedure.eligibility, triageAnswers);
    const missingQuestions = collectMissingTriageQuestions(procedure.eligibility, triageAnswers);
    const trigger = findTriggerMatches(procedure, qNorm);
    const statusWeight = status === 'matched' ? 100 : status === 'needs_input' ? 50 : 0;
    return {
      procedure,
      status,
      missingQuestions,
      triggerMatches: trigger.matched,
      score: statusWeight + trigger.score,
    };
  });
  evaluations.sort((a, b) => b.score - a.score);
  return evaluations;
}

/** Runs one closed-world consultation / triage turn strictly inside the portal. */
export function runPortalConciergeTurn(
  portal: ProcedurePortalV1,
  input: {
    query?: string;
    triageAnswers: Readonly<Record<string, string | boolean | string[] | undefined>>;
  },
): PortalConciergeReply {
  const query = (input.query ?? '').trim();
  const faqHits = query ? searchPortalFaqs(portal, query, 3) : [];
  const evaluations = evaluatePortalProcedures(portal, input.triageAnswers, query);
  const hasTriggerHit = evaluations.some((ev) => ev.triggerMatches.length > 0);
  const hasTriageProgress = Object.values(input.triageAnswers).some(
    (v) => v !== undefined && v !== '' && (!Array.isArray(v) || v.length > 0),
  );
  const outOfScope = Boolean(query) && faqHits.length === 0 && !hasTriggerHit && !hasTriageProgress;

  // Suggest up to 2 unanswered triage questions needed by relevant (or all non-ineligible) procedures.
  const qById = new Map(portal.triage_questions.map((q) => [q.id, q]));
  const candidateMissingIds: string[] = [];
  if (!outOfScope) {
    const prioritized = evaluations.filter((ev) => ev.status === 'needs_input'
      && (!query || ev.triggerMatches.length > 0 || faqHits.some((h) => h.faq.related_procedure_ids?.includes(ev.procedure.procedure_id))));
    const sourceEvals = prioritized.length > 0 ? prioritized : evaluations.filter((ev) => ev.status === 'needs_input');
    for (const ev of sourceEvals) {
      for (const qid of ev.missingQuestions) {
        if (!candidateMissingIds.includes(qid)) candidateMissingIds.push(qid);
      }
    }
  }
  const nextQuestions = candidateMissingIds
    .map((id) => qById.get(id))
    .filter((q): q is PortalTriageQuestion => Boolean(q))
    .slice(0, 2);

  const recommendations = outOfScope
    ? []
    : evaluations.filter((ev) => ev.status === 'matched' || (ev.status === 'needs_input' && ev.triggerMatches.length > 0));

  return {
    faqHits,
    nextQuestions,
    recommendations,
    outOfScope,
    ...(outOfScope ? { fallbackGuidance: portal.fallback_guidance } : {}),
  };
}

const CANONICAL_WALLET_CLAIM_ALIASES: Record<string, string[]> = {
  full_name: ['full_name', 'name'],
  family_name: ['family_name', 'full_name', 'name'],
  birth_date: ['birth_date', 'date_of_birth'],
  date_of_birth: ['date_of_birth', 'birth_date'],
  pre_disaster_address: ['resident_address', 'address', 'pre_disaster_address'],
  resident_address: ['resident_address', 'address', 'pre_disaster_address'],
  address: ['address', 'resident_address'],
};

/**
 * Extracts validated candidate prefill values for visible fields on `targetForm` from
 * Wallet claims, previous submissions in the same portal session, and triage answers.
 * Never mutates the form directly; callers must show a confirmation card before applying.
 */
export function extractSharedPrefillValues(
  targetForm: SpotFormV2,
  sources: {
    triageAnswers?: Readonly<Record<string, string | boolean | string[] | undefined>>;
    previousSubmissions?: ReadonlyArray<{ title: string; values: Readonly<Record<string, unknown>> }>;
    walletClaims?: Readonly<Record<string, string | number | boolean | undefined>>;
  },
  portal?: ProcedurePortalV1,
): SharedPrefillCandidate[] {
  const candidates: SharedPrefillCandidate[] = [];
  const seen = new Set<string>();
  const triageByPrefillKey = new Map<string, PortalTriageQuestion>();
  for (const q of portal?.triage_questions ?? []) {
    if (q.prefill_key) triageByPrefillKey.set(q.prefill_key, q);
  }
  const activeValues: Record<string, unknown> = {};

  for (const field of targetForm.fields) {
    if (!isRosterFieldVisible(field, activeValues)) continue;
    if (seen.has(field.id)) continue;

    // 1. Wallet claims (highest trust for identity fields)
    if (sources.walletClaims) {
      const lookupKeys = [
        ...(field.from_id_claim ? (CANONICAL_WALLET_CLAIM_ALIASES[field.from_id_claim] ?? [field.from_id_claim]) : []),
        ...(CANONICAL_WALLET_CLAIM_ALIASES[field.id] ?? []),
      ];
      let matchedValue: unknown;
      for (const key of lookupKeys) {
        if (Object.hasOwn(sources.walletClaims, key) && sources.walletClaims[key] !== undefined && sources.walletClaims[key] !== '') {
          matchedValue = sources.walletClaims[key];
          break;
        }
      }
      if (matchedValue !== undefined) {
        try {
          const validated = validateRosterFieldValue(field, matchedValue);
          if (validated !== undefined) {
            candidates.push({
              fieldId: field.id,
              label: field.label,
              value: validated,
              source: 'wallet',
              sourceLabel: 'ウォレット',
            });
            seen.add(field.id);
            activeValues[field.id] = validated;
            continue;
          }
        } catch {
          // Skip incompatible candidate values
        }
      }
    }

    // 2. Previous submissions in the same session (most recent wins)
    if (sources.previousSubmissions?.length) {
      for (let i = sources.previousSubmissions.length - 1; i >= 0; i--) {
        const prev = sources.previousSubmissions[i];
        if (!Object.hasOwn(prev.values, field.id) || prev.values[field.id] === undefined || prev.values[field.id] === '') {
          continue;
        }
        try {
          const validated = validateRosterFieldValue(field, prev.values[field.id]);
          if (validated !== undefined) {
            candidates.push({
              fieldId: field.id,
              label: field.label,
              value: validated,
              source: 'previous_submission',
              sourceLabel: `直前の申請（${prev.title}）`,
            });
            seen.add(field.id);
            activeValues[field.id] = validated;
            break;
          }
        } catch {
          // Skip incompatible candidate values
        }
      }
      if (seen.has(field.id)) continue;
    }

    // 3. Triage answers mapped via prefill_key
    if (sources.triageAnswers) {
      const tq = triageByPrefillKey.get(field.id);
      if (tq && Object.hasOwn(sources.triageAnswers, tq.id) && sources.triageAnswers[tq.id] !== undefined) {
        try {
          const validated = validateRosterFieldValue(field, sources.triageAnswers[tq.id]);
          if (validated !== undefined) {
            candidates.push({
              fieldId: field.id,
              label: field.label,
              value: validated,
              source: 'triage',
              sourceLabel: '事前相談の回答',
            });
            seen.add(field.id);
            activeValues[field.id] = validated;
          }
        } catch {
          // Skip incompatible candidate values
        }
      }
    }
  }
  return candidates;
}

/**
 * Generates an ephemeral, cryptographically signed synthetic disaster-response demo bundle
 * (`#demo=disaster-bcp`) exercising real COSE signing, verification, role_restricted sealing,
 * Wallet attribute prefill, and `accept_credentials` VC attachment flows completely locally.
 */
export async function createDisasterDemoPortalBundle(
  relayUrl: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<DisasterDemoPortalBundle> {
  const signing = await generateSigningKeyPair();
  const generalEnc = await generateEncryptionKeyPair('#enc-1');
  const medEnc = await generateEncryptionKeyPair('#enc-med');
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const expiresAt = nowSec + 30 * 86400;

  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: generalEnc.id, alg: generalEnc.alg, publicKeyJwk: generalEnc.publicJwk },
      { id: medEnc.id, alg: medEnc.alg, role: 'medical_officer', publicKeyJwk: medEnc.publicJwk },
    ],
    relays: [{ url: relayUrl, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 30 * 86400,
  });

  const shelterFormDef: Omit<SpotFormV2, 'schema' | 'receiverDid'> = {
    id: 'shelter-evacuee-bcp-v1-intake',
    rosterId: 'demo-shelter-evacuee-bcp-v1',
    title: '避難所チェックイン（入所・要配慮・安否登録）',
    relay: relayUrl,
    procedure: {
      id: 'shelter-evacuee-bcp-v1',
      version: '1.0.0',
      guidance: {
        overview: '避難所の入所受付、物資配給、安否確認、要配慮者支援のための登録です。',
        purpose: '避難所の名簿作成、物資の適正配給、救護班による医療・福祉支援に使います。',
        instructions: '氏名・避難区分・安否公開同意を入力してください。ウォレットから基本情報を自動入力できます。',
        contact: '架空モデル市 避難所受付スタッフ・災害対策本部（デモ）',
        faq: [
          {
            question: 'DV 等支援措置の対象ですが登録して大丈夫ですか？',
            answer: '安否照会への公開同意で「支援措置（厳格非公開）」を選ぶと、外部からの安否照会リストから自動的に除外されます。',
          },
          {
            question: '持病や服薬のメモは一般の受付スタッフにも見えますか？',
            answer: 'いいえ。救護班専用の鍵で個別に暗号化されるため、一般の受付スタッフ端末には表示されません。',
          },
        ],
      },
    },
    fields: [
      { id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general', input_hint: 'name', from_id_claim: 'full_name' },
      { id: 'birth_date', label: '生年月日', type: 'date', required: false, sensitivity: 'general', from_id_claim: 'birth_date' },
      { id: 'pre_disaster_address', label: '被災前住所', type: 'text', required: false, sensitivity: 'general', from_id_claim: 'pre_disaster_address', input_help: '分かる範囲で入力してください（任意）。' },
      {
        id: 'shelter_type',
        label: '避難区分',
        type: 'select',
        options: ['避難所内', '車中泊', '在宅避難', '親戚宅', '福祉避難所'],
        required: true,
        sensitivity: 'general',
      },
      { id: 'contact_phone', label: '連絡先電話番号（任意）', type: 'text', required: false, sensitivity: 'general', input_hint: 'tel' },
      {
        id: 'consent_safety_disclosure',
        label: '安否照会への公開同意',
        type: 'select',
        options: ['公開可', '非公開', '支援措置（厳格非公開）'],
        required: true,
        sensitivity: 'general',
        input_help: '支援措置対象の方は「支援措置（厳格非公開）」を選択してください。',
      },
      {
        id: 'medical_notes',
        label: '持病・服薬・医療配慮（救護班限定）',
        type: 'textarea',
        required: false,
        sensitivity: 'restricted',
        allowed_roles: ['medical_officer'],
        input_help: '救護班専用の鍵で暗号化されます。一般スタッフには開示されません。',
      },
    ],
    allowReplyChannel: true,
    allowProxy: true,
    allowOid4vp: true,
    expiresAt,
  };

  const risaiFormDef: Omit<SpotFormV2, 'schema' | 'receiverDid'> = {
    id: 'risai-shomei-field-v2-intake',
    rosterId: 'demo-risai-shomei-field-v2',
    title: '罹災証明書 交付申請',
    relay: relayUrl,
    procedure: {
      id: 'risai-shomei-field-v2',
      version: '2.0.0',
      guidance: {
        overview: '被災した住家の世帯主、同一世帯員、または代理人が罹災証明書の交付を申請できます。',
        purpose: '住家の被害程度を公的に証明する罹災証明書の発行申請を受け付けます。',
        instructions: '避難所登録やウォレットの基本情報を引き継げます。被害認定方式を選ぶと必要な入力欄が表示されます。',
        documents: '本人確認書類（マイナンバーカード等）。自己判定方式の場合は被害状況写真をご用意ください。',
        contact: '架空モデル市 資産税課・災害証明担当（デモ）',
        faq: [
          {
            question: '自己判定方式とは何ですか？',
            answer: '明らかに一部損壊（準半壊に至らない）で早期交付を希望する場合に、写真提出で判定する方式です。',
          },
        ],
      },
    },
    fields: [
      { id: 'applicant_type', label: '申請者の区分', type: 'select', options: ['本人（世帯主）', '同一世帯員', '代理人（委任状あり）'], required: true, sensitivity: 'general' },
      { id: 'full_name', label: '被災世帯主の氏名', type: 'text', required: true, sensitivity: 'general', input_hint: 'name', from_id_claim: 'full_name' },
      { id: 'birth_date', label: '世帯主の生年月日', type: 'date', required: true, sensitivity: 'general', from_id_claim: 'birth_date' },
      { id: 'pre_disaster_address', label: '被災住家の所在地', type: 'text', required: true, sensitivity: 'general', from_id_claim: 'pre_disaster_address' },
      { id: 'disaster_name', label: '災害名', type: 'text', required: true, sensitivity: 'general', input_help: '例: 令和8年台風第10号（デモ）' },
      { id: 'disaster_date', label: '被災日', type: 'date', required: true, sensitivity: 'general' },
      { id: 'contact_phone', label: '連絡先電話番号（任意）', type: 'text', required: false, sensitivity: 'general', input_hint: 'tel' },
      {
        id: 'assessment_method',
        label: '被害認定の希望方式',
        type: 'select',
        options: ['現地調査を希望', '自己判定方式（一部損壊・写真提出）'],
        required: true,
        sensitivity: 'general',
      },
      {
        id: 'damage_photos',
        label: '被害状況写真（デモ用・端末内暗号化）',
        type: 'file',
        accept: ['image/jpeg', 'image/png', 'image/webp'],
        storage_mode: 'inline',
        max_file_bytes: 262_144,
        required: true,
        sensitivity: 'general',
        visible_when: { field: 'assessment_method', equals: '自己判定方式（一部損壊・写真提出）' },
        input_help: '評価用デモのため最大256KBのインライン暗号化添付として扱います。',
      },
      { id: 'damage_summary', label: '被害状況の概要（任意）', type: 'textarea', required: false, sensitivity: 'general', input_help: '屋根瓦の落下、床上浸水高さなど具体的な状況を記入してください。' },
    ],
    allowReplyChannel: true,
    allowProxy: true,
    allowOid4vp: true,
    expiresAt,
  };

  const reliefFormDef: Omit<SpotFormV2, 'schema' | 'receiverDid'> = {
    id: 'disaster-relief-benefit-demo-v1-intake',
    rosterId: 'demo-disaster-relief-benefit-v1',
    title: '被災者支援・減免申請（証明書添付デモ）',
    relay: relayUrl,
    procedure: {
      id: 'disaster-relief-benefit-demo-v1',
      version: '1.0.0',
      guidance: {
        overview: '交付済みの罹災証明書を添えて、義援金・減免・応急修理支援をまとめて申請できます。',
        purpose: '罹災証明書に基づく支援制度・減免措置の審査および案内連絡に使います。',
        instructions: '「罹災証明書」欄ではウォレット内のデジタル証明書を最小開示で添付するか、紙の証明書の写真・PDFを添付してください。',
        documents: '罹災証明書（デジタル証明書 VC または写真・PDF）',
        contact: '架空モデル市 被災者生活再建支援室（デモ）',
      },
    },
    fields: [
      { id: 'full_name', label: '申請者氏名', type: 'text', required: true, sensitivity: 'general', input_hint: 'name', from_id_claim: 'full_name' },
      { id: 'pre_disaster_address', label: '被災住家の所在地', type: 'text', required: true, sensitivity: 'general', from_id_claim: 'pre_disaster_address' },
      {
        id: 'disaster_certificate',
        label: '罹災証明書',
        type: 'file',
        accept: ['application/pdf', 'image/jpeg', 'image/png'],
        storage_mode: 'inline',
        max_file_bytes: 262_144,
        required: true,
        sensitivity: 'general',
        input_help: 'ウォレットに交付済みの罹災証明 VC がある場合はそのまま引き出せます。',
        accept_credentials: [
          {
            label: '罹災証明書（デジタル証明書）',
            formats: ['dc+sd-jwt', 'mso_mdoc'],
            vct: 'https://send.sorane.dev/vct/disaster-certificate/v1',
            doctype: 'dev.sorane.disaster-certificate.1',
            required_claims: ['certificate_no', 'issuing_municipality', 'damage_level'],
            optional_claims: ['disaster_name', 'disaster_date', 'holder_name', 'dwelling_address'],
          },
        ],
      },
      {
        id: 'support_menu',
        label: '希望する支援メニュー',
        type: 'select',
        options: ['義援金・見舞金', '市税・国保料の減免', '応急修理の支援'],
        required: true,
        sensitivity: 'general',
      },
    ],
    allowReplyChannel: true,
    allowProxy: false,
    allowOid4vp: true,
    expiresAt,
  };

  const signedShelter = await createSignedSpotFormV2(shelterFormDef, signing);
  const signedRisai = await createSignedSpotFormV2(risaiFormDef, signing);
  const signedRelief = await createSignedSpotFormV2(reliefFormDef, signing);

  const portalDef: Omit<ProcedurePortalV1, 'schema' | 'organizer_did'> = {
    portal_id: DISASTER_DEMO_PORTAL_ID,
    version: '1.0.0',
    title: '架空モデル市 災害支援・手続き窓口（デモ）',
    organizer_name: '架空モデル市 災害対策本部（評価用デモ）',
    welcome_message: '災害時の避難所登録や罹災証明書、支援手続きについてご相談いただけます。この窓口の案内と手続きの範囲でお答えします。',
    quick_prompts: [
      '避難所に行きたい',
      '自宅が浸水した・罹災証明書が欲しい',
      '持病やDV支援措置の保護は？',
      '罹災証明で支援を申請したい',
    ],
    fallback_guidance: {
      out_of_scope_message: 'この窓口は「架空モデル市 災害支援・手続き窓口（デモ）」の案内・申請の範囲でお答えしています。対象外のご相談は代表窓口または国の共通行政FAQをご確認ください。',
      contact_label: '架空モデル市 代表窓口（デモ）',
      contact_phone: '03-0000-0000',
      external_faq_url: 'https://faq.sorane.dev/',
    },
    triage_questions: [
      {
        id: 'stay_location',
        prompt: '現在・今後の避難状況に最も近いものを教えてください。',
        type: 'select',
        options: ['避難所を利用する', '在宅・車中泊・親戚宅', '今は避難していない'],
      },
      {
        id: 'has_house_damage',
        prompt: 'ご自宅（住家）に浸水や損壊などの被害がありますか？',
        type: 'boolean',
      },
    ],
    procedures: [
      {
        procedure_id: 'shelter-evacuee-bcp-v1',
        title: '避難所チェックイン',
        summary: '避難所の入所受付、要配慮事項の申告（救護班限定暗号化）、安否公開同意の登録を行います。',
        estimated_minutes: 3,
        form_ref: { kind: 'inline_spot_v2', value: signedShelter.signedFormToken },
        triggers: ['避難所', 'チェックイン', '入所', '避難', '名簿', 'dv', '支援措置', '持病', '服薬', '医療', '安否', '物資'],
        eligibility: {
          question: 'stay_location',
          in: ['避難所を利用する', '在宅・車中泊・親戚宅'],
        },
        match_reason: '避難所利用または在宅避難等の登録対象です。持病情報は救護班限定鍵で暗号化されます。',
        ineligible_reason: '現在避難の予定がないため、避難所チェックインは不要です。',
        related_faq_ids: ['faq-shelter-checkin', 'faq-shelter-dv', 'faq-shelter-medical'],
        shared_prefill_keys: ['full_name', 'birth_date', 'pre_disaster_address', 'contact_phone'],
        wallet_hints: ['マイナンバーカード（氏名・生年月日・住所の自動転記）'],
      },
      {
        procedure_id: 'risai-shomei-field-v2',
        title: '罹災証明書 交付申請',
        summary: '住家の被害程度を公的に証明する罹災証明書の交付申請です。避難所登録の情報を引き継げます。',
        estimated_minutes: 5,
        form_ref: { kind: 'inline_spot_v2', value: signedRisai.signedFormToken },
        triggers: ['罹災証明', 'り災証明', '浸水', '損壊', '屋根', '被害', '写真', '自己判定', '家', '自宅'],
        eligibility: {
          question: 'has_house_damage',
          equals: true,
        },
        match_reason: '住家に被害があるため、罹災証明書の交付申請対象です。',
        ineligible_reason: '住家被害がない場合は罹災証明書の申請は不要です。',
        related_faq_ids: ['faq-risai-overview', 'faq-risai-photo'],
        shared_prefill_keys: ['full_name', 'birth_date', 'pre_disaster_address', 'contact_phone'],
        wallet_hints: ['マイナンバーカード（氏名・生年月日・住所の自動転記）'],
      },
      {
        procedure_id: 'disaster-relief-benefit-demo-v1',
        title: '被災者支援・減免申請（証明書添付デモ）',
        summary: '交付済みの罹災証明書（デジタル証明書 VC または写真・PDF）を添付して支援メニューを申請します。',
        estimated_minutes: 3,
        form_ref: { kind: 'inline_spot_v2', value: signedRelief.signedFormToken },
        triggers: ['支援', '減免', '義援金', '見舞金', '応急修理', '証明書を添付', '罹災証明で支援'],
        eligibility: {
          question: 'has_house_damage',
          equals: true,
        },
        match_reason: '住家被害があり、罹災証明書のデジタル添付（VC 引き出し）による支援申請を体験できます。',
        ineligible_reason: '住家被害がない場合は対象外です。',
        related_faq_ids: ['faq-vc-reuse', 'faq-risai-overview'],
        shared_prefill_keys: ['full_name', 'pre_disaster_address'],
        wallet_hints: ['罹災証明書 VC（ウォレット添付）'],
      },
    ],
    faqs: [
      {
        id: 'faq-shelter-checkin',
        question: '避難所に着いたら最初に何をすればいいですか？',
        answer: '避難所チェックイン（氏名・避難区分・安否公開同意）をオンラインまたはオフライン QR で登録します。受付後は物資配給等に使える避難所パス（VC）を発行できます。',
        keywords: ['避難所', 'チェックイン', '入所', '受付', '最初', '手続き'],
        category: '避難所',
        related_procedure_ids: ['shelter-evacuee-bcp-v1'],
        contact: { label: '架空モデル市 避難所運営班（デモ）', phone: '03-0000-0001', hours: '24時間（災害時）' },
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-shelter-dv',
        question: 'DV 等支援措置の対象ですが登録して大丈夫ですか？',
        answer: '安否照会への公開同意で「支援措置（厳格非公開）」を選ぶと、外部からの安否照会リストから自動的に除外されます。',
        keywords: ['DV', '支援措置', '非公開', '安否', 'プライバシー'],
        category: '避難所',
        related_procedure_ids: ['shelter-evacuee-bcp-v1'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-shelter-medical',
        question: '持病や服薬の情報は一般の受付スタッフにも見えますか？',
        answer: 'いいえ。救護班専用の鍵（medical_officer）で個別に暗号化されるため、一般受付端末やマスク済み CSV には表示されません。',
        keywords: ['持病', '服薬', 'アレルギー', '医療', '救護班', '暗号化'],
        category: '避難所',
        related_procedure_ids: ['shelter-evacuee-bcp-v1'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-risai-overview',
        question: '罹災証明書は誰がどうやって申請できますか？',
        answer: '被災した住家の世帯主、同一世帯員、または委任を受けた代理人が申請できます。マイナンバーカード等の本人確認書類（ウォレット）から基本情報を自動入力できます。',
        keywords: ['罹災証明', 'り災証明', '対象', '申請方法', '本人確認'],
        category: '罹災証明書',
        related_procedure_ids: ['risai-shomei-field-v2'],
        contact: { label: '架空モデル市 資産税課・災害証明担当（デモ）', phone: '03-0000-0002', hours: '8:30〜17:15' },
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-risai-photo',
        question: '自己判定方式と被害写真の撮影ポイントを教えてください。',
        answer: '明らかに一部損壊（準半壊に至らない）で早期交付を希望する場合は「自己判定方式」を選び、建物全景と損壊・浸水箇所の写真を添付します。写真は端末内で暗号化してから送信します。',
        keywords: ['自己判定', '写真', '撮影', '一部損壊', '浸水', '屋根'],
        category: '罹災証明書',
        related_procedure_ids: ['risai-shomei-field-v2'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-vc-reuse',
        question: '交付された証明書（避難所パス・罹災証明）はどう使えますか？',
        answer: '端末内ウォレットに保管でき、後の被災者支援・減免申請などで必要な項目だけを選んでデジタル添付できます。',
        keywords: ['ウォレット', 'VC', 'デジタル証明書', '再利用', '減免', '支援', '義援金'],
        category: '支援・減免',
        related_procedure_ids: ['disaster-relief-benefit-demo-v1', 'risai-shomei-field-v2'],
        updated_at: '2026-12-30',
      },
    ],
    issued_at: nowSec,
    expires_at: expiresAt,
  };

  const { signedPortalToken, portalId } = await createSignedProcedurePortal(portalDef, signing);
  // Self-verify through the exact same fail-closed loader path used for real portals.
  const portal = await openSignedProcedurePortal(signedPortalToken, organizerDid, nowSec);
  const organizerCode = await spotOrganizerCode(organizerDid);

  return {
    portal,
    signedPortalToken,
    portalId,
    organizerCode,
    organizerDid,
    manifest,
    formsByProcedureId: {
      'shelter-evacuee-bcp-v1': { form: signedShelter.form, formSha256: signedShelter.formSha256, manifest },
      'risai-shomei-field-v2': { form: signedRisai.form, formSha256: signedRisai.formSha256, manifest },
      'disaster-relief-benefit-demo-v1': { form: signedRelief.form, formSha256: signedRelief.formSha256, manifest },
    },
    syntheticKeys: {
      signing,
      generalEncryption: { privateJwk: generalEnc.privateJwk },
      medicalEncryption: { privateJwk: medEnc.privateJwk },
      roleEncryption: { medical_officer: { privateJwk: medEnc.privateJwk } },
    },
  };
}

/**
 * Generates an ephemeral, cryptographically signed Sorane Project Contributor Onboarding demo bundle
 * (`#demo=sorane-onboarding`) pairing a comprehensive 12-FAQ corpus grounded in `architecture.md`,
 * `ADR-0001`, and `SORANE-SEC-STD` with minimal-disclosure My Number Card verification (no 12-digit
 * Individual Number collected), `membership_officer` role encryption, GitHub registration, and
 * `sorane-contributor-v1` VC attachment for committer key requests.
 */
export async function createSoraneOnboardingDemoPortalBundle(
  relayUrl: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<DemoPortalBundle> {
  const signing = await generateSigningKeyPair();
  const generalEnc = await generateEncryptionKeyPair('#enc-1');
  const membershipEnc = await generateEncryptionKeyPair('#enc-membership');
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const expiresAt = nowSec + 30 * 86400;

  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: generalEnc.id, alg: generalEnc.alg, publicKeyJwk: generalEnc.publicJwk },
      { id: membershipEnc.id, alg: membershipEnc.alg, role: 'membership_officer', publicKeyJwk: membershipEnc.publicJwk },
    ],
    relays: [{ url: relayUrl, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 30 * 86400,
  });

  const onboardingFormDef: Omit<SpotFormV2, 'schema' | 'receiverDid'> = {
    id: 'sorane-contributor-onboarding-v1-intake',
    rosterId: 'demo-sorane-contributor-onboarding-v1',
    title: 'Sorane Project 参加登録・本人確認（GitHub 連携）',
    relay: relayUrl,
    procedure: {
      id: 'sorane-contributor-onboarding-v1',
      version: '1.0.0',
      guidance: {
        overview: 'Sorane Project へ参加・コントリビュートするための初回登録です。マイナンバーカード等の最小属性による本人確認と GitHub アカウントの申告を受け付けます。',
        purpose: 'なりすまし防止の本人確認、GitHub ハンドル確認、および Contributor 証明書（VC）発行に使います。12桁の個人番号は収集しません。',
        instructions: '氏名・生年月日はウォレットから引き出せます。実名情報は membership_officer 鍵のみで暗号化され、公開の場や VC には出ません。',
        documents: 'マイナンバーカードまたは OS ウォレット（氏名・生年月日のみ。個人番号不要）',
        contact: 'Sorane Project 運営事務局（https://github.com/sorane-dev/sorane）',
        faq: [
          {
            question: 'マイナンバーカードの個人番号（12桁）は収集しますか？',
            answer: 'いいえ。OSS 参加には番号法上の利用目的がないため、12桁の個人番号は一切要求・収集しません。',
          },
          {
            question: '実名が GitHub や公開リポジトリに表示されますか？',
            answer: 'いいえ。氏名・生年月日は membership_officer 専用鍵で暗号化され、交付される Contributor VC にも GitHub ハンドルと承認ロールのみが含まれます。',
          },
        ],
      },
    },
    fields: [
      {
        id: 'full_name',
        label: '氏名（本人確認用・担当限定）',
        type: 'text',
        required: true,
        sensitivity: 'restricted',
        allowed_roles: ['membership_officer'],
        input_hint: 'name',
        from_id_claim: 'full_name',
        input_help: '本人確認担当（membership_officer）のみ復号可能な暗号化で保護されます。',
      },
      {
        id: 'birth_date',
        label: '生年月日（本人確認用・担当限定）',
        type: 'date',
        required: true,
        sensitivity: 'restricted',
        allowed_roles: ['membership_officer'],
        from_id_claim: 'birth_date',
        input_help: '本人確認担当（membership_officer）のみ復号可能な暗号化で保護されます。',
      },
      {
        id: 'github_handle',
        label: 'GitHub アカウント名',
        type: 'text',
        required: true,
        sensitivity: 'general',
        input_help: '@ なしの GitHub ユーザー名を入力してください（例: octocat）。',
      },
      {
        id: 'github_ownership_proof',
        label: 'GitHub 所有証明（OAuth PKCE・任意）',
        type: 'file',
        required: false,
        sensitivity: 'general',
        accept: ['application/json'],
        storage_mode: 'inline',
        max_file_bytes: 262_144,
        input_help: 'チャット内の「GitHub で所有を確認する」から発行した idp_verified 署名を添付できます（トークンは保存・送信されません）。',
        accept_credentials: [
          {
            label: 'GitHub アカウント所有証明（idp_verified）',
            formats: ['dc+sd-jwt'],
            vct: GITHUB_OWNERSHIP_VCT,
            required_claims: ['github_login', 'alias_key', 'trust_level'],
            optional_claims: ['github_user_id'],
          },
        ],
      },
      {
        id: 'contribution_roles',
        label: '希望する関わり方',
        type: 'multiselect',
        options: ['コード・PR 貢献', 'ドキュメント・翻訳', 'セキュリティ検証・レビュー', '設計・ADR 議論', 'フォント・文字（moji）'],
        required: true,
        sensitivity: 'general',
      },
      {
        id: 'target_repos',
        label: '興味のあるリポジトリ',
        type: 'multiselect',
        options: ['sorane', 'trust / pdf / xml', 'mark / typeset / font', 'send', 'faq / sites', 'mikaki / moji', 'docs'],
        required: true,
        sensitivity: 'general',
      },
      {
        id: 'agree_license_cleanroom',
        label: 'ライセンス・Clean-room 方針への同意',
        type: 'boolean',
        required: true,
        sensitivity: 'general',
        input_help: 'Layer 0–2 の MIT OR Apache-2.0・Clean-room 方針および docs（AGPL-3.0-only）との一方向依存境界に同意しますか？',
      },
      {
        id: 'agree_sec_std',
        label: 'セキュアコーディング基準への同意',
        type: 'boolean',
        required: true,
        sensitivity: 'general',
        input_help: 'SORANE-SEC-STD（unsafe 禁止・Strict-CSP・ゼロ innerHTML・最小権限）を遵守することに同意しますか？',
      },
      {
        id: 'public_key_note',
        label: '事前共有メモ・自己紹介（任意）',
        type: 'textarea',
        required: false,
        sensitivity: 'general',
        input_help: '事前に共有したい SSH / ML-DSA 公開鍵や自己紹介があれば記入してください（任意）。',
      },
    ],
    allowReplyChannel: true,
    allowProxy: false,
    allowOid4vp: true,
    expiresAt,
  };

  const committerFormDef: Omit<SpotFormV2, 'schema' | 'receiverDid'> = {
    id: 'sorane-committer-key-v1-intake',
    rosterId: 'demo-sorane-committer-key-v1',
    title: 'Sorane コミッタ権限・リリース署名鍵の登録申請',
    relay: relayUrl,
    procedure: {
      id: 'sorane-committer-key-v1',
      version: '1.0.0',
      guidance: {
        overview: '承認済みの Sorane Contributor 証明書（VC）を添付して、リポジトリのコミッタ権限やリリース署名鍵の登録を申請します。',
        purpose: '保護ブランチ運用・署名検証・SLSA Build L3 リリース用の公開鍵ピン登録に使います。',
        instructions: 'ウォレットの Contributor 証明書（VC）を添付すると、実名を再提出せずに参加資格と GitHub ハンドルを最小開示で証明できます。',
        documents: 'Sorane Contributor 証明書（VC）および登録する公開鍵（秘密鍵は絶対に入力しないでください）',
        contact: 'Sorane Project リリース・セキュリティ担当（https://github.com/sorane-dev/sorane）',
      },
    },
    fields: [
      {
        id: 'contributor_vc',
        label: 'Sorane Contributor 証明書（VC）',
        type: 'file',
        required: true,
        sensitivity: 'general',
        accept: ['application/json', 'application/pdf'],
        storage_mode: 'inline',
        max_file_bytes: 262_144,
        input_help: 'ウォレット内の Contributor 証明書（VC）を最小開示で添付できます。',
        accept_credentials: [
          {
            label: 'Sorane Contributor 証明書（VC）',
            formats: ['dc+sd-jwt', 'mso_mdoc'],
            vct: 'https://send.sorane.dev/vct/sorane-contributor/v1',
            doctype: 'dev.sorane.contributor.1',
            required_claims: ['github_login', 'role'],
            optional_claims: ['admitted_at', 'target_repos'],
          },
        ],
      },
      {
        id: 'github_handle',
        label: 'GitHub アカウント名',
        type: 'text',
        required: true,
        sensitivity: 'general',
        input_help: '@ なしの GitHub ユーザー名を入力してください。',
      },
      {
        id: 'target_repo',
        label: '担当対象リポジトリ',
        type: 'select',
        options: ['sorane', 'trust', 'pdf', 'xml', 'mark', 'typeset', 'send', 'faq', 'sites', 'mikaki', 'moji', 'docs'],
        required: true,
        sensitivity: 'general',
      },
      {
        id: 'key_kind',
        label: '登録する鍵の種類',
        type: 'select',
        options: ['SSH (ed25519 / sk-ed25519)', 'ML-DSA-87 / PQC リリース鍵', 'did:jwk (soraneSend Anchor DID)'],
        required: true,
        sensitivity: 'general',
      },
      {
        id: 'signing_public_key',
        label: '署名用公開鍵',
        type: 'textarea',
        required: true,
        sensitivity: 'general',
        input_help: '公開鍵のみ貼り付けてください（秘密鍵は絶対に貼り付けないでください）。',
      },
      {
        id: 'justification',
        label: '申請理由・実績メモ（任意）',
        type: 'textarea',
        required: false,
        sensitivity: 'general',
        input_help: '対象リポジトリでの PR・レビュー実績や利用目的を記入してください（任意）。',
      },
    ],
    allowReplyChannel: true,
    allowProxy: false,
    allowOid4vp: true,
    expiresAt,
  };

  const signedOnboarding = await createSignedSpotFormV2(onboardingFormDef, signing);
  const signedCommitter = await createSignedSpotFormV2(committerFormDef, signing);

  const portalDef: Omit<ProcedurePortalV1, 'schema' | 'organizer_did'> = {
    portal_id: SORANE_ONBOARDING_DEMO_PORTAL_ID,
    version: '1.0.0',
    title: 'Sorane Project 参加・なんでも案内窓口（デモ）',
    organizer_name: 'Sorane Project 運営事務局（評価用デモ）',
    welcome_message: 'Sorane Project の設計・ライセンス・セキュアコーディング基準（SORANE-SEC-STD）・PQC・各リポジトリ構成・参加手続きまでお気軽にご質問ください。',
    quick_prompts: [
      'Sorane Project について教えて',
      'セキュアコーディング基準とライセンス方針は？',
      'マイナンバーカードとGitHub登録の流れは？',
      'コミッタ権限・署名鍵を登録したい',
    ],
    fallback_guidance: {
      out_of_scope_message: 'この窓口では Sorane Project の設計・規約・参加手続きをご案内しています。最新の仕様書や個別 Issue は公式リポジトリまたは公式サイトをご確認ください。',
      contact_label: 'Sorane Project（GitHub）',
      external_faq_url: 'https://sorane.dev/',
    },
    triage_questions: [
      {
        id: 'participation_goal',
        prompt: 'どのような目的でご利用ですか？',
        type: 'select',
        options: ['はじめて参加登録・コントリビュートしたい', 'コミッタ権限・署名鍵を登録したい', 'まず Sorane について知りたい'],
      },
      {
        id: 'has_contributor_vc',
        prompt: 'すでに Sorane Contributor 証明書（VC）をお持ちですか？',
        type: 'boolean',
      },
    ],
    procedures: [
      {
        procedure_id: 'sorane-contributor-onboarding-v1',
        title: 'Sorane Project 参加登録・本人確認（GitHub 連携）',
        summary: 'マイナンバーカードの最小属性（個人番号非収集）と GitHub アカウントで参加登録します。',
        estimated_minutes: 3,
        form_ref: { kind: 'inline_spot_v2', value: signedOnboarding.signedFormToken },
        triggers: ['参加', 'オンボーディング', '登録', 'コントリビュート', 'contributor', 'github', 'マイナンバー', '本人確認', '加入', 'はじめたい'],
        eligibility: {
          any: [
            { question: 'participation_goal', equals: 'はじめて参加登録・コントリビュートしたい' },
            { question: 'has_contributor_vc', equals: false },
          ],
        },
        match_reason: 'はじめての参加登録または Contributor 証明書（VC）未取得のため対象です。',
        ineligible_reason: 'すでに Contributor 証明書をお持ちの場合は鍵登録手続きへ進めます。',
        related_faq_ids: ['faq-sorane-onboarding-flow', 'faq-sorane-mynumber-privacy', 'faq-sorane-github-binding'],
        shared_prefill_keys: ['github_handle'],
        wallet_hints: ['マイナンバーカード（氏名・生年月日のみ・個人番号不要）'],
      },
      {
        procedure_id: 'sorane-committer-key-v1',
        title: 'Sorane コミッタ権限・リリース署名鍵の登録申請',
        summary: 'Contributor 証明書（VC）を添付して、SSH / ML-DSA-87 / did:jwk 公開鍵の登録を申請します。',
        estimated_minutes: 3,
        form_ref: { kind: 'inline_spot_v2', value: signedCommitter.signedFormToken },
        triggers: ['コミッタ', 'committer', '署名鍵', '公開鍵', 'リリース鍵', 'ssh', 'ml-dsa', 'メンテナ', '権限', '鍵登録'],
        eligibility: {
          any: [
            { question: 'participation_goal', equals: 'コミッタ権限・署名鍵を登録したい' },
            { question: 'has_contributor_vc', equals: true },
          ],
        },
        match_reason: 'コミッタ権限・署名鍵の登録申請または Contributor 証明書保有者の手続きです。',
        ineligible_reason: '先に「参加登録・本人確認」で Contributor 証明書（VC）を取得してください。',
        related_faq_ids: ['faq-sorane-contributor-vc', 'faq-sorane-pqc-supply-chain'],
        shared_prefill_keys: ['github_handle'],
        wallet_hints: ['Sorane Contributor 証明書（VC ウォレット添付）'],
      },
    ],
    faqs: [
      {
        id: 'faq-sorane-overview',
        question: 'Sorane Project とは何ですか？',
        answer: 'docs（soraneDocs）に依存せず単独で完結する AI ネイティブ文書・トラスト環境を構築するオープンソースプロジェクトです。Git 管理の Markdown / OKF / Lawtext / 構造化フォームを一次ソースに、決定的な PDF/A・EPUB 3.3・Strict-CSP Web・検証済み署名・E2E 暗号化配送まで 17 リポジトリ・4 層で統合します。',
        keywords: ['sorane', '概要', '全体像', 'プロジェクト', '17リポジトリ', '目的', 'ビジョン'],
        category: 'プロジェクト概要',
        source_url: 'https://sorane.dev/',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-layers',
        question: 'リポジトリの 4 層構成と役割分担を教えてください。',
        answer: 'Layer 0 は Pure-Rust / Sans-IO / Wasm コア（trust, pdf, xml, mark, typeset, font, okfc）。Layer 1 はドメイン基盤・公開サービス（send, mikaki, sites, moji, sorane.dev, faq, pp2026, pqc）。Layer 2 は統一 CLI / MCP / Studio を収める sorane。下流の docs（soraneDocs）は ibisOffice フォークで OOXML/GPUI 編集を担い、コアを一方向で消費します。',
        keywords: ['構成', 'アーキテクチャ', 'レイヤ', 'layer', 'trust', 'pdf', 'xml', 'mark', 'typeset', 'docs', 'リポジトリ'],
        category: 'アーキテクチャ',
        source_url: 'https://github.com/sorane-dev/sorane/blob/main/docs/architecture.md',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-license',
        question: 'ライセンスと Clean-room 境界の方針（ADR-0001）は？',
        answer: 'Layer 0–2 のコアリポジトリはすべて MIT OR Apache-2.0 の Clean-room 実装です。一方 sorane-dev/docs は ibisOffice フォークのため AGPL-3.0-only（Powered by ibisOffice 表示義務あり）です。依存方向は必ず docs からコアへの一方向とし、AGPL / CLA 共同著作コードをコアへコピーすることは禁止されています。',
        keywords: ['ライセンス', 'license', 'clean-room', 'クリーンルーム', 'agpl', 'mit', 'apache', 'cla', 'adr', 'adr-0001', 'ibisoffice'],
        category: 'ガバナンス・規約',
        source_url: 'https://github.com/sorane-dev/sorane/blob/main/docs/adr/0001-ecosystem-boundaries-and-docs-separation.md',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-sec-std',
        question: 'セキュアコーディング基準（SORANE-SEC-STD）の要点は何ですか？',
        answer: 'Rust（Layer 0–2）は #![forbid(unsafe_code)]、非テストの unwrap/expect/panic 禁止、Sans-IO、定数時間比較、線形時間正規表現、clippy -D warnings を必須とします。Browser/Wasm UI は innerHTML/outerHTML/eval 全面禁止・Strict-CSP・URL 検証を徹底し、SARIF 2.1.0・ファジング・Lean 4 形式検証・OWASP Agentic 防御と統合します。',
        keywords: ['セキュリティ', 'セキュアコーディング', 'sorane-sec-std', '規約', 'unsafe', 'innerhtml', 'csp', 'sans-io', 'sarif', 'lean', 'owasp', 'rust'],
        category: 'セキュリティ基準',
        source_url: 'https://github.com/sorane-dev/sorane/blob/main/docs/security/spec-suite.toml',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-pqc-supply-chain',
        question: 'PQC（耐量子暗号）とサプライチェーン保全はどうなっていますか？',
        answer: 'soraneSend を中心に X-Wing（ML-KEM-768 + X25519）・ML-KEM-1024・ML-DSA-65/87・SLH-DSA による暗号アジリティーと Fire Drill を実装しています。リリースは SLSA Build L3・GitHub Artifact Attestations・CycloneDX 1.6 の SBOM/CBOM/EU CRA VEX を伴い、ML-DSA-87 公開鍵ピンによる検証を整備しています。',
        keywords: ['pqc', '耐量子', '暗号', 'x-wing', 'ml-kem', 'ml-dsa', 'slh-dsa', 'slsa', 'sbom', 'cbom', 'vex', 'サプライチェーン', 'fire drill'],
        category: 'セキュリティ基準',
        related_procedure_ids: ['sorane-committer-key-v1'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-send',
        question: 'soraneSend はどのような仕組みの基盤ですか？',
        answer: '暗号アジリティとケイパビリティベースの分散文書配送基盤です。COSE Sign-then-Encrypt 封筒、3 層 did:jwk Social Graph（Anchor / Pairwise / Thread）、OID4VP/mdoc・SD-JWT VC、オフライン QR 受付（soraneSpot）、AI エージェント委任（Profile E・MCP）、そしてこの URL スコープ型対話窓口を備えます。',
        keywords: ['send', 'soranesend', 'cose', 'did', 'oid4vp', 'mdoc', 'sd-jwt', 'spot', 'mcp', '配送', 'e2ee'],
        category: '主要コンポーネント',
        source_url: 'https://send.sorane.dev/',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-faq-sites',
        question: 'soraneSites と faq.sorane.dev の特徴は何ですか？',
        answer: 'soraneSites は OKF ネイティブの静的サイト生成（SSG）基盤で、SHA-384 viewer 真正性検証などを備えます。faq.sorane.dev は府省庁の公開 FAQ と相談窓口をゼロ PII で検索・配布する基盤で、Knowledge Pack v1 と自治体オーバーレイパックを静的配信し、外部サイト埋め込みやオフライン PWA に対応します。',
        keywords: ['sites', 'soranesites', 'faq', 'ssg', 'okf', 'knowledge pack', 'オーバーレイ', 'ゼロpii', '自治体'],
        category: '主要コンポーネント',
        source_url: 'https://faq.sorane.dev/',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-moji-mikaki',
        question: 'moji（文選書体）と mikaki の役割を教えてください。',
        answer: 'moji は行政事務標準文字・外字検索・Rust 版 KAGE エンジンと文選明朝／ゴシックを提供し、PDF やプレビューでの IVS・異体字の統一表示を支えます。mikaki は Passkey / WebAuthn / OIDC・暗号化 Owner Vault・AI 同意・旅券 CSCA/HAIP を提供する認証・承認基盤です。',
        keywords: ['moji', '文選明朝', '文選', '外字', 'ivs', 'kage', 'フォント', 'mikaki', 'passkey', 'webauthn', 'oidc', 'vault'],
        category: '主要コンポーネント',
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-onboarding-flow',
        question: 'Sorane Project への参加・オンボーディングの流れを教えてください。',
        answer: '1) 参加登録・本人確認フォームでマイナンバーカード等の最小属性（氏名・生年月日）を提示し GitHub アカウントを申告します。2) 運営の確認後に Sorane Contributor 証明書（VC）が発行されます。3) コミッタ権限やリリース署名鍵が必要な場合は、その VC をウォレットから添付して申請します。',
        keywords: ['参加', 'オンボーディング', '流れ', '手順', 'はじめかた', 'contributor', 'コントリビュータ', '登録'],
        category: '参加手続き',
        related_procedure_ids: ['sorane-contributor-onboarding-v1', 'sorane-committer-key-v1'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-mynumber-privacy',
        question: 'なぜマイナンバーカードで本人確認するのですか？個人番号は収集しますか？',
        answer: 'OSS サプライチェーンにおけるなりすまし防止の信頼起点として利用しますが、OSS 参加には番号法上の利用目的がないため、12 桁の個人番号は一切要求・収集しません。取得する氏名と生年月日も membership_officer 専用の鍵で役割分離暗号化し、一般メンテナや公開リポには露出しません。',
        keywords: ['マイナンバー', '個人番号', '番号法', 'プライバシー', '実名', '暗号化', 'membership_officer', '本人確認', '最小開示'],
        category: '参加手続き',
        related_procedure_ids: ['sorane-contributor-onboarding-v1'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-github-binding',
        question: 'GitHub アカウントはどのように登録・検証しますか？',
        answer: 'チャット内の「GitHub で所有を確認する（OAuth PKCE）」から github:<login> の idp_verified 所有証明（COSE_Sign1）を直接添付できます。リレーはコード交換後にアクセストークンを破棄（omit_access_token: true）するため、トークンがブラウザや運営側へ渡ることはありません。',
        keywords: ['github', 'アカウント', 'oauth', 'pkce', 'idp_verified', 'エイリアス', 'ハンドル', '所有証明'],
        category: '参加手続き',
        related_procedure_ids: ['sorane-contributor-onboarding-v1'],
        updated_at: '2026-12-30',
      },
      {
        id: 'faq-sorane-contributor-vc',
        question: '交付される Sorane Contributor 証明書（VC）は何に使えますか？',
        answer: 'sorane-contributor-v1 VC には github_login・role・任意開示の admitted_at / target_repos のみが含まれ、実名や生年月日は一切含まれません。端末内ウォレットに保管し、コミッタ権限・リリース署名鍵登録申請などの添付書類として、実名を再提出せずに最小開示で提示できます。',
        keywords: ['vc', 'contributor', '証明書', 'ウォレット', '添付', '再利用', 'コミッタ', '署名鍵', '公開鍵'],
        category: '参加手続き',
        related_procedure_ids: ['sorane-committer-key-v1'],
        updated_at: '2026-12-30',
      },
    ],
    issued_at: nowSec,
    expires_at: expiresAt,
  };

  const { signedPortalToken, portalId } = await createSignedProcedurePortal(portalDef, signing);
  const portal = await openSignedProcedurePortal(signedPortalToken, organizerDid, nowSec);
  const organizerCode = await spotOrganizerCode(organizerDid);

  return {
    portal,
    signedPortalToken,
    portalId,
    organizerCode,
    organizerDid,
    manifest,
    formsByProcedureId: {
      'sorane-contributor-onboarding-v1': { form: signedOnboarding.form, formSha256: signedOnboarding.formSha256, manifest },
      'sorane-committer-key-v1': { form: signedCommitter.form, formSha256: signedCommitter.formSha256, manifest },
    },
    syntheticKeys: {
      signing,
      generalEncryption: { privateJwk: generalEnc.privateJwk },
      roleEncryption: { membership_officer: { privateJwk: membershipEnc.privateJwk } },
    },
  };
}
