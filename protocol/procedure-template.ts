// SPDX-License-Identifier: MIT OR Apache-2.0
// Declarative Procedure Template (Markdown + YAML Frontmatter) parser and mechanical compiler.
// Compiles a single `.procedure.md` file into:
//   1. AI Guide document (for in-app AI assistant & MCP)
//   2. OID4VP DCQL identity-verification specification (with statutory basis)
//   3. RosterCore `Roster` definition (intake + review fields + dual mdoc/SD-JWT CredentialTemplate)
//   4. Applicant-only `SpotFormV2` QR intake definition (excluding internal review fields)
//   5. Machine-generated ISO mdoc schema & SD-JWT VC Type Metadata / JSON Schema

import { base64UrlEncode } from './cose-envelope.js';
import {
  ROSTER_SCHEMA,
  isRosterFieldVisible,
  validateRosterFieldConditions,
  validateRosterFieldDefinition,
  validateRosterFieldValue,
  type AcceptedCredentialSpec,
  type CredentialTemplate,
  type Roster,
  type RosterEntry,
  type RosterEntryStatus,
  type RosterExportMask,
  type RosterField,
  type RosterFieldCondition,
  type RosterFieldType,
  type RosterFieldValue,
  type RosterFileStorageMode,
} from './roster.js';
import type { SpotFormV2 } from './spot-intake.js';
import {
  isProcedureFieldHelp, PROCEDURE_FIELD_HELP_LIMIT, PROCEDURE_GUIDANCE_KEYS, validateProcedureGuidance,
  type ProcedureGuidance, type ProcedureInputHint,
} from './procedure-guidance.js';

export const PROCEDURE_TEMPLATE_SCHEMA = 'sorane.procedure.template.v1';

/** OKF v0.3 envelope frontmatter keys stripped only when reading `type: procedure` concepts from OKFC. */
export const OKF_ENVELOPE_FRONTMATTER_KEYS = new Set([
  'type',
  'profile',
  'timestamp',
  'description',
  'tags',
  'status',
  'stale_after',
  'superseded_by',
  'generated',
  'verified',
  'sources',
  'usage_window',
  'body_format',
  'resource',
  'updated',
  'lang',
  'draft',
  'digitalSourceType',
  'aiDisclosureNote',
  'aiSystems',
]);

export interface ProcedureIdClaimSpec {
  id: string;
  doctype: string;
  namespace: string;
  element: string;
  required: boolean;
}

export interface ProcedureIdentityVerification {
  required: boolean;
  accepted_documents: string[];
  require_identity_match: boolean;
  statutory_basis?: {
    law: string;
    purpose: string;
  };
  claims: ProcedureIdClaimSpec[];
}

export interface ProcedureFieldSpec {
  id: string;
  label: string;
  type: RosterFieldType;
  options?: string[];
  accept?: string[];
  accept_credentials?: AcceptedCredentialSpec[];
  max_file_bytes?: number;
  max_files?: number;
  storage_mode?: RosterFileStorageMode;
  subfields?: ProcedureFieldSpec[];
  max_items?: number;
  visible_when?: RosterFieldCondition;
  required: boolean;
  sensitivity: 'general' | 'restricted';
  allowed_roles?: string[];
  dedup_key?: boolean;
  export_mask?: RosterExportMask;
  from_id_claim?: string;
  input_help?: string;
  input_hint?: ProcedureInputHint;
}

export interface ProcedureWorkflowSpec {
  initial_status: 'pending' | 'active';
  issue_allowed_statuses: RosterEntryStatus[];
  auto_revoke_on_statuses: RosterEntryStatus[];
  require_hitl_for_issue: boolean;
  allow_reinspection_supersede: boolean;
}

export interface ProcedureCredentialClaimSpec {
  name: string;
  source_field: string;
  selective_disclosure: boolean;
}

export interface ProcedureCredentialSpec {
  template_id: string;
  formats: Array<'mso_mdoc' | 'dc+sd-jwt'>;
  validity_days: number;
  mdoc?: { doctype: string; namespace: string };
  sd_jwt?: { vct: string };
  claims: ProcedureCredentialClaimSpec[];
}

export interface ParsedProcedureTemplate {
  schema: typeof PROCEDURE_TEMPLATE_SCHEMA;
  id: string;
  version: string;
  title: string;
  category: string;
  legal_basis?: string;
  issuer_role?: string;
  identity_verification?: ProcedureIdentityVerification;
  intake_fields: ProcedureFieldSpec[];
  review_fields: ProcedureFieldSpec[];
  workflow: ProcedureWorkflowSpec;
  credential?: ProcedureCredentialSpec;
  applicant_guide?: ProcedureGuidance;
  guide_markdown: string;
  guide_sections: Array<{ heading: string; content: string }>;
}

export interface GeneratedMdocSchema {
  format: 'mso_mdoc';
  doctype: string;
  namespace: string;
  validity_days: number;
  elements: Record<string, {
    type: RosterFieldType;
    label: string;
    source_field: string;
    required: boolean;
    enum?: string[];
  }>;
}

export interface GeneratedSdJwtVcSchema {
  $schema: 'https://json-schema.org/draft/2020-12/schema';
  format: 'dc+sd-jwt';
  vct: string;
  name: string;
  description: string;
  validity_days: number;
  claims: Array<{
    path: [string];
    sd: 'always' | 'never';
    label: string;
    source_field: string;
  }>;
  json_schema: {
    type: 'object';
    properties: Record<string, Record<string, unknown>>;
    required: string[];
    additionalProperties: boolean;
  };
}

export interface CompiledProcedureArtifacts {
  template: ParsedProcedureTemplate;
  aiGuide: {
    id: string;
    title: string;
    legal_basis?: string;
    markdown: string;
    sections: Array<{ heading: string; content: string }>;
    accepted_id_documents: string[];
    intake_field_labels: string[];
    review_field_labels: string[];
  };
  oid4vpSpec: {
    required: boolean;
    accepted_documents: string[];
    require_identity_match: boolean;
    statutory_basis?: { law: string; purpose: string };
    dcql_claims: Array<{
      id: string;
      doctype: string;
      namespace: string;
      element: string;
      required: boolean;
    }>;
  };
  roster: Roster;
  spotFormV2: Omit<SpotFormV2, 'schema' | 'receiverDid'>;
  vcSchemas: {
    mdoc?: GeneratedMdocSchema;
    sd_jwt?: GeneratedSdJwtVcSchema;
  };
}

// ============================================================================
// Minimal, strict zero-dependency YAML subset parser for procedure frontmatter
// ============================================================================

function parseYamlScalar(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null' || trimmed === '~') return null;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (trimmed.startsWith('"')) {
    const value: unknown = JSON.parse(trimmed);
    if (typeof value !== 'string') throw new Error('Expected a quoted YAML string');
    return value;
  }
  if (trimmed.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(trimmed)) throw new Error('Invalid single-quoted YAML string');
    return trimmed.slice(1, -1).replaceAll("''", "'");
  }
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    const token = /\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,\s"'][^,"']*?)\s*(,|$)/y;
    const items: unknown[] = [];
    while (token.lastIndex < inner.length) {
      const match = token.exec(inner);
      if (!match || (match[2] === ',' && token.lastIndex === inner.length)) throw new Error('Invalid YAML list');
      items.push(parseYamlScalar(match[1]));
    }
    return items;
  }
  return trimmed;
}

interface YamlLine {
  indent: number;
  text: string;
  number: number;
}

const yamlLocations = new WeakMap<object, Map<string, number>>();

function assignYamlValue(record: Record<string, unknown>, key: string, value: unknown, line: number): void {
  if (!/^[a-zA-Z_][\w-]*$/.test(key) || Object.hasOwn(record, key)) {
    throw new Error(`Line ${line}: Invalid or repeated YAML key: ${key}`);
  }
  if (!yamlLocations.has(record)) yamlLocations.set(record, new Map());
  yamlLocations.get(record)?.set(key, line);
  record[key] = value;
}

function invalidSetting(record: object, key: string, message: string): never {
  const line = yamlLocations.get(record)?.get(key);
  throw new Error(line ? `Line ${line}: ${message}` : message);
}

function tokenizeYaml(src: string, lineOffset: number): YamlLine[] {
  const out: YamlLine[] = [];
  for (const [index, rawLine] of src.split(/\r?\n/).entries()) {
    const noComment = rawLine.replace(/^\s*#.*$/, '');
    if (!noComment.trim()) continue;
    const indent = noComment.length - noComment.trimStart().length;
    out.push({ indent, text: noComment.trim(), number: lineOffset + index + 2 });
  }
  return out;
}

function parseYamlBlock(lines: YamlLine[], startIdx: number, baseIndent: number): { value: unknown; nextIdx: number } {
  if (startIdx >= lines.length || lines[startIdx].indent < baseIndent) {
    return { value: null, nextIdx: startIdx };
  }

  // Sequence block (`- ...`)
  if (lines[startIdx].text.startsWith('- ') || lines[startIdx].text === '-') {
    const arr: unknown[] = [];
    let i = startIdx;
    while (i < lines.length && lines[i].indent === baseIndent && (lines[i].text.startsWith('- ') || lines[i].text === '-')) {
      const rest = lines[i].text.slice(1).trim();
      if (!rest) {
        const child = parseYamlBlock(lines, i + 1, baseIndent + 2);
        arr.push(child.value);
        i = child.nextIdx;
        continue;
      }
      const colonIdx = rest.indexOf(':');
      if (/^[a-zA-Z_][\w-]*:(?:\s|$)/.test(rest)) {
        // Inline start of mapping item inside list (`- id: foo`)
        const obj: Record<string, unknown> = Object.create(null);
        const key = rest.slice(0, colonIdx).trim();
        const valRaw = rest.slice(colonIdx + 1).trim();
        if (valRaw) {
          assignYamlValue(obj, key, parseYamlScalar(valRaw), lines[i].number);
          i++;
        } else {
          const nested = parseYamlBlock(lines, i + 1, baseIndent + 4);
          assignYamlValue(obj, key, nested.value, lines[i].number);
          i = nested.nextIdx;
        }
        // Parse remaining keys belonging to this list-item object
        const itemIndent = baseIndent + 2;
        while (i < lines.length && lines[i].indent >= itemIndent) {
          if (lines[i].indent > itemIndent) break;
          const line = lines[i].text;
          const c = line.indexOf(':');
          if (c <= 0) throw new Error(`Invalid YAML mapping line: ${line}`);
          const k = line.slice(0, c).trim();
          const v = line.slice(c + 1).trim();
          if (v) {
            assignYamlValue(obj, k, parseYamlScalar(v), lines[i].number);
            i++;
          } else {
            const nested = parseYamlBlock(lines, i + 1, itemIndent + 2);
            assignYamlValue(obj, k, nested.value, lines[i].number);
            i = nested.nextIdx;
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(rest));
        i++;
      }
    }
    return { value: arr, nextIdx: i };
  }

  // Mapping block (`key: value`)
  const obj: Record<string, unknown> = Object.create(null);
  let i = startIdx;
  while (i < lines.length && lines[i].indent === baseIndent) {
    const line = lines[i].text;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) throw new Error(`Invalid YAML mapping line: ${line}`);
    const key = line.slice(0, colonIdx).trim();
    const valRaw = line.slice(colonIdx + 1).trim();
    if (valRaw) {
      assignYamlValue(obj, key, parseYamlScalar(valRaw), lines[i].number);
      i++;
    } else {
      const nextLine = lines[i + 1];
      if (!nextLine || nextLine.indent <= baseIndent) {
        assignYamlValue(obj, key, null, lines[i].number);
        i++;
      } else {
        const nested = parseYamlBlock(lines, i + 1, nextLine.indent);
        assignYamlValue(obj, key, nested.value, lines[i].number);
        i = nested.nextIdx;
      }
    }
  }
  return { value: obj, nextIdx: i };
}

function parseMarkdownSections(md: string): Array<{ heading: string; content: string }> {
  const sections: Array<{ heading: string; content: string }> = [];
  let currentHeading = '概要';
  let currentLines: string[] = [];

  for (const line of md.split(/\r?\n/)) {
    const match = /^#{1,3}\s+(.+)$/.exec(line);
    if (match) {
      if (currentLines.join('\n').trim()) {
        sections.push({ heading: currentHeading, content: currentLines.join('\n').trim() });
      }
      currentHeading = match[1].trim();
      currentLines = [];
    } else {
      currentLines.push(line);
    }
  }
  if (currentLines.join('\n').trim()) {
    sections.push({ heading: currentHeading, content: currentLines.join('\n').trim() });
  }
  return sections;
}

function normalizeFieldSpec(input: unknown, path: string, applicant = false, depth = 0): ProcedureFieldSpec {
  const raw = procedureMapping(input, path, [
    'id', 'label', 'type', 'options', 'accept', 'accept_credentials', 'max_file_bytes', 'max_files', 'storage_mode',
    'subfields', 'max_items', 'visible_when',
    'required', 'sensitivity', 'allowed_roles', 'dedup_key', 'export_mask', 'from_id_claim',
    ...(applicant ? ['input_help', 'input_hint'] : []),
  ]);
  if (typeof raw.id !== 'string' || typeof raw.label !== 'string') {
    throw new Error('Each procedure field needs an id, a label, and valid field settings');
  }
  for (const key of ['required', 'dedup_key']) {
    if (raw[key] !== undefined && typeof raw[key] !== 'boolean') {
      invalidSetting(raw, key, `${path}.${key} must be true or false (valid field settings)`);
    }
  }
  if (raw.type !== undefined && typeof raw.type !== 'string') invalidSetting(raw, 'type', `${path}.type must be a string`);
  if (raw.sensitivity !== undefined && raw.sensitivity !== 'general' && raw.sensitivity !== 'restricted') {
    invalidSetting(raw, 'sensitivity', `${path}.sensitivity must be general or restricted`);
  }
  const mask = raw.export_mask;
  if (mask !== undefined && mask !== 'none' && mask !== 'partial' && mask !== 'omit') {
    invalidSetting(raw, 'export_mask', `${path}.export_mask must be none, partial or omit`);
  }
  const options = raw.options;
  if (options !== undefined && (!Array.isArray(options) || options.some((item) => typeof item !== 'string')
    || new Set(options).size !== options.length || !['select', 'multiselect'].includes(String(raw.type)))) {
    invalidSetting(raw, 'options', `${path}.options requires unique strings and type select or multiselect`);
  }
  const accept = raw.accept;
  if (accept !== undefined && (!Array.isArray(accept) || accept.some((item) => typeof item !== 'string' || !item.trim())
    || String(raw.type) !== 'file')) {
    invalidSetting(raw, 'accept', `${path}.accept requires a list of MIME types and type file`);
  }
  let acceptCredentials: AcceptedCredentialSpec[] | undefined;
  if (raw.accept_credentials !== undefined) {
    if (String(raw.type) !== 'file' || !Array.isArray(raw.accept_credentials) || raw.accept_credentials.length === 0) {
      invalidSetting(raw, 'accept_credentials', `${path}.accept_credentials requires a non-empty list on a file field`);
    }
    acceptCredentials = raw.accept_credentials.map((entry, idx) => {
      const m = procedureMapping(entry, `${path}.accept_credentials[${idx}]`, [
        'label', 'formats', 'vct', 'doctype', 'required_claims', 'optional_claims',
      ]);
      return {
        label: String(m.label ?? ''),
        formats: Array.isArray(m.formats) ? (m.formats as Array<'dc+sd-jwt' | 'mso_mdoc'>) : [],
        ...(typeof m.vct === 'string' ? { vct: m.vct } : {}),
        ...(typeof m.doctype === 'string' ? { doctype: m.doctype } : {}),
        required_claims: Array.isArray(m.required_claims) ? (m.required_claims as string[]) : [],
        ...(Array.isArray(m.optional_claims) ? { optional_claims: m.optional_claims as string[] } : {}),
      };
    });
  }
  const maxFileBytes = raw.max_file_bytes;
  if (maxFileBytes !== undefined && (typeof maxFileBytes !== 'number' || !Number.isSafeInteger(maxFileBytes)
    || String(raw.type) !== 'file')) {
    invalidSetting(raw, 'max_file_bytes', `${path}.max_file_bytes requires an integer byte limit and type file`);
  }
  const maxFiles = raw.max_files;
  if (maxFiles !== undefined && (typeof maxFiles !== 'number' || !Number.isSafeInteger(maxFiles)
    || String(raw.type) !== 'file')) {
    invalidSetting(raw, 'max_files', `${path}.max_files requires an integer file count limit and type file`);
  }
  const storageMode = raw.storage_mode;
  if (storageMode !== undefined && ((storageMode !== 'inline' && storageMode !== 'blob')
    || String(raw.type) !== 'file')) {
    invalidSetting(raw, 'storage_mode', `${path}.storage_mode must be inline or blob on a file field`);
  }
  let subfields: ProcedureFieldSpec[] | undefined;
  if (raw.subfields !== undefined) {
    if (String(raw.type) !== 'repeatable_group' || depth > 0 || !Array.isArray(raw.subfields) || raw.subfields.length === 0) {
      invalidSetting(raw, 'subfields', `${path}.subfields requires a non-empty list on a top-level repeatable_group`);
    }
    subfields = raw.subfields.map((sf, idx) => normalizeFieldSpec(sf, `${path}.subfields[${idx}]`, applicant, depth + 1));
  }
  const maxItems = raw.max_items;
  if (maxItems !== undefined && (typeof maxItems !== 'number' || !Number.isSafeInteger(maxItems)
    || String(raw.type) !== 'repeatable_group')) {
    invalidSetting(raw, 'max_items', `${path}.max_items requires an integer limit on a repeatable_group field`);
  }
  let visibleWhen: RosterFieldCondition | undefined;
  if (raw.visible_when !== undefined) {
    const condRaw = procedureMapping(raw.visible_when, `${path}.visible_when`, ['field', 'equals', 'in']);
    if (typeof condRaw.field !== 'string' || !condRaw.field.trim()) {
      invalidSetting(condRaw, 'field', `${path}.visible_when.field must be a field id`);
    }
    visibleWhen = {
      field: condRaw.field,
      ...(condRaw.equals !== undefined ? { equals: condRaw.equals as string | number | boolean } : {}),
      ...(condRaw.in !== undefined ? { in: condRaw.in as Array<string | number | boolean> } : {}),
    };
  }
  const roles = raw.allowed_roles;
  if (roles !== undefined && (raw.sensitivity !== 'restricted' || !Array.isArray(roles)
    || roles.some((role) => typeof role !== 'string' || !role.trim()))) {
    throw new Error(`Field ${raw.id} requires a list of allowed_roles with restricted sensitivity`);
  }
  if (raw.from_id_claim !== undefined && (typeof raw.from_id_claim !== 'string' || !raw.from_id_claim.trim())) {
    throw new Error(`Invalid from_id_claim in field ${raw.id}`);
  }
  const inputHelp = raw.input_help;
  const inputHint = raw.input_hint;
  if (inputHint !== undefined && ((inputHint !== 'name' && inputHint !== 'tel') || (raw.type ?? 'text') !== 'text')) {
    invalidSetting(raw, 'input_hint', `${path}.input_hint must be name or tel on a text field`);
  }
  if (inputHelp !== undefined && !isProcedureFieldHelp(inputHelp)) {
    invalidSetting(raw, 'input_help', `${path}.input_help must have 1 to ${PROCEDURE_FIELD_HELP_LIMIT} characters`);
  }
  const spec: ProcedureFieldSpec = {
    id: String(raw.id ?? ''),
    label: String(raw.label ?? ''),
    type: String(raw.type ?? 'text') as RosterFieldType,
    required: Boolean(raw.required ?? false),
    sensitivity: raw.sensitivity === 'restricted' ? 'restricted' : 'general',
    ...(Array.isArray(options) ? { options } : {}),
    ...(Array.isArray(accept) ? { accept: accept.map((m) => m.trim().toLowerCase()) } : {}),
    ...(acceptCredentials ? { accept_credentials: acceptCredentials } : {}),
    ...(typeof maxFileBytes === 'number' ? { max_file_bytes: maxFileBytes } : {}),
    ...(typeof maxFiles === 'number' ? { max_files: maxFiles } : {}),
    ...(storageMode === 'inline' || storageMode === 'blob' ? { storage_mode: storageMode } : {}),
    ...(subfields ? { subfields } : {}),
    ...(typeof maxItems === 'number' ? { max_items: maxItems } : {}),
    ...(visibleWhen ? { visible_when: visibleWhen } : {}),
    ...(Array.isArray(roles) ? { allowed_roles: roles } : {}),
    ...(raw.dedup_key ? { dedup_key: true } : {}),
    ...(mask !== undefined ? { export_mask: mask } : {}),
    ...(typeof raw.from_id_claim === 'string' ? { from_id_claim: raw.from_id_claim } : {}),
    ...(inputHelp !== undefined ? { input_help: inputHelp.trim() } : {}),
    ...(inputHint === 'name' || inputHint === 'tel' ? { input_hint: inputHint } : {}),
  };
  validateRosterFieldDefinition(spec, depth);
  return spec;
}

function procedureMapping(raw: unknown, path: string, keys: readonly string[]): Record<string, unknown> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`${path} must be a YAML mapping`);
  for (const key of Object.keys(raw)) {
    if (!keys.includes(key)) invalidSetting(raw, key, `Unknown procedure setting: ${path}.${key}`);
  }
  return raw as Record<string, unknown>;
}

function procedureBoolean(raw: unknown, path: string): boolean {
  if (raw === undefined) return false;
  if (typeof raw !== 'boolean') throw new Error(`${path} must be true or false`);
  return raw;
}

function parseIdentityVerification(raw: unknown): ProcedureIdentityVerification | undefined {
  if (raw === undefined) return undefined;
  const path = 'identity_verification';
  const spec = procedureMapping(raw, path, ['required', 'accepted_documents', 'require_identity_match', 'statutory_basis', 'claims']);
  const documents = spec.accepted_documents === undefined ? [] : spec.accepted_documents;
  if (!Array.isArray(documents) || documents.some((document) => typeof document !== 'string' || !document.trim())) {
    throw new Error(`${path}.accepted_documents must be a list of names`);
  }
  const claimList = spec.claims === undefined ? [] : spec.claims;
  if (!Array.isArray(claimList)) throw new Error(`${path}.claims must be a list of claims`);
  const ids = new Set<string>();
  const claims = claimList.map((item) => {
    const claimPath = `${path}.claims`;
    const { id, doctype, namespace, element, required } = procedureMapping(
      item, claimPath, ['id', 'doctype', 'namespace', 'element', 'required'],
    );
    if (typeof id !== 'string' || !id.trim() || ids.has(id)
      || typeof doctype !== 'string' || !doctype.trim()
      || typeof namespace !== 'string' || !namespace.trim()
      || typeof element !== 'string' || !element.trim()) {
      throw new Error(`${claimPath} requires unique ids and nonempty doctype, namespace and element`);
    }
    ids.add(id);
    return { id, doctype, namespace, element, required: procedureBoolean(required, `${claimPath}.${id}.required`) };
  });
  let statutoryBasis: ProcedureIdentityVerification['statutory_basis'];
  if (spec.statutory_basis !== undefined) {
    const { law, purpose } = procedureMapping(spec.statutory_basis, `${path}.statutory_basis`, ['law', 'purpose']);
    if (typeof law !== 'string' || !law.trim() || typeof purpose !== 'string' || !purpose.trim()) {
      throw new Error(`${path}.statutory_basis requires law and purpose`);
    }
    statutoryBasis = { law, purpose };
  }
  return {
    required: procedureBoolean(spec.required, `${path}.required`),
    accepted_documents: documents,
    require_identity_match: procedureBoolean(spec.require_identity_match, `${path}.require_identity_match`),
    ...(statutoryBasis ? { statutory_basis: statutoryBasis } : {}),
    claims,
  };
}

/** Parses and validates a `.procedure.md` (YAML frontmatter + Markdown guide) document. */
export function parseProcedureTemplateMarkdown(markdownText: string): ParsedProcedureTemplate {
  const trimmed = markdownText.trimStart();
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(trimmed);
  if (!match) {
    throw new Error('Procedure template must start with YAML frontmatter delimited by ---');
  }
  const [, yamlText, guideBody] = match;
  const lineOffset = markdownText.slice(0, markdownText.length - trimmed.length).match(/\n/g)?.length ?? 0;
  const lines = tokenizeYaml(yamlText, lineOffset);
  const { value: parsed, nextIdx } = parseYamlBlock(lines, 0, 0);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || nextIdx !== lines.length) {
    throw new Error('Procedure template frontmatter must be a YAML mapping');
  }
  return parseProcedureTemplateObject(parsed as Record<string, unknown>, guideBody);
}

/**
 * Validates and normalizes an already-parsed procedure template frontmatter object
 * (e.g. extracted from an OKFC `concepts.frontmatter` JSON column).
 */
export function parseProcedureTemplateObject(
  rawFrontmatter: Record<string, unknown>,
  guideBody: string,
  options?: { stripOkfEnvelope?: boolean },
): ParsedProcedureTemplate {
  if (!rawFrontmatter || typeof rawFrontmatter !== 'object' || Array.isArray(rawFrontmatter)) {
    throw new Error('Procedure template frontmatter must be a YAML mapping');
  }
  const parsed: Record<string, unknown> = options?.stripOkfEnvelope
    ? Object.fromEntries(
        Object.entries(rawFrontmatter).filter(([key]) => !OKF_ENVELOPE_FRONTMATTER_KEYS.has(key)),
      )
    : rawFrontmatter;
  const fm = procedureMapping(parsed, 'procedure', [
    'schema', 'id', 'version', 'title', 'category', 'legal_basis', 'issuer_role',
    'identity_verification', 'intake_fields', 'review_fields', 'workflow', 'credential', 'applicant_guide',
  ]);
  if (fm.schema !== PROCEDURE_TEMPLATE_SCHEMA) {
    throw new Error(`Unsupported procedure template schema: ${String(fm.schema)}`);
  }
  if (typeof fm.id !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(fm.id)) {
    throw new Error('Invalid procedure template id');
  }
  if (typeof fm.title !== 'string' || !fm.title.trim()) {
    throw new Error('Procedure template requires a title');
  }
  if (fm.version !== undefined && (typeof fm.version !== 'string' || !fm.version.trim() || fm.version.length > 64)) {
    invalidSetting(fm, 'version', 'version must be a nonempty string of at most 64 characters');
  }

  const intakeRaw = fm.intake_fields;
  const reviewRaw = fm.review_fields === undefined ? [] : fm.review_fields;
  if (!Array.isArray(intakeRaw) || intakeRaw.length === 0) {
    invalidSetting(fm, 'intake_fields', 'Procedure template requires at least one intake_field in a list');
  }
  if (!Array.isArray(reviewRaw)) invalidSetting(fm, 'review_fields', 'review_fields must be a list');

  const intakeFields = intakeRaw.map((field, index) => normalizeFieldSpec(field, `intake_fields[${index}]`, true));
  const reviewFields = reviewRaw.map((field, index) => normalizeFieldSpec(field, `review_fields[${index}]`));
  const allFieldIds = new Set<string>();
  for (const f of [...intakeFields, ...reviewFields]) {
    if (allFieldIds.has(f.id)) throw new Error(`Duplicate procedure field id: ${f.id}`);
    allFieldIds.add(f.id);
  }
  // Ensure applicant-facing intake_fields never reference internal review_fields, and full field graph is a DAG.
  validateRosterFieldConditions(intakeFields);
  validateRosterFieldConditions([...intakeFields, ...reviewFields]);

  const credRaw = fm.credential === undefined ? {} : procedureMapping(fm.credential, 'credential', [
    'template_id', 'formats', 'validity_days', 'mdoc', 'sd_jwt', 'claims',
  ]);
  const credClaimsRaw = Array.isArray(credRaw.claims) ? (credRaw.claims as Record<string, unknown>[]) : [];
  if (fm.credential !== undefined && (typeof credRaw.template_id !== 'string' || !credRaw.template_id.trim()
    || credClaimsRaw.length === 0)) {
    throw new Error('Procedure template requires credential.template_id and claims');
  }
  if (credRaw.validity_days !== undefined && (typeof credRaw.validity_days !== 'number'
    || !Number.isSafeInteger(credRaw.validity_days) || credRaw.validity_days <= 0)) {
    invalidSetting(credRaw, 'validity_days', 'credential.validity_days must be a positive integer');
  }
  const claimNames = new Set<string>();
  const credClaims: ProcedureCredentialClaimSpec[] = credClaimsRaw.map((item, index) => {
    const path = `credential.claims[${index}]`;
    const c = procedureMapping(item, path, ['name', 'source_field', 'selective_disclosure']);
    const sourceField = c.source_field;
    if (typeof sourceField !== 'string' || !allFieldIds.has(sourceField)) {
      throw new Error(`Credential claim ${String(c.name)} references unknown field: ${sourceField}`);
    }
    if (typeof c.name !== 'string' || !c.name.trim() || claimNames.has(c.name)) {
      invalidSetting(c, 'name', `${path}.name must be nonempty and unique`);
    }
    claimNames.add(c.name);
    return {
      name: c.name,
      source_field: sourceField,
      selective_disclosure: c.selective_disclosure === undefined
        || procedureBoolean(c.selective_disclosure, `${path}.selective_disclosure`),
    };
  });

  const wfRaw = fm.workflow === undefined ? {} : procedureMapping(fm.workflow, 'workflow', [
    'initial_status', 'issue_allowed_statuses', 'auto_revoke_on_statuses', 'require_hitl_for_issue', 'allow_reinspection_supersede',
  ]);
  const statuses = ['pending', 'active', 'temporarily_away', 'checked_out', 'removed'];
  for (const key of ['issue_allowed_statuses', 'auto_revoke_on_statuses']) {
    const list = wfRaw[key];
    if (list !== undefined && (!Array.isArray(list) || list.some((status) => typeof status !== 'string' || !statuses.includes(status)))) {
      invalidSetting(wfRaw, key, `workflow.${key} must be a list of supported statuses`);
    }
  }
  if (wfRaw.initial_status !== undefined && wfRaw.initial_status !== 'pending' && wfRaw.initial_status !== 'active') {
    invalidSetting(wfRaw, 'initial_status', 'workflow.initial_status must be pending or active');
  }
  const workflow: ProcedureWorkflowSpec = {
    initial_status: wfRaw.initial_status === 'active' ? 'active' : 'pending',
    issue_allowed_statuses: Array.isArray(wfRaw.issue_allowed_statuses)
      ? (wfRaw.issue_allowed_statuses as RosterEntryStatus[])
      : ['active'],
    auto_revoke_on_statuses: Array.isArray(wfRaw.auto_revoke_on_statuses)
      ? (wfRaw.auto_revoke_on_statuses as RosterEntryStatus[])
      : ['checked_out', 'removed'],
    require_hitl_for_issue: wfRaw.require_hitl_for_issue === undefined
      || procedureBoolean(wfRaw.require_hitl_for_issue, 'workflow.require_hitl_for_issue'),
    allow_reinspection_supersede: wfRaw.allow_reinspection_supersede === undefined
      || procedureBoolean(wfRaw.allow_reinspection_supersede, 'workflow.allow_reinspection_supersede'),
  };

  const idVer = parseIdentityVerification(fm.identity_verification);
  const guidance = fm.applicant_guide === undefined ? undefined : validateProcedureGuidance(
    procedureMapping(fm.applicant_guide, 'applicant_guide', PROCEDURE_GUIDANCE_KEYS),
  );
  for (const field of [...intakeFields, ...reviewFields]) {
    if (field.from_id_claim && !idVer?.claims.some((claim) => claim.id === field.from_id_claim)) {
      throw new Error(`Field ${field.id} references an unknown identity claim: ${field.from_id_claim}`);
    }
  }

  if (credRaw.formats !== undefined && (!Array.isArray(credRaw.formats) || credRaw.formats.length === 0
    || new Set(credRaw.formats).size !== credRaw.formats.length
    || credRaw.formats.some((format) => format !== 'mso_mdoc' && format !== 'dc+sd-jwt'))) {
    invalidSetting(credRaw, 'formats', 'credential.formats must be a list of unique supported formats');
  }
  const formats: Array<'mso_mdoc' | 'dc+sd-jwt'> = Array.isArray(credRaw.formats)
    ? (credRaw.formats as Array<'mso_mdoc' | 'dc+sd-jwt'>)
    : ['mso_mdoc', 'dc+sd-jwt'];
  const mdoc = credRaw.mdoc === undefined ? undefined
    : procedureMapping(credRaw.mdoc, 'credential.mdoc', ['doctype', 'namespace']);
  const sdJwt = credRaw.sd_jwt === undefined ? undefined
    : procedureMapping(credRaw.sd_jwt, 'credential.sd_jwt', ['vct']);
  if (mdoc && (typeof mdoc.doctype !== 'string' || !mdoc.doctype.trim()
    || typeof mdoc.namespace !== 'string' || !mdoc.namespace.trim())) {
    throw new Error('credential.mdoc requires doctype and namespace');
  }
  if (sdJwt && (typeof sdJwt.vct !== 'string' || !sdJwt.vct.trim())) throw new Error('credential.sd_jwt requires vct');

  return {
    schema: PROCEDURE_TEMPLATE_SCHEMA,
    id: fm.id,
    version: String(fm.version ?? '1.0.0'),
    title: fm.title.trim(),
    category: String(fm.category ?? 'custom'),
    ...(typeof fm.legal_basis === 'string' ? { legal_basis: fm.legal_basis } : {}),
    ...(typeof fm.issuer_role === 'string' ? { issuer_role: fm.issuer_role } : {}),
    ...(idVer ? { identity_verification: idVer } : {}),
    ...(guidance ? { applicant_guide: guidance } : {}),
    intake_fields: intakeFields,
    review_fields: reviewFields,
    workflow,
    ...(typeof credRaw.template_id === 'string' ? { credential: {
      template_id: credRaw.template_id,
      formats,
      validity_days: typeof credRaw.validity_days === 'number' ? credRaw.validity_days : 365,
      ...(mdoc ? { mdoc: { doctype: String(mdoc.doctype), namespace: String(mdoc.namespace) } } : {}),
      ...(sdJwt ? { sd_jwt: { vct: String(sdJwt.vct) } } : {}),
      claims: credClaims,
    } } : {}),
    guide_markdown: guideBody.trim(),
    guide_sections: parseMarkdownSections(guideBody.trim()),
  };
}

function fieldTypeToJsonSchema(field: ProcedureFieldSpec): Record<string, unknown> {
  switch (field.type) {
    case 'number':
      return { type: 'number', title: field.label };
    case 'boolean':
      return { type: 'boolean', title: field.label };
    case 'date':
      return { type: 'string', format: 'date', title: field.label };
    case 'select':
      return { type: 'string', enum: field.options ?? [], title: field.label };
    case 'multiselect':
      return { type: 'array', items: { type: 'string', enum: field.options ?? [] }, title: field.label };
    case 'file': {
      const isBlob = field.storage_mode === 'blob';
      const itemSchema: Record<string, unknown> = isBlob
        ? {
            type: 'object',
            properties: {
              name: { type: 'string' },
              mime_type: { type: 'string', enum: field.accept ?? [] },
              size: { type: 'integer', minimum: 1, maximum: field.max_file_bytes ?? 10 * 1024 * 1024 },
              sha256: { type: 'string' },
              doc_id: { type: 'string' },
              blob_ref: { type: 'object' },
            },
            required: ['name', 'mime_type', 'size', 'sha256', 'doc_id', 'blob_ref'],
          }
        : {
            type: 'object',
            properties: {
              name: { type: 'string' },
              mime_type: { type: 'string', enum: field.accept ?? [] },
              size: { type: 'integer', minimum: 1, maximum: field.max_file_bytes ?? 262144 },
              sha256: { type: 'string' },
              data_b64u: { type: 'string' },
            },
            required: ['name', 'mime_type', 'size', 'sha256', 'data_b64u'],
          };
      if ((field.max_files ?? 1) > 1) {
        return { type: 'array', title: field.label, maxItems: field.max_files, items: itemSchema };
      }
      return { ...itemSchema, title: field.label };
    }
    case 'repeatable_group': {
      const props: Record<string, Record<string, unknown>> = Object.create(null);
      const req: string[] = [];
      for (const sf of field.subfields ?? []) {
        props[sf.id] = fieldTypeToJsonSchema(sf);
        if (sf.required) req.push(sf.id);
      }
      return {
        type: 'array',
        title: field.label,
        maxItems: field.max_items ?? 10,
        items: { type: 'object', properties: props, required: req, additionalProperties: false },
      };
    }
    default:
      return { type: 'string', title: field.label };
  }
}

/** Project a reviewed response into only the fields declared as SD-JWT claims. */
export function prepareProcedureSdJwtEntry(
  template: ParsedProcedureTemplate,
  entry: RosterEntry,
  reviewValues: Readonly<Record<string, unknown>> = {},
): RosterEntry {
  if (!template.credential?.sd_jwt || !template.credential.formats.includes('dc+sd-jwt')) {
    throw new Error('この手続きには SD-JWT の発行設定がありません。');
  }
  if (entry.status === 'removed' || template.workflow.auto_revoke_on_statuses.includes(entry.status)
    || !template.workflow.issue_allowed_statuses.includes(entry.status)) {
    throw new Error('この審査ステータスでは証明書を発行できません。');
  }

  const review = new Map(template.review_fields.map(field => [field.id, field]));
  const intake = new Map(template.intake_fields.map(field => [field.id, field]));
  const combinedValues: Record<string, unknown> = { ...entry.general_values, ...reviewValues };
  const read = (field: ProcedureFieldSpec, values: Readonly<Record<string, unknown>>) => {
    const value = Object.hasOwn(values, field.id) ? values[field.id] : undefined;
    try {
      return validateRosterFieldValue(field, value);
    } catch (cause) {
      throw new Error(`「${field.label}」の必須入力または入力形式を確認してください。`, { cause });
    }
  };
  for (const field of review.values()) {
    if (field.required && isRosterFieldVisible(field, combinedValues)) read(field, reviewValues);
  }

  const projected = new Map<string, RosterFieldValue>();
  for (const { source_field: id } of template.credential.claims) {
    const reviewField = review.get(id);
    const field = reviewField ?? intake.get(id);
    if (!field) throw new Error(`証明書の項目に対応する定義がありません（${id}）。`);
    if (field.sensitivity === 'restricted' || field.type === 'file' || field.type === 'repeatable_group') {
      throw new Error(`「${field.label}」はこの画面から証明書に含められません。`);
    }
    const value = read(field, reviewField ? reviewValues : entry.general_values);
    if (value !== undefined) projected.set(id, value);
  }
  return { ...entry, general_values: Object.fromEntries(projected) };
}

/**
 * Mechanically compiles a parsed `.procedure.md` template into all soraneSend runtime artifacts:
 * AI Guide, OID4VP DCQL spec, RosterCore Roster, applicant-only SpotFormV2, and mdoc/SD-JWT VC schemas.
 */
export function compileProcedureTemplate(
  template: ParsedProcedureTemplate,
  options: {
    ownerAnchorDid: string;
    relayUrl: string;
    rosterId?: string;
    statusListUrl?: string;
    includeIdentityVerification?: boolean;
  },
): CompiledProcedureArtifacts {
  const now = Date.now();
  const rosterId = options.rosterId ?? (template.id.length <= 60 ? `rst_${template.id}` : template.id);
  const idClaimsById = new Map((template.identity_verification?.claims ?? []).map((c) => [c.id, c]));

  const toRosterField = (f: ProcedureFieldSpec): RosterField => {
    const idHint = f.from_id_claim ? idClaimsById.get(f.from_id_claim) : undefined;
    return {
      id: f.id,
      label: f.label,
      type: f.type,
      required: f.required,
      sensitivity: f.sensitivity,
      ...(f.options ? { options: [...f.options] } : {}),
      ...(f.accept ? { accept: [...f.accept] } : {}),
      ...(f.accept_credentials ? { accept_credentials: f.accept_credentials.map((c) => ({ ...c, formats: [...c.formats], required_claims: [...c.required_claims], ...(c.optional_claims ? { optional_claims: [...c.optional_claims] } : {}) })) } : {}),
      ...(f.max_file_bytes !== undefined ? { max_file_bytes: f.max_file_bytes } : {}),
      ...(f.max_files !== undefined ? { max_files: f.max_files } : {}),
      ...(f.storage_mode ? { storage_mode: f.storage_mode } : {}),
      ...(f.subfields ? { subfields: f.subfields.map(toRosterField) } : {}),
      ...(f.max_items !== undefined ? { max_items: f.max_items } : {}),
      ...(f.visible_when ? { visible_when: { ...f.visible_when, ...(f.visible_when.in ? { in: [...f.visible_when.in] } : {}) } } : {}),
      ...(f.allowed_roles ? { allowed_roles: [...f.allowed_roles] } : {}),
      ...(f.dedup_key ? { dedup_key: true } : {}),
      ...(f.export_mask ? { export_mask: f.export_mask } : {}),
      ...(idHint
        ? {
            oid4vp_claim_hint: {
              doctype: idHint.doctype,
              namespace: idHint.namespace,
              element: idHint.element,
            },
          }
        : {}),
    };
  };

  // Review fields are optional during applicant intake, required only at review/issuance time
  const allRosterFields: RosterField[] = [
    ...template.intake_fields.map(toRosterField),
    ...template.review_fields.map((rf) => ({ ...toRosterField(rf), required: false })),
  ];
  const fieldSpecById = new Map([...template.intake_fields, ...template.review_fields].map((f) => [f.id, f]));

  const credential = template.credential;
  const claims = credential?.claims ?? [];
  const claimMap = Object.fromEntries(claims.map((claim) => [claim.name, claim.source_field]));
  const credTemplate: CredentialTemplate | undefined = credential && {
    template_id: credential.template_id,
    formats: [...credential.formats],
    ...(credential.mdoc
      ? {
          mdoc: {
            doctype: credential.mdoc.doctype,
            namespace: credential.mdoc.namespace,
            validity_days: credential.validity_days,
            claim_map: { ...claimMap },
          },
        }
      : {}),
    ...(credential.sd_jwt
      ? {
          sd_jwt: {
            vct: credential.sd_jwt.vct,
            validity_days: credential.validity_days,
            claim_map: { ...claimMap },
          },
        }
      : {}),
    ...(options.statusListUrl ? { status_list_url: options.statusListUrl } : {}),
    auto_revoke_on_statuses: [...template.workflow.auto_revoke_on_statuses],
  };

  const staffRoles: Record<string, string[]> = Object.assign(Object.create(null), { general: [options.ownerAnchorDid] });
  for (const f of allRosterFields) {
    for (const role of f.allowed_roles ?? []) {
      staffRoles[role] ??= [];
    }
  }

  const roster: Roster = {
    schema: ROSTER_SCHEMA,
    roster_id: rosterId,
    template_kind: 'custom',
    title: template.title,
    owner_anchor_did: options.ownerAnchorDid,
    dedup_salt: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
    fields: allRosterFields,
    retention_policy: {
      crypto_shred_key_id: `dek_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`,
    },
    credential_templates: credTemplate ? [credTemplate] : [],
    staff_roles: staffRoles,
    created_at: now,
    updated_at: now,
  };

  // Applicant-only SpotFormV2 (strictly excludes internal review_fields!)
  const toSpotField = (f: ProcedureFieldSpec): SpotFormV2['fields'][number] => ({
    id: f.id,
    label: f.label,
    type: f.type,
    required: f.required,
    sensitivity: f.sensitivity,
    ...(f.options ? { options: [...f.options] } : {}),
    ...(f.accept ? { accept: [...f.accept] } : {}),
    ...(f.accept_credentials ? { accept_credentials: f.accept_credentials.map((c) => ({ ...c, formats: [...c.formats], required_claims: [...c.required_claims], ...(c.optional_claims ? { optional_claims: [...c.optional_claims] } : {}) })) } : {}),
    ...(f.max_file_bytes !== undefined ? { max_file_bytes: f.max_file_bytes } : {}),
    ...(f.max_files !== undefined ? { max_files: f.max_files } : {}),
    ...(f.storage_mode ? { storage_mode: f.storage_mode } : {}),
    ...(f.subfields ? { subfields: f.subfields.map(toSpotField) } : {}),
    ...(f.max_items !== undefined ? { max_items: f.max_items } : {}),
    ...(f.visible_when ? { visible_when: { ...f.visible_when, ...(f.visible_when.in ? { in: [...f.visible_when.in] } : {}) } } : {}),
    ...(f.allowed_roles ? { allowed_roles: [...f.allowed_roles] } : {}),
    ...(f.input_help ? { input_help: f.input_help } : {}),
    ...(f.input_hint ? { input_hint: f.input_hint } : {}),
    ...(options.includeIdentityVerification && f.from_id_claim ? { from_id_claim: f.from_id_claim } : {}),
  });
  const idVer = template.identity_verification;
  const spotFormV2: Omit<SpotFormV2, 'schema' | 'receiverDid'> = {
    id: template.id.length <= 57 ? `${template.id}-intake` : template.id,
    rosterId,
    title: template.title,
    relay: options.relayUrl,
    procedure: {
      id: template.id,
      version: template.version,
      ...(template.applicant_guide ? { guidance: template.applicant_guide } : {}),
    },
    fields: template.intake_fields.map(toSpotField),
    allowReplyChannel: true,
    allowProxy: true,
    allowOid4vp: Boolean(idVer?.required),
    ...(options.includeIdentityVerification && idVer ? {
      identityVerification: {
        required: Boolean(idVer.required),
        accepted_documents: [...idVer.accepted_documents],
        require_identity_match: Boolean(idVer.require_identity_match),
        ...(idVer.statutory_basis ? { statutory_basis: { ...idVer.statutory_basis } } : {}),
        claims: idVer.claims.map((c) => ({
          id: c.id,
          doctype: c.doctype,
          namespace: c.namespace,
          element: c.element,
          required: Boolean(c.required),
          field_ids: template.intake_fields.filter((f) => f.from_id_claim === c.id).map((f) => f.id),
        })),
      },
    } : {}),
  };

  // Mechanically generate ISO mdoc schema
  const mdocSchema: GeneratedMdocSchema | undefined = credential?.mdoc
    ? {
        format: 'mso_mdoc',
        doctype: credential.mdoc.doctype,
        namespace: credential.mdoc.namespace,
        validity_days: credential.validity_days,
        elements: Object.fromEntries(
          claims.map((c) => {
            const spec = fieldSpecById.get(c.source_field)!;
            return [
              c.name,
              {
                type: spec.type,
                label: spec.label,
                source_field: c.source_field,
                required: spec.required,
                ...(spec.options ? { enum: [...spec.options] } : {}),
              },
            ];
          }),
        ),
      }
    : undefined;

  // Mechanically generate SD-JWT VC Type Metadata + JSON Schema
  const sdJwtProperties: Record<string, Record<string, unknown>> = Object.create(null);
  const sdJwtRequired: string[] = [];
  for (const c of claims) {
    const spec = fieldSpecById.get(c.source_field)!;
    sdJwtProperties[c.name] = fieldTypeToJsonSchema(spec);
    if (spec.required) sdJwtRequired.push(c.name);
  }
  const sdJwtSchema: GeneratedSdJwtVcSchema | undefined = credential?.sd_jwt
    ? {
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        format: 'dc+sd-jwt',
        vct: credential.sd_jwt.vct,
        name: template.title,
        description: template.legal_basis ? `${template.title} (${template.legal_basis})` : template.title,
        validity_days: credential.validity_days,
        claims: claims.map((c) => ({
          path: [c.name],
          sd: c.selective_disclosure ? 'always' : 'never',
          label: fieldSpecById.get(c.source_field)!.label,
          source_field: c.source_field,
        })),
        json_schema: {
          type: 'object',
          properties: sdJwtProperties,
          required: sdJwtRequired,
          additionalProperties: false,
        },
      }
    : undefined;

  return {
    template,
    aiGuide: {
      id: template.id,
      title: template.title,
      legal_basis: template.legal_basis,
      markdown: template.guide_markdown,
      sections: template.guide_sections,
      accepted_id_documents: template.identity_verification?.accepted_documents ?? [],
      intake_field_labels: template.intake_fields.map((f) => f.label),
      review_field_labels: template.review_fields.map((f) => f.label),
    },
    oid4vpSpec: {
      required: Boolean(template.identity_verification?.required),
      accepted_documents: template.identity_verification?.accepted_documents ?? [],
      require_identity_match: Boolean(template.identity_verification?.require_identity_match),
      statutory_basis: template.identity_verification?.statutory_basis,
      dcql_claims: template.identity_verification?.claims ?? [],
    },
    roster,
    spotFormV2,
    vcSchemas: {
      ...(mdocSchema ? { mdoc: mdocSchema } : {}),
      ...(sdJwtSchema ? { sd_jwt: sdJwtSchema } : {}),
    },
  };
}
