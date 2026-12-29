// SPDX-License-Identifier: MIT OR Apache-2.0
// Pure helpers shared between the Web PWA Messenger × Wallet UI and automated tests.

export const KIND_SELECTIVE_DISCLOSURE = 'credential.disclosure';
export const SELECTIVE_DISCLOSURE_SCHEMA = 'sorane.credential.disclosure.v1';

export const CARD_KINDS = Object.freeze({
  MY_NUMBER_CARD: 'MY_NUMBER_CARD',
  DRIVING_LICENCE: 'DRIVING_LICENCE',
  PASSPORT: 'PASSPORT',
});

export function cardKindTitle(kind) {
  switch (kind) {
    case CARD_KINDS.MY_NUMBER_CARD:
      return 'マイナンバーカード';
    case CARD_KINDS.DRIVING_LICENCE:
      return '運転免許証';
    case CARD_KINDS.PASSPORT:
      return '電子旅券（パスポート）';
    default:
      return String(kind || '証明書');
  }
}

export function isSensitiveClaimKey(key) {
  const k = String(key || '').toLowerCase();
  return k === 'individual_number' || k === 'my_number' || k === 'personal_number';
}

export function friendlyClaimLabel(key) {
  switch (String(key || '').toLowerCase()) {
    case 'name':
    case 'full_name':
      return '氏名';
    case 'family_name':
      return '姓';
    case 'given_name':
      return '名';
    case 'date_of_birth':
    case 'birth_date':
      return '生年月日';
    case 'address':
    case 'resident_address':
      return '住所';
    case 'sex':
    case 'gender':
      return '性別';
    case 'nationality':
      return '国籍';
    case 'expiry_date':
      return '有効期限';
    case 'individual_number':
    case 'my_number':
    case 'personal_number':
      return '個人番号（12桁）';
    case 'portrait':
      return '顔写真';
    default:
      return String(key || '');
  }
}

export function formatMyNumberDigits(digits) {
  const clean = String(digits || '').replace(/\D/g, '');
  return clean.replace(/(\d{4})(?=\d)/g, '$1 ');
}

export function formatSexLabel(sex) {
  if (sex === 'M') return '男';
  if (sex === 'F') return '女';
  if (sex === 'X') return 'その他';
  return '—';
}

/**
 * Parses an incoming OID4VP request payload (object or JSON string) into UI-friendly claim chips
 * and statutory basis metadata, matching Android & iOS CredentialPayloadCodec.
 */
export function parseOid4vpRequestPayload(rawOrObj) {
  const empty = {
    docType: null,
    claims: [],
    requestsIndividualNumber: false,
    statutoryLawName: null,
    statutoryPurpose: null,
  };
  if (!rawOrObj) return empty;
  try {
    const root = typeof rawOrObj === 'string' ? JSON.parse(rawOrObj) : rawOrObj;
    const basis = root?.statutory_basis || null;
    const statutoryLawName = basis?.law_name ? String(basis.law_name) : null;
    const statutoryPurpose = basis?.purpose ? String(basis.purpose) : null;

    let dcql = root;
    if (typeof root?.dcql_query_json === 'string' && root.dcql_query_json.trim()) {
      dcql = JSON.parse(root.dcql_query_json);
    } else if (root?.dcql_query && typeof root.dcql_query === 'object') {
      dcql = root.dcql_query;
    }

    const first = Array.isArray(dcql?.credentials) ? dcql.credentials[0] : null;
    const docType = first?.meta?.doctype_value ? String(first.meta.doctype_value) : null;
    const claims = [];
    if (Array.isArray(first?.claims)) {
      for (const c of first.claims) {
        const key = Array.isArray(c?.path) && c.path.length > 0
          ? String(c.path[c.path.length - 1])
          : (c?.claim_name ? String(c.claim_name) : '');
        if (!key) continue;
        claims.push({
          key,
          label: friendlyClaimLabel(key),
          sensitive: isSensitiveClaimKey(key),
        });
      }
    }
    return {
      docType,
      claims,
      requestsIndividualNumber: claims.some((c) => c.sensitive),
      statutoryLawName,
      statutoryPurpose,
    };
  } catch {
    return empty;
  }
}

/** Read a credential message from the flat wire format or an older PWA envelope. */
export function readCredentialMessageText(payload) {
  const body = payload?.text ?? payload?.body?.text ?? payload?.body ?? payload;
  return typeof body === 'string' ? body : JSON.stringify(body);
}

/**
 * Encodes a wire-compatible `sorane.credential.disclosure.v1` JSON string containing ONLY
 * the explicitly selected claims (matching Android & iOS).
 */
export function encodeSelectiveDisclosure({ source, documentKind, claims, requestEnvelopeId = null }) {
  const cleanClaims = {};
  for (const [k, v] of Object.entries(claims || {})) {
    if (v != null && String(v).trim() !== '') {
      cleanClaims[k] = String(v);
    }
  }
  const obj = {
    schema: SELECTIVE_DISCLOSURE_SCHEMA,
    source: String(source || 'Webウォレット'),
    document_kind: String(documentKind || CARD_KINDS.MY_NUMBER_CARD),
    claims: cleanClaims,
  };
  if (requestEnvelopeId) obj.in_reply_to = String(requestEnvelopeId);
  return JSON.stringify(obj);
}

/**
 * Decodes a `credential.disclosure` payload (string or object) into `{ source, documentKind, claims }`.
 */
export function decodeSelectiveDisclosure(rawOrObj) {
  if (!rawOrObj) return { source: null, documentKind: null, claims: {} };
  try {
    const obj = typeof rawOrObj === 'string' ? JSON.parse(rawOrObj) : rawOrObj;
    const claims = {};
    if (obj?.claims && typeof obj.claims === 'object') {
      for (const [k, v] of Object.entries(obj.claims)) {
        claims[k] = String(v ?? '');
      }
    }
    return {
      source: obj?.source ? String(obj.source) : null,
      documentKind: obj?.document_kind ? String(obj.document_kind) : null,
      claims,
    };
  } catch {
    return { source: null, documentKind: null, claims: {} };
  }
}

/**
 * Builds a minimal DCQL query JSON string + OID4VP request payload object.
 * Rejects Individual Number claims unless statutoryBasis is provided.
 */
export function buildOid4vpRequestEnvelopePayload({
  docType,
  namespace,
  claimNames,
  clientId,
  nonce = undefined,
  statutoryBasis = null,
}) {
  const cleanClaims = (claimNames || []).map((c) => String(c).trim()).filter(Boolean);
  const requestsSensitive = cleanClaims.some((c) => isSensitiveClaimKey(c));
  if (requestsSensitive) {
    if (!statutoryBasis?.law_name || !statutoryBasis?.provision || !statutoryBasis?.purpose) {
      throw new Error('個人番号を要求する場合は根拠法令・条項・利用目的の指定が必須です');
    }
  }
  const dcqlObj = {
    credentials: [
      {
        id: 'mdl',
        format: 'mso_mdoc',
        meta: { doctype_value: docType },
        claims: cleanClaims.map((c) => ({ path: [namespace, c] })),
      },
    ],
  };
  const req = {
    protocol: 'openid4vp-v1-unsigned',
    nonce: nonce || crypto.randomUUID().replace(/-/g, ''),
    client_id: clientId || 'https://send.sorane.dev',
    dcql_query_json: JSON.stringify(dcqlObj),
  };
  if (statutoryBasis && requestsSensitive) {
    req.statutory_basis = {
      law_name: String(statutoryBasis.law_name),
      provision: String(statutoryBasis.provision),
      purpose: String(statutoryBasis.purpose),
      authorized_verifier_id: String(statutoryBasis.authorized_verifier_id || req.client_id),
    };
  }
  return req;
}

/**
 * Builds a strictly non-PII card index for rendering locked Wallet card silhouettes before
 * Passkey / passphrase decryption.
 */
export function buildNonPiiWalletIndex(cardsMap) {
  const out = [];
  for (const kind of Object.values(CARD_KINDS)) {
    const card = cardsMap?.[kind];
    if (!card) continue;
    out.push({
      kind,
      hasPortrait: Boolean(card.portraitDataUrl),
      hasIndividualNumber: Boolean(card.individualNumber && String(card.individualNumber).trim()),
      hasPassportEvidence: kind === CARD_KINDS.PASSPORT,
    });
  }
  return out;
}
