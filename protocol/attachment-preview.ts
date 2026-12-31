// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Zero-knowledge, lazy-loaded WebAssembly attachment preview helpers for
 * `@sorane/xml` v0.13.0 (`sorane-dev/xml`: consolidated from `@sorane/gov-xml`; Japanese official/security/geospatial XML / SVG / ZIP / PDF + offline XMLDSig/XAdES-LTV/PAdES-LTV, ZIP-embedded PDF verification, XXE/XSLT/XSW audit & CDR disarming)
 * and `@sorane/mark` v1.2.0 (`sorane-dev/mark`: Markdown / `.procedure.md` / receipt certificates / guide chat).
 *
 * All document bytes stay strictly inside browser memory and render inside a
 * `<iframe sandbox="">` with scripts, network, and same-origin access disabled.
 */

export const PINNED_SORANE_MARK_RELEASE = {
  repo: 'sorane-dev/mark',
  govXmlRepo: 'sorane-dev/xml',
  tag: 'v1.2.0',
  govXmlTag: 'v0.13.0',
  markVersion: '1.2.0',
  govXmlVersion: '0.13.0',
  typesetVersion: '0.3.1',
  assets: {
    govXmlWasm: 'sorane-xml-0.13.0-wasm.tar.gz',
    markWasm: 'sorane-mark-1.2.0-wasm.tar.gz',
    typesetWasm: 'sorane-typeset-0.3.1-wasm.tar.gz',
  },
  sha256: {
    'sorane-xml-0.13.0-wasm.tar.gz': '73f29cb5851826e77a0583c68fd3adf9d80a08a076143cef15a4098ce72bbadf',
    'sorane-mark-1.2.0-wasm.tar.gz': '8558392947435484d9ba6e2d204ca03a244f6e291a6f0fee1c3ab3d958fbdadd',
    'sorane-typeset-0.3.1-wasm.tar.gz': '27ab952ddc8a0045bbf1a70bbae18e6d415e248757be0fb92db0309603e80f1c',
  },
} as const;

export const DEFAULT_GOV_XML_LOADER_URL = './wasm/gov-xml/loader.mjs';
export const DEFAULT_MARK_LOADER_URL = './wasm/mark/loader.mjs';
export const MAX_PREVIEW_ATTACHMENT_BYTES = 16 * 1024 * 1024;

export type AttachmentPreviewKind = 'gov-xml' | 'markdown';
export type XmlCdrProfile = 'gov_document' | 'strict' | 'ai_ingest';

export interface GovXmlWasmLoader {
  inspectXmlJson(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  inspectXmlHtml(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  inspectXmlPrintableHtml?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  inspectXmlMarkdown?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  inspectXmlSvg?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  verifyXmlSignaturesJson?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  auditXmlSecurityJson?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  disarmDocumentJson?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  processDocumentJson?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
  renderPackageJson?(input: Uint8Array, options?: Record<string, unknown>): Promise<string>;
}

export interface MarkWasmLoader {
  renderStandaloneHtml?(
    source: string,
    optionsJson?: string,
    standaloneOptionsJson?: string,
  ): Promise<string>;
  renderJson?(source: string, optionsJson?: string): Promise<string>;
  analyzeJson?(source: string, optionsJson?: string): Promise<string>;
}

export interface XmlSignatureSummary {
  present: boolean;
  count: number;
  allValid: boolean;
  label: string;
  ltvProfiles?: string[];
  details: string[];
}

export interface XmlSecurityAuditSummary {
  safe: boolean;
  blockedByStrictParser: boolean;
  findingCount: number;
  highestSeverity: 'none' | 'info' | 'low' | 'medium' | 'high' | 'critical';
  label: string;
  details: string[];
}

export interface XmlCdrSummary {
  available: boolean;
  profile: string;
  outputSafe: boolean;
  strippedCount: number;
  rewrittenCount: number;
  signaturePresent: boolean;
  signatureInvalidated: boolean;
  inputSha256?: string;
  outputSha256?: string;
  outputMime?: string;
  outputExtension?: string;
  label: string;
  details: string[];
}

export interface DisarmedAttachmentResult {
  filename: string;
  mimeType: string;
  extension: string;
  bytes: Uint8Array;
  summary: XmlCdrSummary;
  sarifJson?: string;
  report: Record<string, unknown>;
}

export interface AttachmentPreviewResult {
  kind: AttachmentPreviewKind;
  filename: string;
  title: string;
  engine: string;
  wasmLoaded: boolean;
  formatId?: string | null;
  formatName?: string | null;
  sandboxHtml: string;
  printableHtml?: string;
  formHtml?: string | null;
  structuredJson?: string;
  signatures?: XmlSignatureSummary;
  securityAudit?: XmlSecurityAuditSummary;
  cdr?: XmlCdrSummary;
  notice?: string;
}

const GOV_XML_EXT_RE = /\.(?:xml|xtx|xbrl|ixbrl|gml|landxml|kml|gpx|rdf|opf|ncx|ifcxml|rss|atom|zip|xsl|xslt|svg|pdf)$/i;
const MARKDOWN_EXT_RE = /\.(?:md|markdown|mkd)$/i;

export function escapeHtmlText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isZipBytes(bytes?: Uint8Array): boolean {
  return Boolean(
    bytes
    && bytes.byteLength >= 4
    && bytes[0] === 0x50
    && bytes[1] === 0x4b
    && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07),
  );
}

function isPdfBytes(bytes?: Uint8Array): boolean {
  if (!bytes || bytes.byteLength < 5) return false;
  const limit = Math.min(bytes.byteLength, 1024);
  for (let i = 0; i <= limit - 5; i++) {
    if (bytes[i] === 0x3c) return false; // XML '<' before any %PDF- header
    if (
      bytes[i] === 0x25
      && bytes[i + 1] === 0x50
      && bytes[i + 2] === 0x44
      && bytes[i + 3] === 0x46
      && bytes[i + 4] === 0x2d
    ) {
      return true;
    }
  }
  return false;
}

function looksLikeXmlBytes(bytes?: Uint8Array): boolean {
  if (!bytes || bytes.byteLength < 5) return false;
  const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 256)).replace(/^\uFEFF/, '').trimStart();
  return head.startsWith('<?xml') || /^<[A-Za-z_][\w:.-]*[\s>]/.test(head);
}

export function classifyPreviewKind(params: {
  filename?: string | null;
  mimeType?: string | null;
  bytes?: Uint8Array;
}): AttachmentPreviewKind | null {
  const name = (params.filename || '').trim();
  const mime = (params.mimeType || '').trim().toLowerCase();

  if (MARKDOWN_EXT_RE.test(name) || mime === 'text/markdown' || mime === 'text/x-markdown') {
    return 'markdown';
  }
  if (
    GOV_XML_EXT_RE.test(name)
    || mime === 'application/xml'
    || mime === 'text/xml'
    || mime === 'application/pdf'
    || mime === 'application/zip'
    || mime === 'application/x-zip-compressed'
    || mime.endsWith('+xml')
  ) {
    return 'gov-xml';
  }
  if (isZipBytes(params.bytes) || isPdfBytes(params.bytes) || looksLikeXmlBytes(params.bytes)) {
    return 'gov-xml';
  }
  return null;
}

const SANDBOX_META_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; font-src 'none'; script-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';";

const SANDBOX_BASE_CSS = [
  ':root{color-scheme:light dark;font-family:system-ui,-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;}',
  'body{margin:0;padding:16px 20px;line-height:1.65;font-size:14px;color:#172033;background:#ffffff;word-break:break-word;}',
  '@media(prefers-color-scheme:dark){body{color:#e6edf7;background:#0f172a;}table,th,td{border-color:#334155;}th{background:#1e293b;}pre,code{background:#1e293b;}}',
  'h1,h2,h3{margin:0.8em 0 0.4em;line-height:1.35;}',
  'table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px;}',
  'th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;}',
  'th{background:#f1f5f9;font-weight:600;}',
  'pre{background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;padding:10px 12px;overflow:auto;font-size:12px;}',
  'code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;}',
  '.sorane-preview-notice{padding:8px 12px;border-radius:6px;background:#fef3c7;color:#78350f;border:1px solid #f59e0b;margin-bottom:12px;font-size:12.5px;}',
].join('');

export function buildSandboxedPreviewDocument(
  bodyOrHtml: string,
  options: { title?: string; notice?: string; isFullDocument?: boolean; fontCss?: string; allowDataFontCsp?: boolean } = {},
): string {
  const title = escapeHtmlText(options.title || 'soraneSend ローカルプレビュー');
  const noticeHtml = options.notice
    ? `<div class="sorane-preview-notice" role="note">${escapeHtmlText(options.notice)}</div>`
    : '';
  const cspContent = options.allowDataFontCsp
    ? SANDBOX_META_CSP.replace("font-src 'none'", 'font-src data:')
    : SANDBOX_META_CSP;
  const fontStyleTag = options.fontCss
    ? `<style data-bunsen-font="true">${options.fontCss}</style>`
    : '';
  if (options.isFullDocument && /<html[\s>]/i.test(bodyOrHtml)) {
    // Strip any <script> tags defensively and inject strict meta CSP into <head>
    const stripped = bodyOrHtml.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '');
    const cspTag = `<meta http-equiv="Content-Security-Policy" content="${cspContent}">${fontStyleTag}`;
    if (/<head[\s>]/i.test(stripped)) {
      return stripped.replace(/<head([^>]*)>/i, `<head$1>${cspTag}`);
    }
    return `<!doctype html><html><head><meta charset="utf-8">${cspTag}</head><body>${noticeHtml}${stripped}</body></html>`;
  }
  return [
    '<!doctype html>',
    '<html lang="ja">',
    '<head>',
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="${cspContent}">`,
    `<title>${title}</title>`,
    `<style>${SANDBOX_BASE_CSS}</style>`,
    fontStyleTag,
    '</head>',
    '<body>',
    noticeHtml,
    bodyOrHtml,
    '</body>',
    '</html>',
  ].join('');
}

function formatLtvSummary(item: Record<string, unknown>): { profile?: string; note?: string } {
  const xades = item.xades_ltv && typeof item.xades_ltv === 'object'
    ? (item.xades_ltv as Record<string, unknown>)
    : null;
  if (xades && typeof xades.profile === 'string' && xades.profile) {
    const parts: string[] = [];
    if (typeof xades.certificate_values_count === 'number' && xades.certificate_values_count > 0) {
      parts.push(`Cert ${xades.certificate_values_count}`);
    }
    if (typeof xades.crl_values_count === 'number' && xades.crl_values_count > 0) {
      parts.push(`CRL ${xades.crl_values_count}`);
    }
    if (typeof xades.ocsp_values_count === 'number' && xades.ocsp_values_count > 0) {
      parts.push(`OCSP ${xades.ocsp_values_count}`);
    }
    if (typeof xades.archive_timestamps_count === 'number' && xades.archive_timestamps_count > 0) {
      parts.push(`ArchiveTS ${xades.archive_timestamps_count}`);
    }
    return { profile: xades.profile, ...(parts.length > 0 ? { note: parts.join('/') } : {}) };
  }
  const pades = item.pades_ltv && typeof item.pades_ltv === 'object'
    ? (item.pades_ltv as Record<string, unknown>)
    : null;
  if (pades && typeof pades.profile === 'string' && pades.profile) {
    const parts: string[] = [];
    if (typeof pades.dss_certs_count === 'number' && pades.dss_certs_count > 0) {
      parts.push(`Cert ${pades.dss_certs_count}`);
    }
    if (typeof pades.dss_crls_count === 'number' && pades.dss_crls_count > 0) {
      parts.push(`CRL ${pades.dss_crls_count}`);
    }
    if (typeof pades.dss_ocsps_count === 'number' && pades.dss_ocsps_count > 0) {
      parts.push(`OCSP ${pades.dss_ocsps_count}`);
    }
    if (typeof pades.dss_vri_count === 'number' && pades.dss_vri_count > 0) {
      parts.push(`VRI ${pades.dss_vri_count}`);
    }
    return { profile: pades.profile, ...(parts.length > 0 ? { note: `/DSS ${parts.join('/')}` } : {}) };
  }
  return {};
}

export function summarizeXmlSignatures(raw: unknown): XmlSignatureSummary {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  let list: unknown[];
  if (Array.isArray(obj.signatures)) {
    list = obj.signatures;
  } else if (Array.isArray(raw)) {
    list = raw;
  } else if (Array.isArray(obj.sources) || Array.isArray(obj.pdf_sources)) {
    list = [];
    for (const src of Array.isArray(obj.sources) ? obj.sources : []) {
      const s = (src && typeof src === 'object' ? src : {}) as Record<string, unknown>;
      if (Array.isArray(s.signatures)) list.push(...s.signatures);
    }
    for (const pdfSrc of Array.isArray(obj.pdf_sources) ? obj.pdf_sources : []) {
      const p = (pdfSrc && typeof pdfSrc === 'object' ? pdfSrc : {}) as Record<string, unknown>;
      if (typeof p.error === 'string' && p.error) {
        list.push({ valid: false, sub_filter: 'PDF', error: `${typeof p.entry === 'string' ? `${p.entry}: ` : ''}${p.error}` });
      }
      if (Array.isArray(p.signatures)) list.push(...p.signatures);
    }
  } else {
    list = [];
  }
  if (list.length === 0) {
    return {
      present: false,
      count: 0,
      allValid: true,
      label: 'XMLDSig 署名なし',
      details: [],
    };
  }
  let validCount = 0;
  const details: string[] = [];
  const ltvProfiles = new Set<string>();
  for (let i = 0; i < list.length; i++) {
    const item = (list[i] && typeof list[i] === 'object' ? list[i] : {}) as Record<string, unknown>;
    const sigVal = item.signature_value && typeof item.signature_value === 'object'
      ? (item.signature_value as Record<string, unknown>)
      : null;
    const pdfCheck = item.check && typeof item.check === 'object'
      ? (item.check as Record<string, unknown>)
      : null;
    const refs = Array.isArray(item.references) ? item.references : [];
    const timestamps = Array.isArray(item.timestamps) ? item.timestamps : [];
    const pdfTs = item.timestamp && typeof item.timestamp === 'object'
      ? (item.timestamp as Record<string, Record<string, unknown>>)
      : null;
    const govXmlOk = sigVal !== null
      && sigVal.status === 'match'
      && refs.every((r) => (r as Record<string, Record<string, unknown>>)?.digest?.status === 'match')
      && timestamps.every((ts) => (ts as Record<string, Record<string, unknown>>)?.check?.status === 'match');
    const pdfOk = pdfCheck !== null
      && pdfCheck.status === 'match'
      && (pdfTs === null || pdfTs.check?.status === 'match');
    const ok = item.valid === true || item.status === 'valid' || item.verified === true || govXmlOk || pdfOk;
    if (ok) validCount++;
    const alg = typeof item.signature_algorithm === 'string'
      ? item.signature_algorithm
      : typeof item.algorithm === 'string'
        ? item.algorithm
        : typeof item.sub_filter === 'string'
          ? item.sub_filter
          : 'XMLDSig';
    const embeddedCerts = Array.isArray(item.embedded_certificates) ? item.embedded_certificates : [];
    const firstCn = (embeddedCerts[0] as Record<string, Record<string, unknown>> | undefined)?.identity?.subject_cn;
    const subject = typeof item.signer_subject === 'string'
      ? item.signer_subject
      : typeof item.subject === 'string'
        ? item.subject
        : typeof firstCn === 'string'
          ? firstCn
          : typeof item.signer_name === 'string'
            ? item.signer_name
            : '';
    const isPdfReport = pdfCheck !== null || typeof item.sub_filter === 'string';
    const pdfMeta: string[] = [];
    if (isPdfReport) {
      if (typeof item.doc_mdp_permission === 'number') pdfMeta.push(`DocMDP P=${item.doc_mdp_permission}`);
      if (typeof item.reason === 'string' && item.reason) pdfMeta.push(item.reason);
      if (typeof item.location === 'string' && item.location) pdfMeta.push(item.location);
    }
    const err = typeof item.error === 'string'
      ? item.error
      : typeof pdfCheck?.reason === 'string'
        ? pdfCheck.reason
        : typeof sigVal?.reason === 'string'
          ? sigVal.reason
          : !isPdfReport && typeof item.reason === 'string'
            ? item.reason
            : '';
    const ltv = formatLtvSummary(item);
    if (ltv.profile) ltvProfiles.add(ltv.profile);
    const ltvPart = ltv.profile ? ` · ${ltv.profile}${ltv.note ? ` (${ltv.note})` : ''}` : '';
    const metaPart = pdfMeta.length > 0 ? ` · ${pdfMeta.join(' / ')}` : '';
    details.push(
      `#${i + 1} ${ok ? 'PASS' : 'FAIL'} (${alg}${ltvPart}${subject ? ` · ${subject}` : ''}${metaPart}${err ? ` · ${err}` : ''})`,
    );
  }
  const allValid = validCount === list.length;
  const profileList = [...ltvProfiles];
  const ltvTag = profileList.length > 0 ? ` · ${profileList.join('/')}` : '';
  return {
    present: true,
    count: list.length,
    allValid,
    label: allValid
      ? `✅ XMLDSig 署名検証済 (${validCount}/${list.length}${ltvTag})`
      : `❌ XMLDSig 署名検証失敗 (${validCount}/${list.length}${ltvTag})`,
    ...(profileList.length > 0 ? { ltvProfiles: profileList } : {}),
    details,
  };
}

export function buildFallbackXmlPreview(bytes: Uint8Array, filename: string, reason?: string): AttachmentPreviewResult {
  const zip = isZipBytes(bytes);
  const pdf = isPdfBytes(bytes);
  const notice =
    `WASM 公文書ビューア (@sorane/xml v${PINNED_SORANE_MARK_RELEASE.govXmlVersion}) が未配置のため簡易表示しています`
    + '（運用側で npm run wasm:fetch && npm run build:site を実行すると様式表示・電子署名検証が有効になります）。'
    + (reason ? ` [${reason}]` : '');
  if (zip || pdf) {
    const label = pdf ? 'PDF 文書' : 'ZIP パッケージ';
    const body = `<p>${label}（${bytes.byteLength.toLocaleString('en-US')} bytes）。${pdf ? 'PDF 電子署名・RFC 3161 タイムスタンプ検証' : '公文書 ZIP の構造化展開・XSLT 様式表示・e-Gov 署名検証'}には <code>@sorane/xml</code> v${PINNED_SORANE_MARK_RELEASE.govXmlVersion} WASM パックが必要です。</p>`;
    return {
      kind: 'gov-xml',
      filename,
      title: filename,
      engine: 'fallback-local',
      wasmLoaded: false,
      formatId: pdf ? 'pdf' : 'zip',
      formatName: `${label}（簡易表示）`,
      sandboxHtml: buildSandboxedPreviewDocument(body, { title: filename, notice }),
      notice,
    };
  }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 65536));
  const rootMatch = /<([A-Za-z_][\w:.-]*)(?=[\s/>])/.exec(text.replace(/<\?[\s\S]*?\?>/g, '').replace(/<!--[\s\S]*?-->/g, ''));
  const rootTag = rootMatch ? rootMatch[1] : null;
  const snippet = text.length >= 65536 ? `${text}\n… (truncated)` : text;
  const body = `${rootTag ? `<p>ルート要素: <code>&lt;${escapeHtmlText(rootTag)}&gt;</code></p>` : ''}<pre>${escapeHtmlText(snippet)}</pre>`;
  return {
    kind: 'gov-xml',
    filename,
    title: filename,
    engine: 'fallback-local',
    wasmLoaded: false,
    formatId: rootTag,
    formatName: rootTag ? `XML (${rootTag})` : 'XML（簡易表示）',
    sandboxHtml: buildSandboxedPreviewDocument(body, { title: filename, notice }),
    notice,
  };
}

export function buildFallbackMarkdownPreview(text: string, filename: string, reason?: string): AttachmentPreviewResult {
  const notice =
    `WASM Markdown レンダラー (@sorane/mark v${PINNED_SORANE_MARK_RELEASE.markVersion}) が未配置のためプレーン表示しています`
    + '（運用側で npm run wasm:fetch && npm run build:site を実行すると図表・仕様ブロック付きで表示されます）。'
    + (reason ? ` [${reason}]` : '');
  const snippet = text.length > 131072 ? `${text.slice(0, 131072)}\n… (truncated)` : text;
  const body = `<pre>${escapeHtmlText(snippet)}</pre>`;
  return {
    kind: 'markdown',
    filename,
    title: filename,
    engine: 'fallback-local',
    wasmLoaded: false,
    sandboxHtml: buildSandboxedPreviewDocument(body, { title: filename, notice }),
    notice,
  };
}

async function loadDynamicModule<T>(url: string): Promise<T> {
  return (await import(url)) as T;
}

const AUDIT_SEVERITY_RANK: Record<XmlSecurityAuditSummary['highestSeverity'], number> = {
  none: 0,
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

export function summarizeXmlSecurityAudit(raw: unknown): XmlSecurityAuditSummary {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const findings = Array.isArray(obj.findings) ? obj.findings : [];
  const blocked = obj.blocked_by_strict_parser === true;
  let highest: XmlSecurityAuditSummary['highestSeverity'] = 'none';
  const details: string[] = [];

  for (const item of findings) {
    if (!item || typeof item !== 'object') continue;
    const f = item as Record<string, unknown>;
    const rawSev = typeof f.severity === 'string' ? f.severity.toLowerCase() : 'info';
    const sev: XmlSecurityAuditSummary['highestSeverity'] =
      rawSev === 'critical' || rawSev === 'high' || rawSev === 'medium' || rawSev === 'low' || rawSev === 'info'
        ? rawSev
        : 'info';
    if (AUDIT_SEVERITY_RANK[sev] > AUDIT_SEVERITY_RANK[highest]) {
      highest = sev;
    }
    const code = typeof f.code === 'string' ? f.code : 'finding';
    const loc = typeof f.location === 'string' && f.location ? ` (${f.location})` : '';
    const msg = typeof f.message === 'string' ? f.message : '';
    details.push(`[${sev.toUpperCase()}] ${code}${loc}: ${msg}`.trim());
  }

  const safe = obj.safe === true && !blocked && findings.length === 0;
  const label = blocked
    ? `XML セキュリティ遮断 (${findings.length}件・最大 ${highest.toUpperCase()})`
    : safe
      ? '静的セキュリティ監査: 問題なし (XXE/XSLT/XSW)'
      : `XML セキュリティ警告 (${findings.length}件・最大 ${highest.toUpperCase()})`;

  return {
    safe,
    blockedByStrictParser: blocked,
    findingCount: findings.length,
    highestSeverity: highest,
    label,
    details,
  };
}

export function summarizeXmlCdrReport(
  raw: unknown,
  meta: { outputMime?: unknown; outputExtension?: unknown } = {},
): XmlCdrSummary {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const profile = typeof obj.profile === 'string' && obj.profile ? obj.profile : 'gov_document';
  const outputSafe = obj.output_safe === true;
  const strippedCount = typeof obj.stripped_count === 'number' ? obj.stripped_count : 0;
  const rewrittenCount = typeof obj.rewritten_count === 'number' ? obj.rewritten_count : 0;
  const signaturePresent = obj.signature_present === true;
  const signatureInvalidated = obj.signature_invalidated === true;
  const inputSha256 = typeof obj.input_sha256 === 'string' ? obj.input_sha256 : undefined;
  const outputSha256 = typeof obj.output_sha256 === 'string' ? obj.output_sha256 : undefined;
  const outputMime = typeof meta.outputMime === 'string' ? meta.outputMime : undefined;
  const outputExtension = typeof meta.outputExtension === 'string' ? meta.outputExtension : undefined;
  const actions = Array.isArray(obj.actions) ? obj.actions : [];
  const details: string[] = [];
  for (const item of actions) {
    if (!item || typeof item !== 'object') continue;
    const act = item as Record<string, unknown>;
    const kind = typeof act.kind === 'string' ? act.kind : 'action';
    const rule = typeof act.rule_id === 'string' ? act.rule_id : '';
    const loc = typeof act.location === 'string' && act.location ? ` (${act.location})` : '';
    const detail = typeof act.detail === 'string' ? act.detail : '';
    details.push(`[${kind}] ${rule}${loc}${detail ? `: ${detail}` : ''}`.trim());
  }

  let label: string;
  if (strippedCount > 0 || rewrittenCount > 0) {
    label = `CDR 無害化可 (除去 ${strippedCount}件・書換 ${rewrittenCount}件${signatureInvalidated ? '・署名無効化あり' : ''})`;
  } else if (outputSafe) {
    label = `CDR 検査済 (除去不要${signaturePresent ? '・署名保持可' : ''})`;
  } else {
    label = 'CDR 要確認';
  }

  return {
    available: true,
    profile,
    outputSafe,
    strippedCount,
    rewrittenCount,
    signaturePresent,
    signatureInvalidated,
    ...(inputSha256 ? { inputSha256 } : {}),
    ...(outputSha256 ? { outputSha256 } : {}),
    ...(outputMime ? { outputMime } : {}),
    ...(outputExtension ? { outputExtension } : {}),
    label,
    details,
  };
}

function decodeBase64Bytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function disarmGovXmlAttachment(
  bytes: Uint8Array,
  filename: string,
  options: {
    profile?: XmlCdrProfile;
    loaderUrl?: string;
    loader?: GovXmlWasmLoader;
    wasmOptions?: Record<string, unknown>;
  } = {},
): Promise<DisarmedAttachmentResult> {
  if (bytes.byteLength > MAX_PREVIEW_ATTACHMENT_BYTES) {
    throw new Error(`添付サイズがプレビュー上限 (${Math.floor(MAX_PREVIEW_ATTACHMENT_BYTES / (1024 * 1024))} MiB) を超えています`);
  }
  if (isPdfBytes(bytes)) {
    throw new Error('PDF は CDR 無害化の対象外です（署名検証のみ対応）');
  }
  const loader = options.loader ?? await loadDynamicModule<GovXmlWasmLoader>(options.loaderUrl ?? DEFAULT_GOV_XML_LOADER_URL);
  if (typeof loader.disarmDocumentJson !== 'function') {
    throw new Error(`CDR 無害化には @sorane/xml v${PINNED_SORANE_MARK_RELEASE.govXmlVersion} WASM が必要です`);
  }
  const profile: XmlCdrProfile = options.profile ?? 'gov_document';
  const wasmOpts = { variant: 'full', ...(options.wasmOptions ?? {}), disarm: { profile } };
  const rawJson = await loader.disarmDocumentJson(bytes, wasmOpts);
  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  const outputBase64 = typeof parsed.output_base64 === 'string' ? parsed.output_base64 : '';
  if (!outputBase64) {
    throw new Error('CDR 無害化出力が生成されませんでした');
  }
  const extension = typeof parsed.extension === 'string' && parsed.extension ? parsed.extension.replace(/^\./, '') : 'xml';
  const mimeType = typeof parsed.mime_type === 'string' && parsed.mime_type ? parsed.mime_type : 'application/xml';
  const report = (parsed.report && typeof parsed.report === 'object' ? parsed.report : {}) as Record<string, unknown>;
  const summary = summarizeXmlCdrReport(report, { outputMime: mimeType, outputExtension: extension });
  const base = (filename || 'document').replace(/\.[^.]+$/, '') || 'document';
  const outFilename = `${base}.disarmed.${extension}`;
  const sarifJson = typeof parsed.sarif_json === 'string' && parsed.sarif_json ? parsed.sarif_json : undefined;

  return {
    filename: outFilename,
    mimeType,
    extension,
    bytes: decodeBase64Bytes(outputBase64),
    summary,
    ...(sarifJson ? { sarifJson } : {}),
    report,
  };
}

export async function previewGovXmlAttachment(
  bytes: Uint8Array,
  filename: string,
  options: {
    loaderUrl?: string;
    loader?: GovXmlWasmLoader;
    wasmOptions?: Record<string, unknown>;
  } = {},
): Promise<AttachmentPreviewResult> {
  if (bytes.byteLength > MAX_PREVIEW_ATTACHMENT_BYTES) {
    throw new Error(`添付サイズがプレビュー上限 (${Math.floor(MAX_PREVIEW_ATTACHMENT_BYTES / (1024 * 1024))} MiB) を超えています`);
  }
  let loader: GovXmlWasmLoader;
  try {
    loader = options.loader ?? await loadDynamicModule<GovXmlWasmLoader>(options.loaderUrl ?? DEFAULT_GOV_XML_LOADER_URL);
  } catch (err) {
    return buildFallbackXmlPreview(bytes, filename, err instanceof Error ? err.message : 'loader unavailable');
  }

  const wasmOpts = { variant: 'full', ...(options.wasmOptions ?? {}) };
  let securityAudit: XmlSecurityAuditSummary | undefined;
  let rawAuditObj: unknown = undefined;
  let cdr: XmlCdrSummary | undefined;
  let pipelineDoc: Record<string, unknown> | null = null;

  if (!isPdfBytes(bytes)) {
    if (typeof loader.processDocumentJson === 'function') {
      try {
        const proc = JSON.parse(await loader.processDocumentJson(bytes, wasmOpts)) as Record<string, unknown>;
        if (proc.security_audit && typeof proc.security_audit === 'object') {
          rawAuditObj = proc.security_audit;
          securityAudit = summarizeXmlSecurityAudit(rawAuditObj);
        }
        if (proc.disarm_report && typeof proc.disarm_report === 'object') {
          cdr = summarizeXmlCdrReport(proc.disarm_report, {
            outputMime: proc.disarm_output_mime,
            outputExtension: proc.disarm_output_extension,
          });
        }
        if (proc.document && typeof proc.document === 'object') {
          pipelineDoc = proc.document as Record<string, unknown>;
        }
      } catch {
        // Fall back to discrete auditXmlSecurityJson + inspectXmlJson below.
      }
    }
    if (!securityAudit && typeof loader.auditXmlSecurityJson === 'function') {
      try {
        const auditJson = await loader.auditXmlSecurityJson(bytes, wasmOpts);
        rawAuditObj = JSON.parse(auditJson);
        securityAudit = summarizeXmlSecurityAudit(rawAuditObj);
      } catch {
        securityAudit = undefined;
      }
    }
  }

  if (securityAudit?.blockedByStrictParser) {
    const detailItems = securityAudit.details
      .map((d) => `<li>${escapeHtmlText(d)}</li>`)
      .join('');
    const body =
      `<h1>${escapeHtmlText(filename)}</h1>`
      + `<p><strong>${escapeHtmlText(securityAudit.label)}</strong></p>`
      + '<p>危険な XML 構文（XXE / 内部 DTD サブセット等）が検出されたため、厳格パーサによりプレビュー展開を遮断しました。</p>'
      + (detailItems ? `<ul>${detailItems}</ul>` : '');
    return {
      kind: 'gov-xml',
      filename,
      title: filename,
      engine: `@sorane/xml@${PINNED_SORANE_MARK_RELEASE.govXmlVersion}`,
      wasmLoaded: true,
      formatId: 'xml-security-blocked',
      formatName: 'XML セキュリティ監査（遮断）',
      sandboxHtml: buildSandboxedPreviewDocument(body, { title: filename, notice: securityAudit.label }),
      structuredJson: JSON.stringify(rawAuditObj, null, 2),
      securityAudit,
      notice: securityAudit.label,
    };
  }

  let signatures: XmlSignatureSummary | undefined;
  let rawSigObj: unknown = undefined;
  if (typeof loader.verifyXmlSignaturesJson === 'function') {
    try {
      const sigJson = await loader.verifyXmlSignaturesJson(bytes, wasmOpts);
      rawSigObj = JSON.parse(sigJson);
      signatures = summarizeXmlSignatures(rawSigObj);
    } catch {
      signatures = {
        present: false,
        count: 0,
        allValid: true,
        label: '電子署名検証対象外',
        details: [],
      };
    }
  }

  if (isPdfBytes(bytes)) {
    const detailList = signatures?.details?.length
      ? `<ul>${signatures.details.map((d) => `<li>${escapeHtmlText(d)}</li>`).join('')}</ul>`
      : '<p>埋め込み電子署名は検出されませんでした。</p>';
    const body = `<h1>${escapeHtmlText(filename)}</h1><p><strong>${escapeHtmlText(signatures?.label || 'PDF 電子署名検査完了')}</strong>（${bytes.byteLength.toLocaleString('en-US')} bytes）</p>${detailList}`;
    return {
      kind: 'gov-xml',
      filename,
      title: filename,
      engine: `@sorane/xml@${PINNED_SORANE_MARK_RELEASE.govXmlVersion}`,
      wasmLoaded: true,
      formatId: 'pdf',
      formatName: 'PDF 電子署名検査',
      sandboxHtml: buildSandboxedPreviewDocument(body, { title: filename }),
      ...(rawSigObj !== undefined ? { structuredJson: JSON.stringify(rawSigObj, null, 2) } : {}),
      ...(signatures ? { signatures } : {}),
    };
  }

  const doc = pipelineDoc ?? (JSON.parse(await loader.inspectXmlJson(bytes, wasmOpts)) as Record<string, unknown>);
  const summaryHtml = await loader.inspectXmlHtml(bytes, wasmOpts);
  const printableHtml = typeof loader.inspectXmlPrintableHtml === 'function'
    ? await loader.inspectXmlPrintableHtml(bytes, wasmOpts)
    : undefined;

  let formHtml: string | null = null;
  if (isZipBytes(bytes) && typeof loader.renderPackageJson === 'function') {
    try {
      const pkg = JSON.parse(await loader.renderPackageJson(bytes, wasmOpts)) as Record<string, unknown>;
      if (typeof pkg.html === 'string' && pkg.html.trim().length > 0) {
        formHtml = buildSandboxedPreviewDocument(pkg.html, { title: filename, isFullDocument: true });
      }
    } catch {
      formHtml = null;
    }
  }

  const formatId = typeof doc.format_id === 'string'
    ? doc.format_id
    : typeof doc.format === 'string'
      ? doc.format
      : null;
  const formatName = typeof doc.format_name === 'string'
    ? doc.format_name
    : typeof doc.title === 'string'
      ? doc.title
      : formatId;
  const title = typeof doc.title === 'string' && doc.title.trim().length > 0 ? doc.title : filename;
  const noticeParts: string[] = [];
  if (securityAudit && !securityAudit.safe) {
    noticeParts.push(`${securityAudit.label}: ${securityAudit.details.slice(0, 3).join(' / ')}`);
  }
  if (cdr && (cdr.strippedCount > 0 || cdr.rewrittenCount > 0)) {
    noticeParts.push(cdr.label);
  }
  const auditNotice = noticeParts.length > 0 ? noticeParts.join(' · ') : undefined;

  return {
    kind: 'gov-xml',
    filename,
    title,
    engine: `@sorane/xml@${PINNED_SORANE_MARK_RELEASE.govXmlVersion}`,
    wasmLoaded: true,
    formatId,
    formatName,
    sandboxHtml: buildSandboxedPreviewDocument(summaryHtml, { title, ...(auditNotice ? { notice: auditNotice } : {}) }),
    ...(printableHtml ? { printableHtml } : {}),
    ...(formHtml ? { formHtml } : {}),
    structuredJson: JSON.stringify(doc, null, 2),
    ...(signatures ? { signatures } : {}),
    ...(securityAudit ? { securityAudit } : {}),
    ...(cdr ? { cdr } : {}),
    ...(auditNotice ? { notice: auditNotice } : {}),
  };
}

export async function previewMarkdownAttachment(
  input: Uint8Array | string,
  filename: string,
  options: {
    loaderUrl?: string;
    loader?: MarkWasmLoader;
  } = {},
): Promise<AttachmentPreviewResult> {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (bytes.byteLength > MAX_PREVIEW_ATTACHMENT_BYTES) {
    throw new Error(`添付サイズがプレビュー上限 (${Math.floor(MAX_PREVIEW_ATTACHMENT_BYTES / (1024 * 1024))} MiB) を超えています`);
  }
  const text = typeof input === 'string' ? input : new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  let loader: MarkWasmLoader;
  try {
    loader = options.loader ?? await loadDynamicModule<MarkWasmLoader>(options.loaderUrl ?? DEFAULT_MARK_LOADER_URL);
  } catch (err) {
    return buildFallbackMarkdownPreview(text, filename, err instanceof Error ? err.message : 'loader unavailable');
  }

  let html: string;
  let isFullDocument = false;
  if (typeof loader.renderStandaloneHtml === 'function') {
    html = await loader.renderStandaloneHtml(text);
    isFullDocument = true;
  } else if (typeof loader.renderJson === 'function') {
    const rendered = JSON.parse(await loader.renderJson(text)) as Record<string, unknown>;
    html = typeof rendered.html === 'string' ? rendered.html : `<pre>${escapeHtmlText(text)}</pre>`;
  } else {
    return buildFallbackMarkdownPreview(text, filename, 'unsupported mark loader');
  }

  let structuredJson: string | undefined;
  if (typeof loader.analyzeJson === 'function') {
    try {
      structuredJson = JSON.stringify(JSON.parse(await loader.analyzeJson(text)), null, 2);
    } catch {
      structuredJson = undefined;
    }
  }

  return {
    kind: 'markdown',
    filename,
    title: filename,
    engine: `@sorane/mark@${PINNED_SORANE_MARK_RELEASE.markVersion}`,
    wasmLoaded: true,
    sandboxHtml: buildSandboxedPreviewDocument(html, { title: filename, isFullDocument }),
    ...(isFullDocument ? { printableHtml: html } : {}),
    ...(structuredJson ? { structuredJson } : {}),
  };
}
