// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import test from 'node:test';
import {
  DEFAULT_GOV_XML_LOADER_URL,
  DEFAULT_MARK_LOADER_URL,
  MAX_PREVIEW_ATTACHMENT_BYTES,
  PINNED_SORANE_MARK_RELEASE,
  buildFallbackMarkdownPreview,
  buildFallbackXmlPreview,
  buildSandboxedPreviewDocument,
  classifyPreviewKind,
  disarmGovXmlAttachment,
  escapeHtmlText,
  previewGovXmlAttachment,
  previewMarkdownAttachment,
  summarizeXmlCdrReport,
  summarizeXmlSecurityAudit,
  summarizeXmlSignatures,
} from '../protocol/attachment-preview.js';

test('classifyPreviewKind detects official XML/ZIP/SVG and Markdown files by extension, MIME, and magic bytes', () => {
  assert.equal(classifyPreviewKind({ filename: 'notice.xml' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'return.xtx' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'edinet.xbrl' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'edinet.ixbrl' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'plateau.gml' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'road.landxml' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'route.kml' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'track.gpx' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'spdx.rdf' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'package.opf' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'model.ifcxml' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'feed.atom' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'diagram.svg' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'egov-package.zip' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'signed.pdf' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'receipt-cert.md' }), 'markdown');
  assert.equal(classifyPreviewKind({ filename: 'intake.procedure.md' }), 'markdown');
  assert.equal(classifyPreviewKind({ filename: 'blob.bin', mimeType: 'text/markdown' }), 'markdown');
  assert.equal(classifyPreviewKind({ filename: 'blob.bin', mimeType: 'application/vnd.custom+xml' }), 'gov-xml');
  assert.equal(classifyPreviewKind({ filename: 'blob.bin', mimeType: 'application/pdf' }), 'gov-xml');
  assert.equal(
    classifyPreviewKind({ filename: 'unknown.dat', bytes: new TextEncoder().encode('<?xml version="1.0"?><Doc/>') }),
    'gov-xml',
  );
  assert.equal(
    classifyPreviewKind({ filename: 'unknown.dat', bytes: new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x00]) }),
    'gov-xml',
  );
  assert.equal(
    classifyPreviewKind({ filename: 'unknown.dat', bytes: new TextEncoder().encode('%PDF-1.7\n') }),
    'gov-xml',
  );
  assert.equal(
    classifyPreviewKind({ filename: 'unknown.dat', bytes: new TextEncoder().encode('   \r\n%PDF-1.7\n') }),
    'gov-xml',
  );
  assert.equal(classifyPreviewKind({ filename: 'photo.png', mimeType: 'image/png' }), null);
  assert.equal(PINNED_SORANE_MARK_RELEASE.repo, 'sorane-dev/mark');
  assert.equal(PINNED_SORANE_MARK_RELEASE.govXmlRepo, 'sorane-dev/xml');
  assert.equal(PINNED_SORANE_MARK_RELEASE.tag, 'v1.2.0');
  assert.equal(PINNED_SORANE_MARK_RELEASE.govXmlTag, 'v0.13.0');
  assert.equal(PINNED_SORANE_MARK_RELEASE.markVersion, '1.2.0');
  assert.equal(PINNED_SORANE_MARK_RELEASE.govXmlVersion, '0.13.0');
  assert.equal(PINNED_SORANE_MARK_RELEASE.assets.markWasm, 'sorane-mark-1.2.0-wasm.tar.gz');
  assert.equal(PINNED_SORANE_MARK_RELEASE.assets.govXmlWasm, 'sorane-xml-0.13.0-wasm.tar.gz');
  assert.equal(DEFAULT_GOV_XML_LOADER_URL, './wasm/gov-xml/loader.mjs');
  assert.equal(DEFAULT_MARK_LOADER_URL, './wasm/mark/loader.mjs');
});

test('buildSandboxedPreviewDocument enforces strict CSP and strips script tags', () => {
  const fragment = buildSandboxedPreviewDocument('<h1>Hello</h1>', { title: '<Report>', notice: 'Local only' });
  assert.match(fragment, /Content-Security-Policy/);
  assert.match(fragment, /script-src 'none'/);
  assert.match(fragment, /&lt;Report&gt;/);
  assert.match(fragment, /Local only/);

  const fullDoc = buildSandboxedPreviewDocument(
    '<!doctype html><html><head><title>X</title></head><body><script>alert(1)</script><p>Safe</p></body></html>',
    { isFullDocument: true },
  );
  assert.doesNotMatch(fullDoc, /<script/i);
  assert.match(fullDoc, /script-src 'none'/);
  assert.match(fullDoc, /<p>Safe<\/p>/);

  const noHead = buildSandboxedPreviewDocument('<html><body><p>Body</p></body></html>', { isFullDocument: true });
  assert.match(noHead, /script-src 'none'/);
  assert.equal(escapeHtmlText(`<&>"'`), '&lt;&amp;&gt;&quot;&#39;');
});

test('summarizeXmlSignatures formats empty, valid, and failed XMLDSig verification reports', () => {
  const none = summarizeXmlSignatures({ signatures: [] });
  assert.equal(none.present, false);
  assert.equal(none.allValid, true);
  assert.match(none.label, /署名なし/);

  const valid = summarizeXmlSignatures({
    signatures: [
      { valid: true, signature_algorithm: 'RSA-SHA256', signer_subject: 'CN=Digital Agency' },
    ],
  });
  assert.equal(valid.present, true);
  assert.equal(valid.allValid, true);
  assert.match(valid.label, /検証済 \(1\/1\)/);
  assert.match(valid.details[0], /Digital Agency/);

  const mixed = summarizeXmlSignatures([
    { status: 'valid', algorithm: 'ECDSA-SHA256' },
    { valid: false, algorithm: 'RSA-SHA256', reason: 'digest mismatch' },
  ]);
  assert.equal(mixed.allValid, false);
  assert.match(mixed.label, /検証失敗 \(1\/2\)/);
  assert.match(mixed.details[1], /digest mismatch/);

  // Real @sorane/gov-xml v0.12.0 XAdES-LTV and PAdES-LTV report shapes
  const govXmlLtv = summarizeXmlSignatures([
    {
      signature_value: { status: 'match' },
      references: [{ digest: { status: 'match' } }],
      timestamps: [{ check: { status: 'match' } }],
      embedded_certificates: [{ identity: { subject_cn: 'Ministry Signer' } }],
      xades_ltv: {
        profile: 'XAdES-A',
        certificate_values_count: 2,
        crl_values_count: 1,
        ocsp_values_count: 1,
        archive_timestamps_count: 1,
      },
    },
    {
      signature_value: { status: 'match' },
      sub_filter: 'ETSI.CAdES.detached',
      pades_ltv: {
        profile: 'PAdES-LTA',
        dss_certs_count: 3,
        dss_crls_count: 1,
        dss_ocsps_count: 1,
        dss_vri_count: 2,
      },
    },
  ]);
  assert.equal(govXmlLtv.allValid, true);
  assert.deepEqual(govXmlLtv.ltvProfiles, ['XAdES-A', 'PAdES-LTA']);
  assert.match(govXmlLtv.label, /XAdES-A\/PAdES-LTA/);
  assert.match(govXmlLtv.details[0], /XAdES-A.*ArchiveTS 1.*Ministry Signer/);
  assert.match(govXmlLtv.details[1], /PAdES-LTA.*\/DSS Cert 3/);

  // @sorane/xml v0.13.0 EgovZipVerification (XML sources + embedded PDF pdf_sources) & PDF metadata
  const egovZip = summarizeXmlSignatures({
    sources: [
      {
        entry: 'shinsei.xml',
        signatures: [
          {
            signature_value: { status: 'match' },
            references: [{ digest: { status: 'match' } }],
            timestamps: [],
          },
        ],
      },
    ],
    pdf_sources: [
      {
        entry: 'notice.pdf',
        signatures: [
          {
            sub_filter: 'ETSI.CAdES.detached',
            check: { status: 'match' },
            timestamp: { check: { status: 'match' } },
            signer_name: '総務省大臣官房',
            reason: '公文書発行承認',
            location: 'Tokyo',
            doc_mdp_permission: 1,
            pades_ltv: { profile: 'PAdES-LT', dss_certs_count: 2 },
          },
        ],
      },
    ],
  });
  assert.equal(egovZip.allValid, true);
  assert.equal(egovZip.count, 2);
  assert.deepEqual(egovZip.ltvProfiles, ['PAdES-LT']);
  assert.match(egovZip.details[1], /PASS.*ETSI\.CAdES\.detached.*PAdES-LT.*総務省大臣官房.*DocMDP P=1.*公文書発行承認.*Tokyo/);

  const egovZipErr = summarizeXmlSignatures({
    sources: [],
    pdf_sources: [{ entry: 'locked.pdf', error: 'PDF is password-protected', signatures: [] }],
  });
  assert.equal(egovZipErr.allValid, false);
  assert.match(egovZipErr.details[0], /FAIL.*locked\.pdf: PDF is password-protected/);
});

test('previewGovXmlAttachment works with WASM loader (including ZIP XSLT + XMLDSig) and falls back cleanly', async () => {
  const xmlBytes = new TextEncoder().encode('<?xml version="1.0"?><Invoice><ID>INV-001</ID></Invoice>');
  const mockLoader = {
    async inspectXmlJson() {
      return JSON.stringify({ format_id: 'jp-pint', format_name: 'JP PINT インボイス', title: '請求書 INV-001' });
    },
    async inspectXmlHtml() {
      return '<h1>請求書 INV-001</h1><table><tr><th>ID</th><td>INV-001</td></tr></table>';
    },
    async inspectXmlPrintableHtml() {
      return '<!doctype html><html><head><title>Print</title></head><body><h1>Print</h1></body></html>';
    },
    async verifyXmlSignaturesJson() {
      return JSON.stringify({
        signatures: [{ valid: true, signature_algorithm: 'RSA-SHA256', signer_subject: 'CN=Org A' }],
      });
    },
    async renderPackageJson() {
      return JSON.stringify({ html: '<html><head></head><body><script>bad()</script><div>XSLT Form</div></body></html>' });
    },
  };

  const res = await previewGovXmlAttachment(xmlBytes, 'invoice.xml', { loader: mockLoader });
  assert.equal(res.wasmLoaded, true);
  assert.equal(res.formatId, 'jp-pint');
  assert.equal(res.formatName, 'JP PINT インボイス');
  assert.equal(res.signatures?.allValid, true);
  assert.ok(res.printableHtml?.includes('Print'));
  assert.match(res.sandboxHtml, /請求書 INV-001/);

  // ZIP package triggers XSLT formHtml rendering with script stripping
  const zipBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
  const zipRes = await previewGovXmlAttachment(zipBytes, 'egov.zip', { loader: mockLoader });
  assert.ok(zipRes.formHtml);
  assert.doesNotMatch(zipRes.formHtml, /<script/i);
  assert.match(zipRes.formHtml, /XSLT Form/);

  // Fallback when loader is missing
  const fbXml = await previewGovXmlAttachment(xmlBytes, 'invoice.xml', { loaderUrl: './nonexistent-gov-xml.mjs' });
  assert.equal(fbXml.wasmLoaded, false);
  assert.equal(fbXml.formatId, 'Invoice');
  assert.match(fbXml.sandboxHtml, /WASM 公文書ビューア/);

  const fbZip = buildFallbackXmlPreview(zipBytes, 'egov.zip', 'missing');
  assert.equal(fbZip.wasmLoaded, false);
  assert.equal(fbZip.formatId, 'zip');

  // Size limit enforcement
  await assert.rejects(
    () => previewGovXmlAttachment(new Uint8Array(MAX_PREVIEW_ATTACHMENT_BYTES + 1), 'huge.xml', { loader: mockLoader }),
    /プレビュー上限/,
  );

  // Signature verify error is caught gracefully
  const sigErrLoader = {
    ...mockLoader,
    async verifyXmlSignaturesJson() { throw new Error('unsupported'); },
    async renderPackageJson() { throw new Error('no xsl'); },
  };
  const sigErrRes = await previewGovXmlAttachment(zipBytes, 'egov.zip', { loader: sigErrLoader });
  assert.equal(sigErrRes.signatures?.present, false);
  assert.equal(sigErrRes.formHtml, undefined);
});

test('previewMarkdownAttachment renders via @sorane/mark WASM loader and falls back cleanly', async () => {
  const md = '# 送達証明書\n\n| 項目 | 値 |\n| --- | --- |\n| 状態 | PASS |\n';
  const standaloneLoader = {
    async renderStandaloneHtml(src) {
      return `<!doctype html><html><head><title>Cert</title></head><body><script>x()</script><h1>${escapeHtmlText(src.slice(0, 8))}</h1></body></html>`;
    },
    async analyzeJson() {
      return JSON.stringify({ headings: [{ level: 1, text: '送達証明書' }] });
    },
  };
  const res = await previewMarkdownAttachment(md, 'cert.md', { loader: standaloneLoader });
  assert.equal(res.wasmLoaded, true);
  assert.equal(res.engine, `@sorane/mark@${PINNED_SORANE_MARK_RELEASE.markVersion}`);
  assert.doesNotMatch(res.sandboxHtml, /<script/i);
  assert.match(res.structuredJson || '', /送達証明書/);

  const renderJsonLoader = {
    async renderJson() {
      return JSON.stringify({ html: '<h1>Rendered</h1>' });
    },
  };
  const res2 = await previewMarkdownAttachment(new TextEncoder().encode(md), 'cert.md', { loader: renderJsonLoader });
  assert.equal(res2.wasmLoaded, true);
  assert.match(res2.sandboxHtml, /Rendered/);

  const unsupported = await previewMarkdownAttachment(md, 'cert.md', { loader: {} });
  assert.equal(unsupported.wasmLoaded, false);

  const missing = await previewMarkdownAttachment(md, 'cert.md', { loaderUrl: './nonexistent-mark.mjs' });
  assert.equal(missing.wasmLoaded, false);
  assert.match(missing.sandboxHtml, /WASM Markdown レンダラー/);

  const fbMd = buildFallbackMarkdownPreview(md, 'cert.md');
  assert.equal(fbMd.wasmLoaded, false);

  await assert.rejects(
    () => previewMarkdownAttachment(new Uint8Array(MAX_PREVIEW_ATTACHMENT_BYTES + 1), 'huge.md'),
    /プレビュー上限/,
  );
});

test('previewGovXmlAttachment inspects PDF signatures and falls back cleanly for PDFs', async () => {
  const pdfBytes = new TextEncoder().encode('%PDF-1.7\n% mock signed pdf\n%%EOF\n');
  const mockPdfLoader = {
    async inspectXmlJson() { throw new Error('should not inspect PDF as XML'); },
    async inspectXmlHtml() { throw new Error('should not inspect PDF as XML'); },
    async verifyXmlSignaturesJson() {
      return JSON.stringify({
        signatures: [{ valid: true, signature_algorithm: 'SHA256withRSA', signer_subject: 'CN=City Hall' }],
      });
    },
  };
  const res = await previewGovXmlAttachment(pdfBytes, 'certificate.pdf', { loader: mockPdfLoader });
  assert.equal(res.wasmLoaded, true);
  assert.equal(res.formatId, 'pdf');
  assert.equal(res.signatures?.allValid, true);
  assert.match(res.sandboxHtml, /CN=City Hall/);

  const fbPdf = buildFallbackXmlPreview(pdfBytes, 'certificate.pdf', 'missing');
  assert.equal(fbPdf.wasmLoaded, false);
  assert.equal(fbPdf.formatId, 'pdf');
});

test('summarizeXmlSecurityAudit and previewGovXmlAttachment block XXE and surface non-blocking warnings', async () => {
  const clean = summarizeXmlSecurityAudit({ safe: true, blocked_by_strict_parser: false, findings: [] });
  assert.equal(clean.safe, true);
  assert.equal(clean.highestSeverity, 'none');
  assert.match(clean.label, /問題なし/);

  const warn = summarizeXmlSecurityAudit({
    safe: false,
    blocked_by_strict_parser: false,
    findings: [{ code: 'xslt_document_call', severity: 'medium', location: 'line 4', message: 'document() call detected' }],
  });
  assert.equal(warn.safe, false);
  assert.equal(warn.blockedByStrictParser, false);
  assert.equal(warn.highestSeverity, 'medium');
  assert.match(warn.label, /警告/);

  const xxeBytes = new TextEncoder().encode('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>');
  const blockingLoader = {
    async inspectXmlJson() { throw new Error('must not inspect blocked XXE XML'); },
    async inspectXmlHtml() { throw new Error('must not render blocked XXE XML'); },
    async auditXmlSecurityJson() {
      return JSON.stringify({
        safe: false,
        blocked_by_strict_parser: true,
        findings: [
          { code: 'doctype_internal_subset', severity: 'high', location: 'line 1', message: 'internal DTD subset' },
          { code: 'external_entity_declaration', severity: 'critical', location: 'line 1', message: 'external SYSTEM entity' },
        ],
      });
    },
  };
  const blockedRes = await previewGovXmlAttachment(xxeBytes, 'evil.xml', { loader: blockingLoader });
  assert.equal(blockedRes.wasmLoaded, true);
  assert.equal(blockedRes.formatId, 'xml-security-blocked');
  assert.equal(blockedRes.securityAudit?.blockedByStrictParser, true);
  assert.equal(blockedRes.securityAudit?.highestSeverity, 'critical');
  assert.match(blockedRes.sandboxHtml, /external_entity_declaration/);

  const warnLoader = {
    async inspectXmlJson() { return JSON.stringify({ format_id: 'generic-xml', title: 'Notice' }); },
    async inspectXmlHtml() { return '<p>Body</p>'; },
    async auditXmlSecurityJson() {
      return JSON.stringify({
        safe: false,
        blocked_by_strict_parser: false,
        findings: [{ code: 'xsw_duplicate_id', severity: 'high', location: 'line 2', message: 'duplicate Id attribute' }],
      });
    },
  };
  const warnRes = await previewGovXmlAttachment(new TextEncoder().encode('<Doc/>'), 'warn.xml', { loader: warnLoader });
  assert.equal(warnRes.securityAudit?.safe, false);
  assert.match(warnRes.notice ?? '', /xsw_duplicate_id/);
  assert.match(warnRes.sandboxHtml, /xsw_duplicate_id/);
});

test('summarizeXmlCdrReport, one-shot processDocumentJson, and disarmGovXmlAttachment work end-to-end', async () => {
  const cleanCdr = summarizeXmlCdrReport({
    profile: 'gov_document',
    output_safe: true,
    stripped_count: 0,
    rewritten_count: 0,
    signature_present: true,
    signature_invalidated: false,
    input_sha256: 'aaaa',
    output_sha256: 'bbbb',
  }, { outputMime: 'application/xml', outputExtension: 'xml' });
  assert.equal(cleanCdr.outputSafe, true);
  assert.equal(cleanCdr.signaturePresent, true);
  assert.match(cleanCdr.label, /除去不要/);
  assert.match(cleanCdr.label, /署名保持可/);

  const strippedCdr = summarizeXmlCdrReport({
    profile: 'strict',
    output_safe: true,
    stripped_count: 2,
    rewritten_count: 1,
    signature_present: true,
    signature_invalidated: true,
    actions: [
      { kind: 'stripped', rule_id: 'CDR-SVG-ELEMENT', location: 'script', detail: 'removed <script>' },
    ],
  });
  assert.equal(strippedCdr.strippedCount, 2);
  assert.equal(strippedCdr.signatureInvalidated, true);
  assert.match(strippedCdr.label, /除去 2件・書換 1件・署名無効化あり/);
  assert.match(strippedCdr.details[0], /CDR-SVG-ELEMENT/);

  const unsafeCdr = summarizeXmlCdrReport({ output_safe: false });
  assert.match(unsafeCdr.label, /要確認/);

  // One-shot processDocumentJson avoids a separate inspectXmlJson call
  let inspectCalled = false;
  const pipelineLoader = {
    async processDocumentJson() {
      return JSON.stringify({
        sha256: 'deadbeef',
        kind: 'xml',
        security_audit: { safe: true, blocked_by_strict_parser: false, findings: [] },
        document: { format_id: 'egov-law', title: '統合パイプライン法' },
        disarm_report: {
          profile: 'gov_document',
          output_safe: true,
          stripped_count: 1,
          rewritten_count: 0,
          signature_present: false,
          signature_invalidated: false,
        },
        disarm_output_mime: 'application/xml',
        disarm_output_extension: 'xml',
      });
    },
    async inspectXmlJson() {
      inspectCalled = true;
      return JSON.stringify({ format_id: 'fallback' });
    },
    async inspectXmlHtml() {
      return '<h1>統合パイプライン法</h1>';
    },
    async disarmDocumentJson() {
      return JSON.stringify({
        kind: 'xml',
        mime_type: 'application/xml',
        extension: 'xml',
        output_base64: Buffer.from('<Law/>', 'utf8').toString('base64'),
        report: {
          profile: 'gov_document',
          output_safe: true,
          stripped_count: 1,
          rewritten_count: 0,
          signature_present: false,
          signature_invalidated: false,
        },
        sarif_json: '{"version":"2.1.0","runs":[]}',
      });
    },
  };

  const xmlBytes = new TextEncoder().encode('<Law/>');
  const pipeRes = await previewGovXmlAttachment(xmlBytes, 'law.xml', { loader: pipelineLoader });
  assert.equal(inspectCalled, false);
  assert.equal(pipeRes.title, '統合パイプライン法');
  assert.equal(pipeRes.securityAudit?.safe, true);
  assert.equal(pipeRes.cdr?.strippedCount, 1);
  assert.match(pipeRes.notice ?? '', /CDR 無害化可/);

  const disarmed = await disarmGovXmlAttachment(xmlBytes, 'law.xml', { loader: pipelineLoader, profile: 'strict' });
  assert.equal(disarmed.filename, 'law.disarmed.xml');
  assert.equal(disarmed.mimeType, 'application/xml');
  assert.equal(new TextDecoder().decode(disarmed.bytes), '<Law/>');
  assert.equal(disarmed.summary.strippedCount, 1);
  assert.ok(disarmed.sarifJson?.includes('2.1.0'));

  await assert.rejects(
    () => disarmGovXmlAttachment(new TextEncoder().encode('%PDF-1.7\n'), 'doc.pdf', { loader: pipelineLoader }),
    /CDR 無害化の対象外/,
  );
  await assert.rejects(
    () => disarmGovXmlAttachment(xmlBytes, 'law.xml', { loader: { inspectXmlJson: async () => '{}', inspectXmlHtml: async () => '' } }),
    /CDR 無害化には/,
  );
  await assert.rejects(
    () => disarmGovXmlAttachment(new Uint8Array(MAX_PREVIEW_ATTACHMENT_BYTES + 1), 'huge.xml', { loader: pipelineLoader }),
    /プレビュー上限/,
  );
});

test('real @sorane/xml v0.13.0 WASM integration smoke test (when local WASM is available)', async (t) => {
  const siblingWasmLoader = '/home/antigravity/sorane-dev/sites/packages/core/assets/gov-xml-viewer/wasm/loader.mjs';
  if (!existsSync(siblingWasmLoader)) {
    t.skip('sibling @sorane/xml wasm loader not present in CI');
    return;
  }
  const loaderUrl = pathToFileURL(siblingWasmLoader).href;
  const sampleXml = new TextEncoder().encode(
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    + '<Law Era="Reiwa" Lang="ja" LawType="Act" Num="1" Year="1">'
    + '<LawNum>令和元年法律第一号</LawNum>'
    + '<LawBody><LawTitle>デジタル手続テスト法</LawTitle>'
    + '<MainProvision><Article Num="1"><ArticleTitle>第一条</ArticleTitle>'
    + '<Paragraph Num="1"><ParagraphSentence><Sentence>本法はテストを目的とする。</Sentence></ParagraphSentence></Paragraph>'
    + '</Article></MainProvision></LawBody></Law>',
  );
  const res = await previewGovXmlAttachment(sampleXml, 'test-law.xml', { loaderUrl });
  assert.equal(res.wasmLoaded, true);
  assert.equal(res.engine, '@sorane/xml@0.13.0');
  assert.match(res.sandboxHtml, /デジタル手続テスト法/);
  assert.ok(res.printableHtml && res.printableHtml.length > 0);
  assert.equal(res.signatures?.present, false);
  assert.equal(res.securityAudit?.safe, true);
  assert.equal(res.cdr?.outputSafe, true);

  // Live XXE block via one-shot processDocumentJson
  const xxeXml = new TextEncoder().encode(
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>',
  );
  const xxeRes = await previewGovXmlAttachment(xxeXml, 'evil.xml', { loaderUrl });
  assert.equal(xxeRes.formatId, 'xml-security-blocked');
  assert.equal(xxeRes.securityAudit?.blockedByStrictParser, true);

  // Live SVG CDR disarming strips <script>
  const dirtySvg = new TextEncoder().encode(
    '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="10" height="10"/></svg>',
  );
  const disarmedSvg = await disarmGovXmlAttachment(dirtySvg, 'chart.svg', { loaderUrl });
  assert.equal(disarmedSvg.filename, 'chart.disarmed.svg');
  assert.equal(disarmedSvg.summary.strippedCount, 1);
  assert.doesNotMatch(new TextDecoder().decode(disarmedSvg.bytes), /<script/i);
});
