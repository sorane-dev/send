// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runSendCli } from '../mcp/cli.js';
import {
  appendAuditEntry,
  loadAgentProfile,
  loadDraft,
  loadPrincipalProfile,
  pinOrVerifyTofuContact,
  readAuditEntries,
  saveAgentProfile,
  saveDraft,
  verifyProfileAuditChain,
} from '../mcp/profile-store.js';
import { createSendMcpHandler } from '../mcp/server.js';
import {
  computeDelegationDigest,
  issueAgentDelegationCredential,
  issueApprovalAttestation,
} from '../protocol/agent-delegation.js';
import { computeP256JwkThumbprint } from '../protocol/agent-oid4vp.js';
import {
  grantAgentDelegationInManifest,
  revokeAgentDelegationInManifest,
} from '../protocol/agent-workflow.js';
import { base64UrlDecode, base64UrlEncode, toArrayBuffer } from '../protocol/cose-envelope.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  CborTag,
  buildOid4vpSessionTranscript,
  decodeMdocCborExact,
  encodeMdocCbor,
  encryptJweCompactEcdhEs,
} from '../protocol/oid4vp-mdoc.js';

function p256PublicJwkToCoseKeyMap(jwk) {
  return new Map([
    [1, 2],
    [-1, 1],
    [-2, base64UrlDecode(jwk.x)],
    [-3, base64UrlDecode(jwk.y)],
  ]);
}

async function signCoseSign1Es256({ privateJwk, payload, detachedPayload, unprotected }) {
  const prot = encodeMdocCbor(new Map([[1, -7]]));
  const toSign = payload ?? detachedPayload;
  const sigStruct = encodeMdocCbor(['Signature1', prot, new Uint8Array(0), toSign]);
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toArrayBuffer(sigStruct)),
  );
  return new CborTag(18, [prot, unprotected ?? new Map(), payload ?? null, sig]);
}

async function buildSignedMdocDeviceResponse({
  docType,
  namespace,
  disclosedClaims,
  issuerPrivateJwk,
  x5chainDer,
  devicePrivateJwk,
  devicePublicJwk,
  sessionTranscriptCbor,
  validFrom = '2025-01-01T00:00:00Z',
  validUntil = '2035-01-01T00:00:00Z',
}) {
  const taggedItems = [];
  const nsDigestMap = new Map();
  let digestId = 0;
  for (const [k, v] of Object.entries(disclosedClaims)) {
    const itemInner = encodeMdocCbor(
      new Map([
        ['digestID', digestId],
        ['random', new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, digestId])],
        ['elementIdentifier', k],
        ['elementValue', v],
      ]),
    );
    const tagged = new CborTag(24, itemInner);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(encodeMdocCbor(tagged))));
    nsDigestMap.set(digestId, digest);
    taggedItems.push(tagged);
    digestId++;
  }

  const msoBytes = encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['digestAlgorithm', 'SHA-256'],
      ['valueDigests', new Map([[namespace, nsDigestMap]])],
      ['deviceKeyInfo', new Map([['deviceKey', p256PublicJwkToCoseKeyMap(devicePublicJwk)]])],
      ['docType', docType],
      [
        'validityInfo',
        new Map([
          ['signed', new CborTag(0, validFrom)],
          ['validFrom', new CborTag(0, validFrom)],
          ['validUntil', new CborTag(0, validUntil)],
        ]),
      ],
    ]),
  );
  const msoTaggedBytes = encodeMdocCbor(new CborTag(24, msoBytes));
  const issuerAuth = await signCoseSign1Es256({
    privateJwk: issuerPrivateJwk,
    payload: msoTaggedBytes,
    unprotected: new Map([[33, x5chainDer]]),
  });

  const deviceNs = new CborTag(24, encodeMdocCbor(new Map()));
  const transcriptVal = decodeMdocCborExact(sessionTranscriptCbor);
  const deviceAuthInner = encodeMdocCbor(['DeviceAuthentication', transcriptVal, docType, deviceNs]);
  const deviceAuthBytes = encodeMdocCbor(new CborTag(24, deviceAuthInner));
  const deviceSignature = await signCoseSign1Es256({
    privateJwk: devicePrivateJwk,
    payload: null,
    detachedPayload: deviceAuthBytes,
  });

  const doc = new Map([
    ['docType', docType],
    [
      'issuerSigned',
      new Map([
        ['nameSpaces', new Map([[namespace, taggedItems]])],
        ['issuerAuth', issuerAuth],
      ]),
    ],
    [
      'deviceSigned',
      new Map([
        ['nameSpaces', deviceNs],
        ['deviceAuth', new Map([['deviceSignature', deviceSignature]])],
      ]),
    ],
  ]);

  return encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['documents', [doc]],
      ['status', 0],
    ]),
  );
}
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryDeliveryThreadStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

function parseToolText(resp) {
  assert.ok(resp && resp.result, `Expected MCP result, got: ${JSON.stringify(resp)}`);
  const text = resp.result.content?.[0]?.text;
  assert.equal(typeof text, 'string');
  return JSON.parse(text);
}

function generateTestIacaAndDsCerts(workDir) {
  const rootKeyPem = join(workDir, 'iaca-root.key.pem');
  const rootCertPemPath = join(workDir, 'iaca-root.cert.pem');
  const rootCertDerPath = join(workDir, 'iaca-root.cert.der');
  const dsKeyPem = join(workDir, 'ds.key.pem');
  const dsCsrPem = join(workDir, 'ds.csr.pem');
  const dsCertPemPath = join(workDir, 'ds.cert.pem');
  const dsCertDerPath = join(workDir, 'ds.cert.der');
  const extPath = join(workDir, 'ds.ext');

  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', rootKeyPem], { stdio: 'pipe' });
  execFileSync(
    'openssl',
    ['req', '-x509', '-new', '-key', rootKeyPem, '-sha256', '-days', '365', '-subj', '/CN=Test IACA Root', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', rootCertPemPath],
    { stdio: 'pipe' },
  );
  execFileSync('openssl', ['x509', '-in', rootCertPemPath, '-outform', 'DER', '-out', rootCertDerPath], { stdio: 'pipe' });

  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', dsKeyPem], { stdio: 'pipe' });
  execFileSync('openssl', ['req', '-new', '-key', dsKeyPem, '-subj', '/CN=Test mDoc DS', '-out', dsCsrPem], { stdio: 'pipe' });
  writeFileSync(extPath, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n');
  execFileSync(
    'openssl',
    ['x509', '-req', '-in', dsCsrPem, '-CA', rootCertPemPath, '-CAkey', rootKeyPem, '-CAcreateserial', '-sha256', '-days', '365', '-extfile', extPath, '-out', dsCertPemPath],
    { stdio: 'pipe' },
  );
  execFileSync('openssl', ['x509', '-in', dsCertPemPath, '-outform', 'DER', '-out', dsCertDerPath], { stdio: 'pipe' });

  const dsKeyObj = execFileSync('openssl', ['pkey', '-in', dsKeyPem, '-text', '-noout'], { encoding: 'utf8' });
  void dsKeyObj;
  const { createPrivateKey } = globalThis.process.getBuiltinModule('node:crypto');
  const dsPrivKey = createPrivateKey(readFileSync(dsKeyPem));
  const dsPrivateJwk = dsPrivKey.export({ format: 'jwk' });
  const { d: _d, ...dsPublicJwk } = dsPrivateJwk;

  return {
    rootCertPem: readFileSync(rootCertPemPath, 'utf8'),
    rootCertDer: new Uint8Array(readFileSync(rootCertDerPath)),
    dsCertDer: new Uint8Array(readFileSync(dsCertDerPath)),
    dsPrivateJwk,
    dsPublicJwk,
  };
}

test('MCP file sandbox blocks path traversal, SORANE_SEND_HOME access, and symlink escapes', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-mcp-sandbox-'));
  const fileRoot = join(workDir, 'workspace');
  const sendHome = join(fileRoot, '.sorane-home'); // deliberately nested inside fileRoot to prove home is STILL forbidden
  const outsideDir = join(workDir, 'outside');
  mkdirSync(fileRoot, { recursive: true });
  mkdirSync(sendHome, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });

  const prevFileRoot = process.env.SORANE_SEND_FILE_ROOT;
  const prevSendHome = process.env.SORANE_SEND_HOME;
  process.env.SORANE_SEND_FILE_ROOT = fileRoot;
  process.env.SORANE_SEND_HOME = sendHome;

  try {
    await runSendCli(['principal', 'init', '--name', 'alice', '--relay', 'https://relay.example.jp/api/delivery/v1'], sendHome);
    await runSendCli(['agent', 'init', '--profile', 'blob-bot', '--relay', 'https://relay.example.jp/api/delivery/v1'], sendHome);
    await runSendCli(
      ['delegate', 'grant', '--principal', 'alice', '--agent-profile', 'blob-bot', '--label', 'Blob Bot', '--scopes', 'blob:upload,blob:download'],
      sendHome,
    );

    const blobStore = new Map();
    const mockFetch = async (url, init) => {
      const s = String(url);
      if (s.includes('/challenge')) {
        return new Response(JSON.stringify({ nonce: 'n1', expires_at: Math.floor(Date.now() / 1000) + 60 }), { status: 200 });
      }
      if (s.endsWith('/auth/session')) {
        return new Response(JSON.stringify({ token: 'tok', delegation_digest: 'd', scopes: ['blob:upload', 'blob:download'], expires_in_ms: 300_000 }), { status: 200 });
      }
      if (s.includes('/presign-')) {
        return new Response(JSON.stringify({ error: 'disabled' }), { status: 501 });
      }
      const m = s.match(/\/blobs\/([a-f0-9]{64})$/);
      if (m) {
        if (init?.method === 'PUT') {
          blobStore.set(m[1], new Uint8Array(init.body));
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        const b = blobStore.get(m[1]);
        return b ? new Response(b, { status: 200 }) : new Response('not found', { status: 404 });
      }
      return new Response('not found', { status: 404 });
    };

    const mcp = createSendMcpHandler({ profileName: 'blob-bot', baseDir: sendHome, fetchImpl: mockFetch });

    // Allowed file inside fileRoot succeeds
    const okInput = join(fileRoot, 'allowed.bin');
    writeFileSync(okInput, Buffer.from('safe-payload-bytes'));
    const upOk = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'send_upload_blob', arguments: { file_path: okInput, doc_id: 'doc-1' } },
    });
    assert.equal(upOk.result.isError, undefined);
    const { blob_ref: blobRef } = parseToolText(upOk);

    // 1. Path traversal outside fileRoot is rejected on read
    const outsideFile = join(outsideDir, 'secret.txt');
    writeFileSync(outsideFile, 'top-secret');
    const traversalRead = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'send_upload_blob', arguments: { file_path: join(fileRoot, '..', 'outside', 'secret.txt') } },
    });
    assert.equal(traversalRead.result.isError, true);
    assert.equal(parseToolText(traversalRead).error_code, 'path_access_denied');

    // 2. Reading principal.key.json inside SORANE_SEND_HOME (even when nested inside fileRoot!) is rejected
    const homeRead = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'send_upload_blob', arguments: { file_path: join(sendHome, 'principals', 'alice', 'principal.key.json') } },
    });
    assert.equal(homeRead.result.isError, true);
    assert.equal(parseToolText(homeRead).error_code, 'path_access_denied');
    assert.match(parseToolText(homeRead).reason, /path_in_forbidden_send_home/);

    // 3. Symlink inside fileRoot pointing outside fileRoot is rejected on read
    const evilReadLink = join(fileRoot, 'escape-read.txt');
    symlinkSync(outsideFile, evilReadLink);
    const symlinkRead = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'send_upload_blob', arguments: { file_path: evilReadLink } },
    });
    assert.equal(symlinkRead.result.isError, true);
    assert.equal(parseToolText(symlinkRead).error_code, 'path_access_denied');

    // 4. Write traversal outside fileRoot, inside SORANE_SEND_HOME, and via symlink are all rejected
    const traversalWrite = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: { blob_ref: blobRef, doc_id: 'doc-1', output_path: join(fileRoot, '..', 'outside', 'pwned.txt') },
      },
    });
    assert.equal(traversalWrite.result.isError, true);
    assert.equal(parseToolText(traversalWrite).error_code, 'path_access_denied');

    const homeWrite = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: { blob_ref: blobRef, doc_id: 'doc-1', output_path: join(sendHome, 'agents', 'blob-bot', 'audit-chain.jsonl') },
      },
    });
    assert.equal(homeWrite.result.isError, true);
    assert.equal(parseToolText(homeWrite).error_code, 'path_access_denied');

    const evilWriteLink = join(fileRoot, 'escape-write.txt');
    symlinkSync(join(outsideDir, 'symlink-target.txt'), evilWriteLink);
    const symlinkWrite = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: { blob_ref: blobRef, doc_id: 'doc-1', output_path: evilWriteLink },
      },
    });
    assert.equal(symlinkWrite.result.isError, true);
    assert.equal(parseToolText(symlinkWrite).error_code, 'path_access_denied');

    // 5. Safe write inside fileRoot succeeds
    const safeOut = join(fileRoot, 'sub', 'out.bin');
    const dlOk = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'send_download_blob', arguments: { blob_ref: blobRef, doc_id: 'doc-1', output_path: safeOut } },
    });
    assert.equal(dlOk.result.isError, undefined);
    assert.equal(readFileSync(safeOut, 'utf8'), 'safe-payload-bytes');
  } finally {
    if (prevFileRoot === undefined) delete process.env.SORANE_SEND_FILE_ROOT;
    else process.env.SORANE_SEND_FILE_ROOT = prevFileRoot;
    if (prevSendHome === undefined) delete process.env.SORANE_SEND_HOME;
    else process.env.SORANE_SEND_HOME = prevSendHome;
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('MCP OID4VP hardening: raw device_response_b64u sets isJweEncrypted=false, envelope_id binds sender, profile IACA pinned & dev JWK gated', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-mcp-oid4vp-hardening-'));
  const prevAllowDev = process.env.SORANE_SEND_ALLOW_DEV_ISSUER_JWK;
  delete process.env.SORANE_SEND_ALLOW_DEV_ISSUER_JWK;
  try {
    const pki = generateTestIacaAndDsCerts(workDir);
    const holder = await generateSigningKeyPair();
    const deviceKey = await generateSigningKeyPair();

    await runSendCli(['principal', 'init', '--name', 'verifier', '--relay', 'https://relay.example.jp/api/delivery/v1'], workDir);
    await runSendCli(['agent', 'init', '--profile', 'kyc-bot', '--relay', 'https://relay.example.jp/api/delivery/v1', '--with-decrypt-key'], workDir);
    await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'verifier',
        '--agent-profile', 'kyc-bot',
        '--label', 'KYC Bot',
        '--scopes', 'oid4vp:request,oid4vp:verify,inbox:read',
        '--allow-oid4vp-claims', 'org.iso.18013.5.1:age_over_20',
        '--grant-decrypt',
      ],
      workDir,
    );

    const verifierProfile = loadPrincipalProfile('verifier', workDir);
    const sealedFromHolder = await sealDeliveryEnvelope({
      senderPrivateJwk: holder.privateJwk,
      senderPublicJwk: holder.publicJwk,
      senderDid: holder.did,
      recipientManifest: verifierProfile.manifest,
      docId: 'vp-resp-1',
      contentType: 'application/json',
      payload: { kind: 'oid4vp.response', text: 'holder response' },
    });

    const mockFetch = async (url) => {
      const s = String(url);
      if (s.includes('/challenge')) {
        return new Response(JSON.stringify({ nonce: 'n-vp', expires_at: Math.floor(Date.now() / 1000) + 60 }), { status: 200 });
      }
      if (s.endsWith('/auth/session')) {
        return new Response(JSON.stringify({ token: 'tok-vp', delegation_digest: 'd', scopes: ['inbox:read'], expires_in_ms: 300_000 }), { status: 200 });
      }
      if (s.includes('/inbox')) {
        return new Response(
          JSON.stringify({
            recipient_did: verifierProfile.did,
            recipient_bucket: verifierProfile.keyHash,
            items: [{ envelope_id: sealedFromHolder.envelopeId, envelope: sealedFromHolder.envelope, received_at: Date.now() }],
          }),
          { status: 200 },
        );
      }
      return new Response('not found', { status: 404 });
    };

    const mcp = createSendMcpHandler({ profileName: 'kyc-bot', baseDir: workDir, fetchImpl: mockFetch });
    const createResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'send_create_oid4vp_request',
        arguments: {
          expected_holder_did: holder.did,
          doc_type: 'org.iso.18013.5.1.mDL',
          claims: [{ namespace: 'org.iso.18013.5.1', claim_name: 'age_over_20' }],
          client_id: 'web-origin:https://verifier.example.jp',
          expected_origin: 'https://verifier.example.jp',
        },
      },
    });
    const created = parseToolText(createResp);
    const ephPubJwk = JSON.parse(created.oid4vp_request.ephemeral_public_jwk_json);
    const thumbprint = await computeP256JwkThumbprint(ephPubJwk);
    const transcript = await buildOid4vpSessionTranscript(
      'web-origin:https://verifier.example.jp',
      created.bound_nonce,
      thumbprint,
      'https://verifier.example.jp',
    );
    const mdocCbor = await buildSignedMdocDeviceResponse({
      docType: 'org.iso.18013.5.1.mDL',
      namespace: 'org.iso.18013.5.1',
      disclosedClaims: { age_over_20: true },
      issuerPrivateJwk: pki.dsPrivateJwk,
      x5chainDer: [pki.dsCertDer, pki.rootCertDer],
      devicePrivateJwk: deviceKey.privateJwk,
      devicePublicJwk: deviceKey.publicJwk,
      sessionTranscriptCbor: transcript,
    });
    const validJwe = await encryptJweCompactEcdhEs(
      ephPubJwk,
      new TextEncoder().encode(JSON.stringify({ vp_token: { mdl: [base64UrlEncode(mdocCbor)] } })),
    );

    // 0. Omitting envelope_id is rejected unconditionally (cannot spoof actual_sender_did)
    const missingEnvId = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 20,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          actual_sender_did: holder.did,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.equal(missingEnvId.result.isError, true);
    assert.equal(parseToolText(missingEnvId).error_code, 'oid4vp_envelope_id_required');

    // 1. envelope_id not yet opened in inboxCache -> rejected
    const unopenedEnv = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedFromHolder.envelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.equal(unopenedEnv.result.isError, true);
    assert.equal(parseToolText(unopenedEnv).error_code, 'oid4vp_envelope_not_opened');

    // Open the envelope so inboxCache records verified senderDid
    const openResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'send_open_envelope', arguments: { envelope_id: sealedFromHolder.envelopeId } },
    });
    assert.equal(openResp.error, undefined);

    // 2. Caller-supplied issuer_public_jwk rejected without SORANE_SEND_ALLOW_DEV_ISSUER_JWK=1
    const blockedDevJwk = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedFromHolder.envelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
          issuer_public_jwk: pki.dsPublicJwk,
        },
      },
    });
    assert.equal(blockedDevJwk.result.isError, true);
    assert.equal(parseToolText(blockedDevJwk).error_code, 'dev_issuer_jwk_disabled');

    // 3. Caller-supplied trusted_iaca_pems alone is rejected when profile has no trustedIacaPems
    const missingProfileAnchor = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedFromHolder.envelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
          trusted_iaca_pems: [pki.rootCertPem],
        },
      },
    });
    assert.equal(missingProfileAnchor.result.isError, true);
    assert.equal(parseToolText(missingProfileAnchor).error_code, 'missing_issuer_trust_anchor');

    // Configure trustedIacaPems in agent profile
    const agentProfile = loadAgentProfile('kyc-bot', workDir);
    agentProfile.trustedIacaPems = [pki.rootCertPem];
    saveAgentProfile(agentProfile, workDir);

    // 4. Raw device_response_b64u sets isJweEncrypted=false -> SessionTranscript uses jwkThumbprint=null,
    // so a JWE-bound mdoc fails DeviceSignature verification (previously bypassed when isJweEncrypted stayed true!)
    const rawUnencrypted = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedFromHolder.envelopeId,
          device_response_b64u: base64UrlEncode(mdocCbor),
        },
      },
    });
    assert.ok(rawUnencrypted.error);
    assert.match(rawUnencrypted.error.message, /COSE_Sign1 ES256 signature invalid|jwe|encrypted/i);

    // 5. Mismatched caller actual_sender_did with opened envelope_id -> rejected
    const spoofedSender = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedFromHolder.envelopeId,
          actual_sender_did: 'did:jwk:attacker',
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.equal(spoofedSender.result.isError, true);
    assert.equal(parseToolText(spoofedSender).error_code, 'oid4vp_sender_did_mismatch');

    // 6. Valid verification using envelope_id (without raw actual_sender_did) & profile trustedIacaPems succeeds
    const verifiedOk = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedFromHolder.envelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.equal(verifiedOk.error, undefined);
    const verifiedBody = parseToolText(verifiedOk);
    assert.equal(verifiedBody.verified, true);
    assert.equal(verifiedBody.holder_did, holder.did);
  } finally {
    if (prevAllowDev === undefined) delete process.env.SORANE_SEND_ALLOW_DEV_ISSUER_JWK;
    else process.env.SORANE_SEND_ALLOW_DEV_ISSUER_JWK = prevAllowDev;
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('MCP allowed_recipients bypass blocked, send_deliver_document re-verifies constraints, key_hash binding, SSRF, ACK plural map, ApprovalAttestation evidence, and CLI/workflow revocation', async () => {
  const outerDir = mkdtempSync(join(tmpdir(), 'sorane-mcp-policy-'));
  const workDir = join(outerDir, 'home');
  const fileRoot = join(outerDir, 'files');
  mkdirSync(workDir, { recursive: true });
  mkdirSync(fileRoot, { recursive: true });
  try {
    const relayBase = 'https://relay.example.jp/api/delivery/v1';
    const store = createMemoryDeliveryRelayStore();
    const blobStore = createMemoryBlobStore();
    const threadStore = createMemoryDeliveryThreadStore();
    let lastAckBody = null;
    const callRelay = async (input, init) => {
      const urlStr = input instanceof Request ? input.url : String(input);
      if (urlStr.endsWith('/inbox/ack') && init?.body) {
        lastAckBody = JSON.parse(String(init.body));
      }
      const req = input instanceof Request ? input : new Request(urlStr, init);
      const res = await dispatchDeliveryRelay(req, store, { blobStore, threadStore });
      assert.ok(res);
      return res;
    };

    await runSendCli(['principal', 'init', '--name', 'alice', '--relay', relayBase], workDir);
    await runSendCli(['agent', 'init', '--profile', 'sender-bot', '--relay', relayBase, '--with-decrypt-key'], workDir);

    const allowedPeer = await generateSigningKeyPair();
    const allowedPeerEnc = await generateEncryptionKeyPair('#enc-peer');
    const allowedPeerKeyHash = await keyHashFromDid(allowedPeer.did);
    const allowedPeerManifest = await createSignedManifest({
      rootPrivateJwk: allowedPeer.privateJwk,
      rootPublicJwk: allowedPeer.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: allowedPeerEnc.id, alg: allowedPeerEnc.alg, role: 'primary', publicKeyJwk: allowedPeerEnc.publicJwk }],
      relays: [{ priority: 1, url: relayBase, provider: 'custom' }],
    });
    await callRelay(`${relayBase}/manifests/${allowedPeerKeyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(allowedPeerManifest),
    });

    const attackerPeer = await generateSigningKeyPair();

    // Grant delegation restricted to corp:jp:allowed* and kind=invoice, max_envelope_bytes=50000
    const alice = loadPrincipalProfile('alice', workDir);
    const agent = loadAgentProfile('sender-bot', workDir);
    const nowMs = Date.now();
    const vc = await issueAgentDelegationCredential({
      issuerPrivateJwk: alice.signingPrivateJwk,
      issuerPublicJwk: alice.signingPublicJwk,
      validFromMs: nowMs - 1000,
      validUntilMs: nowMs + 3600_000,
      subject: {
        id: agent.agentDid,
        principal_did: alice.did,
        signing_key_id: '#agent-sender-bot',
        encryption_key_id: agent.encryptionKey.id,
        actor_type: 'ai_agent',
        agent_label: 'Sender Bot',
        scopes: ['envelope:draft', 'envelope:send', 'inbox:read', 'inbox:ack', 'blob:download'],
        constraints: {
          allowed_recipients: ['corp:jp:allowed*'],
          allowed_payload_kinds: ['invoice'],
          max_envelope_bytes: 2048,
          max_blob_bytes: 100,
          require_human_countersign_for: ['envelope:send'],
        },
      },
    });
    agent.principalDid = alice.did;
    agent.signingKeyId = '#agent-sender-bot';
    agent.delegationVc = vc;
    saveAgentProfile(agent, workDir);

    // Update Alice's manifest with agent subkey and publish
    alice.manifest = await createSignedManifest({
      rootPrivateJwk: alice.signingPrivateJwk,
      rootPublicJwk: alice.signingPublicJwk,
      seq: 2,
      encryptionKeys: [
        ...alice.manifest.encryption_keys,
        { id: agent.encryptionKey.id, alg: agent.encryptionKey.alg, role: 'agent_delegate', holder_label: 'Custom Label Diff', publicKeyJwk: agent.encryptionKey.publicJwk },
      ],
      signingKeys: [
        {
          id: '#agent-sender-bot',
          alg: 'ES256',
          actor_type: 'ai_agent',
          actor_did: agent.agentDid,
          agent_label: 'Sender Bot',
          scopes: ['envelope:draft', 'envelope:send', 'inbox:read', 'inbox:ack', 'blob:download'],
          expires_at: Math.floor((nowMs + 3600_000) / 1000),
          publicKeyJwk: agent.signingPublicJwk,
        },
      ],
      relays: alice.relays,
    });
    await callRelay(`${relayBase}/manifests/${alice.keyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(alice.manifest),
    });

    const mcp = createSendMcpHandler({ profileName: 'sender-bot', baseDir: workDir, fileRoot, fetchImpl: callRelay });

    // 1. Forged recipient_alias cannot bypass allowed_recipients!
    const bypassAttempt = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'send_create_draft',
        arguments: {
          recipient_did: attackerPeer.did,
          recipient_alias: 'corp:jp:allowed-corp',
          kind: 'invoice',
          text: 'exfil',
        },
      },
    });
    assert.equal(bypassAttempt.result.isError, true);
    assert.equal(parseToolText(bypassAttempt).error_code, 'recipient_not_allowed_by_delegation');

    // Pin allowedPeer under TOFU alias corp:jp:allowed-corp
    pinOrVerifyTofuContact(
      'sender-bot',
      {
        alias: 'corp:jp:allowed-corp',
        did: allowedPeer.did,
        key_hash: allowedPeerKeyHash,
        trust_level: 'idp_verified',
        relays: [{ priority: 1, url: relayBase, provider: 'custom' }],
        manifest: allowedPeerManifest,
      },
      workDir,
    );

    // 2. Draft creation succeeds for TOFU-verified recipient, then tampering draft payload triggers CLI approve mismatch
    const okDraftResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'send_create_draft',
        arguments: {
          recipient_did: allowedPeer.did,
          kind: 'invoice',
          text: 'Legitimate invoice',
        },
      },
    });
    assert.equal(okDraftResp.result.isError, undefined);
    const okDraft = parseToolText(okDraftResp);

    // Tamper draft payload without updating doc_sha256 -> CLI approve MUST reject!
    const draftOnDisk = loadDraft('sender-bot', okDraft.draft_id, workDir);
    const origText = draftOnDisk.payload.text;
    draftOnDisk.payload.text = 'Tampered invoice';
    saveDraft('sender-bot', draftOnDisk, workDir);
    await assert.rejects(
      () => runSendCli(['approve', '--principal', 'alice', '--agent-profile', 'sender-bot', '--draft', okDraft.draft_id], workDir),
      /doc_sha256 mismatch/i,
    );
    // Restore original text & approve legitimately
    draftOnDisk.payload.text = origText;
    saveDraft('sender-bot', draftOnDisk, workDir);
    const approved = await runSendCli(['approve', '--principal', 'alice', '--agent-profile', 'sender-bot', '--draft', okDraft.draft_id], workDir);
    assert.equal(approved.code, 0);

    // 3. send_verify_evidence verifies ApprovalAttestation (valid + tampered)
    const verifyGood = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'send_verify_evidence',
        arguments: {
          approval_attestation: approved.output.approval,
          expected_principal_did: alice.did,
          expected_recipient_did: allowedPeer.did,
          expected_doc_sha256: okDraft.doc_sha256,
          expected_delegation_digest: await computeDelegationDigest(vc),
        },
      },
    });
    assert.equal(parseToolText(verifyGood).approval.valid, true);

    const verifyTampered = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'send_verify_evidence',
        arguments: {
          approval_attestation: { ...approved.output.approval, doc_sha256: 'f'.repeat(64) },
          expected_principal_did: alice.did,
          expected_recipient_did: allowedPeer.did,
          expected_doc_sha256: okDraft.doc_sha256,
        },
      },
    });
    assert.equal(parseToolText(verifyTampered).approval.valid, false);

    // 4. send_deliver_document re-verifies max_envelope_bytes (create oversized draft and approve)
    const bigDraftResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'send_create_draft',
        arguments: {
          recipient_did: allowedPeer.did,
          kind: 'invoice',
          text: 'X'.repeat(5000),
        },
      },
    });
    const bigDraft = parseToolText(bigDraftResp);
    await runSendCli(['approve', '--principal', 'alice', '--agent-profile', 'sender-bot', '--draft', bigDraft.draft_id], workDir);
    const bigDeliver = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'send_deliver_document', arguments: { draft_id: bigDraft.draft_id } },
    });
    assert.equal(bigDeliver.result.isError, true);
    assert.equal(parseToolText(bigDeliver).error_code, 'envelope_size_exceeds_delegation_limit');

    // 5. send_ack_envelope sends plural recipient_receipts map and blob_ids
    const dummyBlobId = 'b'.repeat(64);
    const ackResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'send_ack_envelope',
        arguments: {
          envelope_id: 'a'.repeat(64),
          blob_ids: [dummyBlobId],
          doc_sha256: 'c'.repeat(64),
          sender_did: allowedPeer.did,
          issue_agent_receipt: true,
        },
      },
    });
    assert.equal(ackResp.result.isError, undefined);
    assert.ok(lastAckBody?.recipient_receipts?.['a'.repeat(64)]);
    assert.equal(lastAckBody.recipient_receipt, undefined);
    assert.deepEqual(lastAckBody.blob_ids, [dummyBlobId]);

    // 6. send_download_blob ignores caller-supplied sender_trust_level escalation and blocks unsafe presigned URLs
    const spoofedTrustDl = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: {
          blob_ref: { blob_id: 'd'.repeat(64), blob_url: 'https://cdn.example.jp/file.bin', size: 10 },
          sender_trust_level: 'vc_attested', // caller spoofing without TOFU match
          output_path: join(fileRoot, 'quarantined.bin'),
        },
      },
    });
    assert.equal(spoofedTrustDl.result.isError, true);
    assert.equal(parseToolText(spoofedTrustDl).error_code, 'external_blob_url_quarantined');

    // Supplying a pinned trusted contact's sender_did without a verified envelope_id must also remain quarantined
    const spoofedSenderDidDl = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 801,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: {
          blob_ref: { blob_id: 'd'.repeat(64), blob_url: 'https://cdn.example.jp/file.bin', size: 10 },
          sender_did: allowedPeer.did,
          output_path: join(fileRoot, 'quarantined-sender-did.bin'),
        },
      },
    });
    assert.equal(spoofedSenderDidDl.result.isError, true);
    assert.equal(parseToolText(spoofedSenderDidDl).error_code, 'external_blob_url_quarantined');

    const evilPresignMcp = createSendMcpHandler({
      profileName: 'sender-bot',
      baseDir: workDir,
      fileRoot,
      fetchImpl: async (url) => {
        const s = String(url);
        if (s.includes('/challenge')) {
          return new Response(JSON.stringify({ nonce: 'n', expires_at: Math.floor(Date.now() / 1000) + 60 }), { status: 200 });
        }
        if (s.endsWith('/auth/session')) {
          return new Response(JSON.stringify({ token: 't', delegation_digest: 'd', scopes: ['blob:download'], expires_in_ms: 300_000 }), { status: 200 });
        }
        if (s.includes('/presign-download')) {
          return new Response(JSON.stringify({ download_url: 'http://169.254.169.254/latest/meta-data' }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    const evilPresignResp = await evilPresignMcp.handleMessage({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: { blob_ref: { blob_id: 'e'.repeat(64), size: 10 }, output_path: join(fileRoot, 'ssrf.bin') },
      },
    });
    assert.equal(evilPresignResp.result.isError, true);
    assert.equal(parseToolText(evilPresignResp).error_code, 'ssrf_blocked_presign_url');

    // 7. Key-hash mismatch in send_resolve_recipient & fetchManifestByKeyHash is rejected
    const mitmMcp = createSendMcpHandler({
      profileName: 'sender-bot',
      baseDir: workDir,
      fileRoot,
      fetchImpl: async (url) => {
        const s = String(url);
        if (s.includes('/manifests/')) {
          return new Response(JSON.stringify(allowedPeerManifest), { status: 200 });
        }
        if (s.includes('/aliases/resolve')) {
          return new Response(
            JSON.stringify({
              alias_key: 'corp:jp:mitm',
              did: allowedPeer.did,
              key_hash: '0'.repeat(64), // wrong key_hash for allowedPeer.did
              trust_level: 'idp_verified',
            }),
            { status: 200 },
          );
        }
        return new Response('not found', { status: 404 });
      },
    });
    const mitmManifestResp = await mitmMcp.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'send_resolve_recipient', arguments: { alias_or_key_hash: 'f'.repeat(64) } },
    });
    assert.ok(mitmManifestResp.error);
    assert.match(mitmManifestResp.error.message, /key_hash mismatch/i);

    const mitmAliasResp = await mitmMcp.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'send_resolve_recipient', arguments: { alias_or_key_hash: 'corp:jp:mitm' } },
    });
    assert.ok(mitmAliasResp.error);
    assert.match(mitmAliasResp.error.message, /key_hash mismatch/i);

    // 8. CLI delegate revoke removes agent encryption key by encryption_key_id even when holder_label differs from agent_label
    const aliceSaved = loadPrincipalProfile('alice', workDir);
    aliceSaved.manifest = alice.manifest;
    const { savePrincipalProfile } = await import('../mcp/profile-store.js');
    savePrincipalProfile(aliceSaved, workDir);
    const cliRevoke = await runSendCli(['delegate', 'revoke', '--principal', 'alice', '--kid', '#agent-sender-bot'], workDir);
    assert.equal(cliRevoke.code, 0);
    const aliceAfterRevoke = loadPrincipalProfile('alice', workDir);
    assert.equal(
      aliceAfterRevoke.manifest.encryption_keys.some((ek) => ek.id === agent.encryptionKey.id),
      false,
    );

    // 9. protocol/agent-workflow revokeAgentDelegationInManifest removes encryption_key_id even when holder_label differs
    const pSign = await generateSigningKeyPair();
    const pEnc = await generateEncryptionKeyPair('#enc-p');
    const a1Sign = await generateSigningKeyPair();
    const a1Enc = await generateEncryptionKeyPair('#enc-a1');
    const a2Enc = await generateEncryptionKeyPair('#enc-a2');
    const baseManifest = await createSignedManifest({
      rootPrivateJwk: pSign.privateJwk,
      rootPublicJwk: pSign.publicJwk,
      seq: 1,
      encryptionKeys: [
        { id: pEnc.id, alg: pEnc.alg, role: 'primary', publicKeyJwk: pEnc.publicJwk },
        { id: a2Enc.id, alg: a2Enc.alg, role: 'agent_delegate', holder_label: 'Shared Label', publicKeyJwk: a2Enc.publicJwk },
      ],
      relays: [{ priority: 1, url: relayBase, provider: 'custom' }],
    });
    const identity = { did: pSign.did, signing: pSign, encryption: pEnc, manifest: baseManifest, relayUrl: relayBase };
    const granted = await grantAgentDelegationInManifest({
      identity,
      agentDid: a1Sign.did,
      agentLabel: 'Shared Label',
      scopes: ['inbox:read'],
      ttlHours: 1,
      agentEncryptionKey: { id: a1Enc.id, alg: a1Enc.alg, holder_label: 'Different Holder Label', publicKeyJwk: a1Enc.publicJwk },
    });
    identity.manifest = granted.manifest;
    const revoked = await revokeAgentDelegationInManifest({
      identity,
      signingKeyIdOrActorDid: granted.signingKeyId,
      encryptionKeyId: a1Enc.id,
    });
    assert.equal(revoked.manifest.encryption_keys.some((ek) => ek.id === a1Enc.id), false);
    assert.equal(revoked.manifest.encryption_keys.some((ek) => ek.id === a2Enc.id), true);

    // 10. Append-only audit log + concurrent FIFO serialization preserves intact hash chain
    for (let i = 0; i < 10; i++) {
      await appendAuditEntry(agent, { action: 'draft', recipientDid: allowedPeer.did, detail: `seq-check-${i}` }, workDir);
    }
    const entriesBefore = readAuditEntries('sender-bot', workDir).length;
    await Promise.all([
      mcp.handleMessage({ jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'send_create_draft', arguments: { recipient_did: allowedPeer.did, kind: 'invoice', text: 'c1' } } }),
      mcp.handleMessage({ jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'send_create_draft', arguments: { recipient_did: allowedPeer.did, kind: 'invoice', text: 'c2' } } }),
      mcp.handleMessage({ jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'send_create_draft', arguments: { recipient_did: allowedPeer.did, kind: 'invoice', text: 'c3' } } }),
    ]);
    const chainVerify = await verifyProfileAuditChain('sender-bot', workDir);
    assert.equal(chainVerify.valid, true);
    assert.equal(chainVerify.count, entriesBefore + 3);

    // 11. CLI `file send` calls verifySignedManifest and rejects a tampered recipient manifest
    const sampleFile = join(fileRoot, 'sample.txt');
    writeFileSync(sampleFile, 'hello');
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).endsWith(`/manifests/${allowedPeerKeyHash}`)) {
        const forgedManifest = { ...allowedPeerManifest, seq: 999 }; // breaks manifest signature!
        return new Response(JSON.stringify(forgedManifest), { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };
    try {
      await assert.rejects(
        () => runSendCli(['file', 'send', '--principal', 'alice', '--recipient', allowedPeerKeyHash, '--file', sampleFile], workDir),
        /signature|mismatch|manifest/i,
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  } finally {
    rmSync(outerDir, { recursive: true, force: true });
  }
});

test('profile-store rejects "." and ".." path traversal profile names', async () => {
  const { agentDirPath, principalProfilePath } = await import('../mcp/profile-store.js');
  for (const bad of ['.', '..', 'a..b', '.hidden', '../escape']) {
    assert.throws(() => agentDirPath(bad, '/tmp/send-home'), /Invalid profile name/);
    assert.throws(() => principalProfilePath(bad, '/tmp/send-home'), /Invalid profile name/);
  }
});
