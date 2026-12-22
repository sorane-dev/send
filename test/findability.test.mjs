// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatSendUri,
  parseDnsTxtDescriptor,
  parseSendUri,
  resolveWebFingerAcct,
  unwrapVaultWithPassphrase,
  unwrapVaultWithPrfSecret,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from '../protocol/findability.js';

test('send:// URI and DNS TXT descriptor roundtrip', () => {
  const kh = 'a'.repeat(64);
  const did = 'did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2In0';
  const formatted = formatSendUri({
    keyHash: kh,
    did,
    relays: ['https://send.sorane.dev', 'https://backup.example'],
    displayName: 'Alice Tanaka',
  });
  const parsed = parseSendUri(formatted);
  assert.equal(parsed.keyHash, kh);
  assert.equal(parsed.did, did);
  assert.deepEqual(parsed.relays, ['https://send.sorane.dev', 'https://backup.example']);
  assert.equal(parsed.displayName, 'Alice Tanaka');

  const dns = parseDnsTxtDescriptor(
    `v=sorane-send1; kh=${kh}; did=${did}; r=https://send.sorane.dev,https://backup.example`,
  );
  assert.equal(dns.keyHash, kh);
  assert.equal(dns.did, did);
  assert.deepEqual(dns.relays, ['https://send.sorane.dev', 'https://backup.example']);
});

test('WebFinger acct:user@domain resolution', async () => {
  const kh = 'b'.repeat(64);
  const fakeFetch = async (url) => {
    if (url.includes('/.well-known/webfinger')) {
      return new Response(
        JSON.stringify({
          subject: 'acct:bob@example.org',
          links: [
            {
              rel: 'https://sorane.dev/ns/send-endpoint',
              href: 'https://example.org/.well-known/sorane-send.json',
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/jrd+json' } },
      );
    }
    return new Response(
      JSON.stringify({
        schema: 'sorane.delivery.wellknown.v1',
        key_hash: kh,
        relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const resolved = await resolveWebFingerAcct('acct:bob@example.org', fakeFetch);
  assert.equal(resolved.subject, 'acct:bob@example.org');
  assert.equal(resolved.descriptor.key_hash, kh);
});

test('Passkey PRF and Passphrase vault wrap/unwrap roundtrip', async () => {
  const secretPayload = JSON.stringify({
    did: 'did:jwk:test',
    signingPrivateJwk: { kty: 'EC', crv: 'P-256', d: 'secret' },
  });
  const prfSecret = crypto.getRandomValues(new Uint8Array(32));

  const wrappedPrf = await wrapVaultWithPrfSecret(prfSecret, secretPayload, {
    credentialId: 'cred-123',
    rpId: 'send.sorane.dev',
  });
  assert.equal(wrappedPrf.kdf, 'webauthn-prf-hkdf-sha256');
  const unwrappedPrf = await unwrapVaultWithPrfSecret(prfSecret, wrappedPrf);
  assert.equal(unwrappedPrf, secretPayload);

  const wrongPrf = crypto.getRandomValues(new Uint8Array(32));
  await assert.rejects(() => unwrapVaultWithPrfSecret(wrongPrf, wrappedPrf));

  const wrappedPass = await wrapVaultWithPassphrase('correct horse battery staple', secretPayload);
  assert.equal(wrappedPass.kdf, 'pbkdf2-sha256');
  const unwrappedPass = await unwrapVaultWithPassphrase('correct horse battery staple', wrappedPass);
  assert.equal(unwrappedPass, secretPayload);
});

test('PWA account creation, manifest signing, seal, and open flow', async () => {
  const {
    createSignedManifest,
    didJwkFromPublicJwk,
    generateEncryptionKeyPair,
    generateSigningKeyPair,
    keyHashFromDid,
    openDeliveryEnvelope,
    sealDeliveryEnvelope,
  } = await import('../protocol/delivery-envelope.js');

  const aliceSign = await generateSigningKeyPair();
  const aliceEnc = await generateEncryptionKeyPair();
  const aliceDid = didJwkFromPublicJwk(aliceSign.publicJwk);

  const bobSign = await generateSigningKeyPair();
  const bobEnc = await generateEncryptionKeyPair();
  const bobDid = didJwkFromPublicJwk(bobSign.publicJwk);
  const bobKh = await keyHashFromDid(bobDid);

  const bobManifest = await createSignedManifest({
    rootPrivateJwk: bobSign.privateJwk,
    rootPublicJwk: bobSign.publicJwk,
    encryptionKeys: [
      { id: bobEnc.id, alg: bobEnc.alg, publicKeyJwk: bobEnc.publicJwk },
    ],
    relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }],
    seq: 1,
  });

  const uri = formatSendUri({
    keyHash: bobKh,
    did: bobDid,
    relays: ['https://send.sorane.dev'],
    displayName: 'Bob',
  });
  assert.equal(parseSendUri(uri).keyHash, bobKh);

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: aliceSign.privateJwk,
    senderPublicJwk: aliceSign.publicJwk,
    senderDid: aliceDid,
    recipientManifest: bobManifest,
    docId: crypto.randomUUID(),
    contentType: 'application/json',
    payload: { body: 'こんにちは' },
  });

  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: bobEnc.privateJwk,
    recipientDid: bobDid,
  });
  assert.equal(opened.senderDid, aliceDid);
  assert.equal(opened.payload.body, 'こんにちは');
});

test('organization .well-known/sorane-send.json & static WebFinger bundle export and verified resolution (ML-DSA-65 + ES256)', async () => {
  const {
    buildSignedWellKnownDescriptor,
    buildStaticWebFingerDocument,
    exportWellKnownSiteBundle,
    resolveOrganizationWellKnown,
    selectDepartmentEndpoint,
  } = await import('../protocol/findability.js');
  const { generateSigningKeyPair, keyHashFromDid } = await import('../protocol/delivery-envelope.js');

  const orgKey = await generateSigningKeyPair('ML-DSA-65');
  const deptKey = await generateSigningKeyPair('ML-DSA-65');
  const deptKh = await keyHashFromDid(deptKey.did);

  const siteBundle = await exportWellKnownSiteBundle({
    domain: 'org-b.example.jp',
    acct: 'intake@org-b.example.jp',
    signingPrivateJwk: orgKey.privateJwk,
    signingPublicJwk: orgKey.publicJwk,
    relays: [{ priority: 1, url: 'https://relay.org-b.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    departments: [
      {
        department: 'intake',
        display_name: '総務受付',
        key_hash: deptKh,
        did: deptKey.did,
        relays: [{ priority: 1, url: 'https://intake.org-b.example.jp/api/delivery/v1', provider: 'custom' }],
      },
    ],
  });

  assert.ok(siteBundle.files['.well-known/sorane-send.json']);
  assert.ok(siteBundle.files['.well-known/webfinger']);
  assert.equal(siteBundle.webfinger.subject, 'acct:intake@org-b.example.jp');
  assert.equal(siteBundle.webfinger.links?.[0]?.href, 'https://org-b.example.jp/.well-known/sorane-send.json');

  const mockFetch = async (url) => {
    if (String(url).includes('/.well-known/webfinger')) {
      return new Response(siteBundle.files['.well-known/webfinger'], {
        status: 200,
        headers: { 'content-type': 'application/jrd+json' },
      });
    }
    if (String(url).includes('/.well-known/sorane-send.json')) {
      return new Response(siteBundle.files['.well-known/sorane-send.json'], {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('not found', { status: 404 });
  };

  // WebFinger resolves directly to the signed well-known descriptor
  const wfResolved = await resolveWebFingerAcct('intake@org-b.example.jp', mockFetch);
  assert.equal(wfResolved.subject, 'acct:intake@org-b.example.jp');
  assert.equal(wfResolved.descriptor.did, orgKey.did);

  // Full COSE-Sign1 verification succeeds via resolveOrganizationWellKnown
  const org = await resolveOrganizationWellKnown('org-b.example.jp', { fetchImpl: mockFetch });
  assert.equal(org.did, orgKey.did);
  assert.equal(org.departments.length, 1);

  const rootTarget = selectDepartmentEndpoint(org);
  assert.equal(rootTarget.keyHash, org.keyHash);
  assert.equal(rootTarget.relays[0].url, 'https://relay.org-b.example.jp/api/delivery/v1');

  const deptTarget = selectDepartmentEndpoint(org, 'intake');
  assert.equal(deptTarget.keyHash, deptKh);
  assert.equal(deptTarget.displayName, '総務受付');
  assert.equal(deptTarget.relays[0].url, 'https://intake.org-b.example.jp/api/delivery/v1');

  assert.throws(() => selectDepartmentEndpoint(org, 'nonexistent'), /Department not found/);
  assert.throws(() => buildStaticWebFingerDocument({ domain: 'bad/domain' }), /Invalid domain/);

  // Also test default acct + ES256 descriptor without departments
  const esKey = await generateSigningKeyPair('ES256');
  const esDesc = await buildSignedWellKnownDescriptor({
    signingPrivateJwk: esKey.privateJwk,
    signingPublicJwk: esKey.publicJwk,
    relays: [{ priority: 1, url: 'https://relay.example.org', provider: 'custom' }],
  });
  assert.equal(esDesc.schema, 'sorane.delivery.wellknown.v1');
  const defaultWf = buildStaticWebFingerDocument({ domain: 'https://Example.ORG/' });
  assert.equal(defaultWf.subject, 'acct:send@example.org');
});

