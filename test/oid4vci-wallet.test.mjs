// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createIssuanceWallet } from '../deploy/oid4vci-wallet/wallet.mjs';
import { openIssuanceVault } from '../deploy/oid4vci-wallet/vault.mjs';

test('OID4VCI validates discovered authorities and rejects a bad callback before the token exchange', async () => {
  const issuer = 'https://issuer.example/identity/';
  const credentialId = 'mdl';
  const redirectUri = 'https://localhost:8794/callback';
  const docType = 'org.iso.18013.5.1.mDL';
  const ci = {
    credential_issuer: issuer,
    nonce_endpoint: `${issuer}nonce`, credential_endpoint: `${issuer}credential`,
    credential_configurations_supported: { [credentialId]: { format: 'mso_mdoc', doctype: docType, scope: credentialId } },
  };
  const as = {
    issuer,
    code_challenge_methods_supported: ['S256'], dpop_signing_alg_values_supported: ['ES256'],
    authorization_endpoint: `${issuer}authorize`, pushed_authorization_request_endpoint: `${issuer}par`, token_endpoint: `${issuer}token`,
  };
  const respond = (body, status = 200) => ({ status, body: JSON.stringify(body), headers: { 'content-type': 'application/json' } });
  let parForm;
  let exchanges = 0;
  let fetchedOffers = 0;
  const offer = {
    credential_issuer: issuer, credential_configuration_ids: [credentialId],
    grants: { authorization_code: { issuer_state: 'issuer%state+with / reserved characters' } },
  };
  const offerLink = (params) => `openid-credential-offer://?${new URLSearchParams(params)}`;
  const wallet = createIssuanceWallet({
    issuer, configurationId: credentialId, docType, clientId: 'send', redirectUri,
    trustedIacas: [new Uint8Array()], attestClient: async () => 'test-fixture', save: async () => assert.fail('Unexpected credential'),
    transport: async (url, options) => {
      if (url.href === `${issuer}offer`) {
        fetchedOffers++;
        return respond(offer);
      }
      if (url.pathname === '/.well-known/openid-credential-issuer/identity/') return respond(ci);
      if (url.pathname === '/.well-known/oauth-authorization-server/identity') return respond(as);
      if (url.href === as.pushed_authorization_request_endpoint) {
        parForm = new URLSearchParams(options.body);
        assert.equal(parForm.get('code_challenge_method'), 'S256');
        assert.equal(parForm.get('scope'), credentialId);
        return respond({ request_uri: 'urn:ietf:params:oauth:request_uri:stub', expires_in: 60 }, 201);
      }
      exchanges++;
      return respond({}, 500);
    },
  });
  as.issuer = 'https://incorrect.example/';
  await assert.rejects(wallet.begin(), /metadata issuer mismatch/);
  as.issuer = issuer;
  const { receive } = await wallet.begin();
  const callback = new URL(redirectUri);
  callback.search = new URLSearchParams({ iss: issuer, code: 'stub', state: 'incorrect' });
  await assert.rejects(receive(callback.href), /authorization callback/);
  callback.searchParams.set('state', parForm.get('state'));
  callback.searchParams.delete('iss');
  await assert.rejects(receive(callback.href), /authorization callback/);
  assert.equal(exchanges, 0);
  callback.searchParams.set('iss', issuer);
  await assert.rejects(receive(callback.href), /Token exchange returned HTTP 500/);
  await assert.rejects(receive(callback.href), /authorization callback/);
  assert.equal(exchanges, 1);

  await wallet.begin({ credentialOffer: offerLink({ credential_offer: JSON.stringify(offer) }) });
  assert.equal(parForm.get('issuer_state'), offer.grants.authorization_code.issuer_state);
  await wallet.begin({ credentialOffer: offerLink({ credential_offer_uri: `${issuer}offer` }) });
  assert.equal(parForm.get('issuer_state'), offer.grants.authorization_code.issuer_state);
  assert.equal(fetchedOffers, 1);
  await assert.rejects(wallet.begin({ credentialOffer: offerLink({
    credential_offer_uri: 'https://another.example/offer',
  }) }), /outside its configured authority/);
  await assert.rejects(wallet.begin({ credentialOffer: offerLink({ credential_offer: JSON.stringify({
    ...offer, credential_issuer: 'https://another.example/',
  }) }) }), /does not match/);
  assert.equal(exchanges, 1);
});

test('OID4VCI vault preserves the credential and holder association, and authenticates stored records', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-vci-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const key = randomBytes(32);
  const vault = await openIssuanceVault(dir, key);
  const received = { credentials: [{ credential: 'sample-presentation-credential', holderKey: 'sample-holder-key' }] };
  const id = await vault.save(received);
  assert.deepEqual(await (await openIssuanceVault(dir, key)).load(id), received);
  const file = join(dir, `${id}.json`);
  const encrypted = await readFile(file, 'utf8');
  assert.doesNotMatch(encrypted, /sample-presentation-credential|sample-holder-key/);
  const tampered = JSON.parse(encrypted);
  const body = Buffer.from(tampered.ciphertext, 'base64url');
  body[0] ^= 1;
  tampered.ciphertext = body.toString('base64url');
  await writeFile(file, JSON.stringify(tampered));
  await assert.rejects(vault.load(id), /authenticate/);
});
