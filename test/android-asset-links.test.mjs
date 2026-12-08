// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('the site build publishes the Android passkey association', async () => {
  const assetLinks = new URL('../dist/.well-known/assetlinks.json', import.meta.url);
  const statements = JSON.parse(await readFile(assetLinks, 'utf8'));
  assert.equal(statements.length, 1);

  const [{ relation, target }] = statements;
  assert.deepEqual(relation, [
    'delegate_permission/common.handle_all_urls',
    'delegate_permission/common.get_login_creds',
  ]);
  assert.equal(target.namespace, 'android_app');
  assert.equal(target.package_name, 'dev.sorane.send');
  assert.ok(target.sha256_cert_fingerprints.length > 0);
  for (const fingerprint of target.sha256_cert_fingerprints) {
    assert.match(fingerprint, /^[A-F0-9]{2}(?::[A-F0-9]{2}){31}$/);
  }
});
