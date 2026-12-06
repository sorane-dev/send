// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runSendCli } from '../mcp/cli.js';
import { loadLegalIntake, parseLegalIntakeConfig } from '../protocol/legal-intake.js';
import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import { prepareSpotResponseV2, submitSpotResponseV2 } from '../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';

test('legal intake pins the recipient and saves decrypted cases before acknowledging', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'send-legal-intake-'));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const relay = 'https://legal-relay.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const submissions = [];
  const details = '合成データによる証拠保全の依頼';
  const relayFetch = async (url, init) => {
    assert.ok(String(url).startsWith(relay + '/'));
    if (String(url).endsWith('/submit')) {
      assert.equal(new Headers(init.headers).get('content-type'), 'application/cose');
      const bytes = Buffer.from(init.body);
      assert.ok(!bytes.includes(details));
      submissions.push(bytes);
    }
    return dispatchDeliveryRelay(new Request(url, init), store);
  };
  t.mock.method(globalThis, 'fetch', relayFetch);
  const cli = (...args) => runSendCli(args, directory);
  const sender = await generateSigningKeyPair();
  await cli('principal', 'init', '--name', 'legal', '--relay', relay);
  assert.equal((await cli('manifest', 'publish', '--principal', 'legal')).output.ok, true);
  const config = (await cli('legal', 'configure', '--principal', 'legal')).output;
  const configPath = join(directory, 'public-config.json');
  await writeFile(configPath, JSON.stringify(config));
  await assert.rejects(loadLegalIntake({ ...config, receiverDid: sender.did }, () => assert.fail('unexpected fetch')));
  await assert.rejects(loadLegalIntake({ ...config, relay: 'https://wrong.example/api/delivery/v1' },
    () => assert.fail('unexpected fetch')), /URL mismatch/);
  assert.throws(() => parseLegalIntakeConfig({ ...config, relay: 'http://localhost/api/delivery/v1' }));

  const form = await loadLegalIntake(config);
  const { envelope } = await prepareSpotResponseV2(form, {
    kind: 'legal_order', requester: '架空機関', reference: 'CASE-1', details,
  }, { replyTarget: { did: sender.did } });
  const accepted = await submitSpotResponseV2(form, envelope);
  await submitSpotResponseV2(form, envelope);
  assert.equal(submissions.length, 2);
  assert.deepEqual(submissions[0], submissions[1]);

  const collect = (output, ...flags) =>
    cli('legal', 'collect', '--principal', 'legal', '--config', configPath, '--output', output, ...flags);
  await assert.rejects(collect(configPath, '--ack'), { code: 'EEXIST' });
  const output = join(directory, 'cases.json');
  const result = await collect(output, '--ack');
  assert.equal(result.code, 0);
  assert.equal(result.output.acknowledged, 1);
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  const [row] = JSON.parse(await readFile(output, 'utf8'));
  assert.equal(row.envelopeId, accepted.envelopeId);
  assert.equal(row.generalValues.details, details);
  assert.equal(row.replyTarget.did, sender.did);
  assert.equal((await collect(join(directory, 'empty.json'))).output.collected, 0);
});

test('legalIntakeSection renders configured Japanese and English intake forms and closed fallback', async () => {
  const { legalIntakeSection } = await import('../site/legal-intake.mjs');
  const escape = (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  const cfg = { recipient: 'did:jwk:test', relay: 'https://relay.example/api/delivery/v1' };
  const jaHtml = legalIntakeSection('ja', cfg, escape);
  const enHtml = legalIntakeSection('en', cfg, escape);
  const closedHtml = legalIntakeSection('en', null, escape);

  assert.match(jaHtml, /id="legal-intake-form"/);
  assert.match(jaHtml, /法務フォーム/);
  assert.match(enHtml, /Legal request form/);
  assert.match(enHtml, /\/assets\/legal-intake\.js/);
  assert.doesNotMatch(closedHtml, /id="legal-intake-form"/);
});

