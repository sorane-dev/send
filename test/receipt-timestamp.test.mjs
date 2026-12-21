// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import { once } from 'node:events';
import { promisify } from 'node:util';
import { execFile, execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import { issueDeliveryReceiptCredential } from '../protocol/delivery-receipt.js';
import { receiptTimestamp } from '../scripts/receipt-timestamp.mjs';

test('RFC 3161 TSA response binds receipt bytes, nonce and configured trust anchor', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'send-tsa-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = process.env.OPENSSL_BIN || (existsSync('/opt/homebrew/opt/openssl@3/bin/openssl') ? '/opt/homebrew/opt/openssl@3/bin/openssl' : 'openssl');
  const previous = process.env.OPENSSL_BIN;
  process.env.OPENSSL_BIN = bin;
  t.after(() => { if (previous) process.env.OPENSSL_BIN = previous; else delete process.env.OPENSSL_BIN; });
  const run = (...args) => execFileSync(bin, args, { cwd: dir, stdio: ['ignore','pipe','pipe'], timeout: 15000 });
  run('req','-new','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.crt','-days','2','-subj','/CN=Local test CA','-addext','basicConstraints=critical,CA:TRUE');
  run('req','-new','-newkey','rsa:2048','-nodes','-keyout','tsa.key','-out','tsa.csr','-subj','/CN=Local test TSA');
  await writeFile(join(dir,'ext'), 'extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n');
  run('x509','-req','-in','tsa.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-out','tsa.crt','-days','1','-extfile','ext');
  await writeFile(join(dir,'serial'), '01\n');
  await writeFile(join(dir,'tsa.cnf'), `[tsa]
default_tsa = local
[local]
serial = serial
signer_cert = tsa.crt
signer_key = tsa.key
certs = ca.crt
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha384
ess_cert_id_chain = no
ordering = no
tsa_name = yes
`);
  const issuer = await generateSigningKeyPair('ML-DSA-65');
  const vc = await issueDeliveryReceiptCredential({ receiptType:'SubmissionReceiptCredential', subject:{envelope_id:'a'.repeat(64)}, issuerPrivateJwk:issuer.privateJwk, issuerPublicJwk:issuer.publicJwk });
  const options = { receipt:join(dir,'receipt'), ca:join(dir,'ca.crt'), issuer:issuer.did, evidence:join(dir,'proof.json') };
  await writeFile(options.receipt, JSON.stringify(vc));
  const request = async (_, query) => {
    await writeFile(join(dir,'query'), query);
    return run('ts','-reply','-config','tsa.cnf','-queryfile','query');
  };
  // Exercise the production HTTPS transport and CLI with a loopback-only CA.
  run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'tls.key',
    '-out', 'tls.csr', '-subj', '/CN=localhost');
  await writeFile(join(dir, 'tls.ext'), 'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n');
  run('x509', '-req', '-in', 'tls.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
    '-CAcreateserial', '-out', 'tls.crt', '-days', '1', '-extfile', 'tls.ext');
  const server = createServer({
    key: await readFile(join(dir, 'tls.key')), cert: await readFile(join(dir, 'tls.crt')),
  }, async (req, res) => {
    try {
      assert.equal(req.method, 'POST');
      assert.equal(req.headers['content-type'], 'application/timestamp-query');
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const reply = await request(req.url, Buffer.concat(chunks));
      res.writeHead(200, { 'content-type': 'application/timestamp-reply' });
      res.end(reply);
    } catch (error) {
      res.destroy(error);
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const { stdout } = await promisify(execFile)(process.execPath, [
    'scripts/receipt-timestamp.mjs', '--receipt', options.receipt, '--ca', options.ca,
    '--issuer', options.issuer, '--evidence', options.evidence,
    '--url', 'https://127.0.0.1:' + server.address().port,
  ], { env: { ...process.env, NODE_EXTRA_CA_CERTS: options.ca }, timeout: 30000 });
  assert.equal(JSON.parse(stdout).verified, true);
  assert.ok((await receiptTimestamp(options)).verified);
  await assert.rejects(receiptTimestamp({ ...options, ca:join(dir,'tsa.crt') }));
  const saved = JSON.parse(await readFile(options.evidence,'utf8'));
  await assert.rejects(receiptTimestamp({ ...options, url:'https://tsa.example/', evidence:join(dir,'replay.json'), request:async () => Buffer.from(saved.response,'base64url') }));
  await writeFile(options.receipt, JSON.stringify(vc) + '\n');
  await assert.rejects(receiptTimestamp(options));
});
