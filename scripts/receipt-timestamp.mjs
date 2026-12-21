// SPDX-License-Identifier: MIT OR Apache-2.0
// Detached RFC 3161 proof for the exact bytes of an already signed receipt.
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { verifyDeliveryReceiptCredential } from '../protocol/delivery-receipt.js';

const limit = 1024 * 1024;
const run = promisify(execFile);
async function openssl(...args) {
  return run(process.env.OPENSSL_BIN || 'openssl', ['ts', ...args], { timeout: 15000, maxBuffer: limit });
}

async function post(url, body) {
  const endpoint = new URL(url);
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.hash) {
    throw new Error('Use a configured HTTPS TSA endpoint');
  }
  const response = await fetch(endpoint, {
    method: 'POST', redirect: 'error', body, signal: AbortSignal.timeout(15000),
    headers: { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply' },
  });
  if (response.status !== 200 || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/timestamp-reply') {
    await response.body?.cancel();
    throw new Error('Invalid TSA response');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > limit) throw new Error('Oversized timestamp reply');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export async function receiptTimestamp({ receipt, issuer, ca, url, evidence, request = post }) {
  if (!receipt || !issuer || !ca || !evidence) throw new Error('Required: --receipt FILE --issuer DID --ca FILE --evidence FILE [--url HTTPS_TSA]');
  const bytes = await readFile(receipt);
  if (bytes.length > limit) throw new Error('Receipt too large');
  const vc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (!(await verifyDeliveryReceiptCredential(vc, issuer)).valid) throw new Error('Invalid receipt or issuer');
  const dir = await mkdtemp(join(tmpdir(), 'send-ts-'));
  try {
    const input = join(dir, 'receipt'), query = join(dir, 'request.tsq'), reply = join(dir, 'reply.tsr');
    await writeFile(input, bytes);
    if (url) {
      await openssl('-query', '-data', input, '-sha384', '-cert', '-out', query);
      const response = await request(url, await readFile(query));
      await writeFile(reply, response);
    } else {
      const raw = await readFile(evidence);
      if (raw.length > 2 * limit) throw new Error('Oversized timestamp evidence');
      const record = JSON.parse(raw.toString('utf8'));
      if (record.schema !== 'sorane.receipt.rfc3161.v1') throw new Error('Unknown timestamp evidence');
      for (const [file, value] of [[query, record.request], [reply, record.response]]) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid timestamp encoding');
        await writeFile(file, Buffer.from(value, 'base64url'));
      }
    }
    // Verify the reply against both the original request and receipt. Only
    // accept the SHA-384 and nonce profile created by this tool.
    const { stdout } = await openssl('-query', '-in', query, '-text');
    if (!/^Hash Algorithm: sha384\s*$/mi.test(stdout) || !/^Nonce: 0x[0-9a-f]+\s*$/mi.test(stdout)) {
      throw new Error('Expected SHA-384 and a nonce');
    }
    for (const [flag, file] of [['-queryfile', query], ['-data', input]]) {
      await openssl('-verify', '-in', reply, flag, file, '-CAfile', resolve(ca));
    }
    if (url) {
      await writeFile(evidence, JSON.stringify({
        schema: 'sorane.receipt.rfc3161.v1',
        request: (await readFile(query)).toString('base64url'),
        response: (await readFile(reply)).toString('base64url'),
      }) + '\n', { mode: 0o600, flag: 'wx' });
    }
    return { verified: true, receiptType: vc.type[1] };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const { values } = parseArgs({ options: Object.fromEntries(['receipt','issuer','ca','url','evidence'].map(key => [key, { type: 'string' }])) });
  console.log(JSON.stringify(await receiptTimestamp(values)));
}
