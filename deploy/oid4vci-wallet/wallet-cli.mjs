// SPDX-License-Identifier: MIT OR Apache-2.0
import { timingSafeEqual, X509Certificate } from 'node:crypto';
import { lstat, readFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createIssuanceWallet, httpsTransport, randomToken } from './wallet.mjs';
import { openIssuanceVault } from './vault.mjs';

const [configFile, offerFlag, offerFile, ...extra] = process.argv.slice(2);
if (!configFile || extra.length || (offerFlag !== undefined && (offerFlag !== '--offer-file' || !offerFile))) {
  throw new Error('Usage: node wallet-cli.mjs /path/to/wallet-config.json [--offer-file /path/to/offer-link.txt]');
}
const config = JSON.parse(await readFile(configFile, 'utf8'));
const credentialOffer = offerFile === undefined ? undefined : (await readFile(offerFile, 'utf8')).trim();
const path = (name) => resolve(dirname(configFile), config[name]);
const callback = new URL(config.redirectUri);
if (callback.protocol !== 'https:' || callback.hostname !== 'localhost' || callback.pathname === '/' ||
    callback.username || callback.password || callback.search || callback.hash) {
  throw new Error('Configure a registered https://localhost callback with a path');
}

const tls = { key: await readFile(path('tlsKey')), cert: await readFile(path('tlsCert')) };
const caPem = await readFile(path('issuerIaca'), 'utf8');
const trustedIacas = (caPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [])
  .map((pem) => new X509Certificate(pem)).filter((cert) => cert.ca).map((cert) => cert.raw);
const ca = config.issuerTlsCa ? await readFile(path('issuerTlsCa')) : undefined;
const { attestClient, attestKeys } = await import(pathToFileURL(path('attesterModule')));
const vaultKeyPath = path('vaultKey');
const vaultKeyStat = await lstat(vaultKeyPath);
if (!vaultKeyStat.isFile() || (vaultKeyStat.mode & 0o077)) throw new Error('Wallet vault key file must be private');
const vault = await openIssuanceVault(path('vaultDir'), await readFile(vaultKeyPath));
const wallet = createIssuanceWallet({
  ...config, trustedIacas, attestClient, attestKeys, transport: httpsTransport({ ca }),
  async save(record) {
    console.log(`Credential receipt ID: ${await vault.save(record)}`);
  },
});
const launchCode = randomToken();
const browserKey = randomToken();
let state = 'waiting';
let flow;
let count = 0;

function browserMatches(header = '') {
  const cookie = header.split(';').map((part) => part.trim())
    .find((part) => part.startsWith('__Host-send-oid4vci='))?.slice('__Host-send-oid4vci='.length) ?? '';
  return Buffer.byteLength(cookie) === browserKey.length && timingSafeEqual(Buffer.from(cookie), Buffer.from(browserKey));
}

const server = createServer({ ...tls, requestTimeout: 20_000, headersTimeout: 8000 }, async (req, res) => {
  const page = (code, message) => {
    res.writeHead(code, {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
      'content-security-policy': "default-src 'none'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff',
    });
    res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Send Wallet</title><h1>${message}</h1></html>`);
  };
  if (req.method !== 'GET' || req.headers.host !== callback.host || !req.url?.startsWith('/')) return page(404, 'Page unavailable');
  try {
    if (state === 'waiting' && req.url === `/start/${launchCode}`) {
      state = 'starting';
      flow = await wallet.begin({ credentialOffer });
      state = 'pending';
      res.writeHead(303, {
        location: flow.url, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
        'set-cookie': `__Host-send-oid4vci=${browserKey}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300`,
      });
      return res.end();
    }
    const target = new URL(req.url, callback.origin);
    if (req.url === '/wallet-result' && state === 'finished' && browserMatches(req.headers.cookie)) {
      return page(200, count === 1 ? 'Credential saved to Send Wallet' : `${count} credentials saved to Send Wallet`);
    }
    if (state === 'pending' && target.origin === callback.origin && target.pathname === callback.pathname) {
      if (!browserMatches(req.headers.cookie)) {
        return page(403, 'Open this link in the browser that started issuance');
      }
      const result = await flow.receive(target.href);
      count = result.count;
      state = 'finished';
      res.writeHead(303, { location: '/wallet-result', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
      return res.end();
    }
    return page(404, 'Page unavailable');
  } catch {
    // Keep codes, tokens, credentials, and private keys out of the response and logs.
    return page(400, 'Send Wallet could not complete this issuance');
  }
});

server.listen(Number(callback.port || 443), '127.0.0.1', () => {
  console.log(`Open ${callback.origin}/start/${launchCode} to begin issuance`);
});
const timer = setTimeout(() => server.close(), 5 * 60_000);
server.once('close', () => clearTimeout(timer));
