// SPDX-License-Identifier: MIT OR Apache-2.0
import { lstat, readFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { dirname, resolve } from 'node:path';
import { httpsTransport, randomToken } from './wallet.mjs';
import { prepareMdocPresentation, readerCertificates } from './presentation.mjs';
import { openIssuanceVault } from './vault.mjs';

const [configFile, receiptId, requestFile, fallback, ...extra] = process.argv.slice(2);
if (!configFile || !receiptId || !requestFile || extra.length || (fallback && fallback !== '--offline-fallback')) {
  throw new Error('Usage: node present-cli.mjs /path/to/wallet-config.json receipt-id /path/to/request-link.txt [--offline-fallback]');
}
const config = JSON.parse(await readFile(configFile, 'utf8'));
const path = (name) => resolve(dirname(configFile), config[name]);
const local = new URL(config.redirectUri);
if (local.protocol !== 'https:' || local.hostname !== 'localhost' || local.username || local.password ||
    local.search || local.hash) throw new Error('Configure an HTTPS localhost origin');
const verifier = new URL(config.verifierOrigin);
if (verifier.protocol !== 'https:' || verifier.origin !== config.verifierOrigin) {
  throw new Error('Configure an exact HTTPS Verifier origin');
}
const vaultKeyPath = path('vaultKey');
const keyStat = await lstat(vaultKeyPath);
if (!keyStat.isFile() || (keyStat.mode & 0o077)) throw new Error('Wallet vault key file must be private');
const vault = await openIssuanceVault(path('vaultDir'), await readFile(vaultKeyPath));
const [link, record, readerPem, issuerPem, ca, key, cert] = await Promise.all([
  readFile(requestFile, 'utf8'), vault.load(receiptId), readFile(path('verifierReaderCa'), 'utf8'),
  readFile(path('issuerIaca'), 'utf8'), config.verifierTlsCa ? readFile(path('verifierTlsCa')) : undefined,
  readFile(path('tlsKey')), readFile(path('tlsCert')),
]);
const readerRoots = readerCertificates(readerPem);
const issuerRoots = readerCertificates(issuerPem);
const launch = `/present/${randomToken()}`;
const escape = (value) => String(value).replace(/[&<>"']/g, (char) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
let state = 'waiting';
let presentation;

const server = createServer({ key, cert, requestTimeout: 20_000, headersTimeout: 8000 }, async (req, res) => {
  const page = (status, title, content = '') => {
    res.writeHead(status, {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'same-origin',
      'content-security-policy': `default-src 'none'; frame-ancestors 'none'; form-action 'self' ${verifier.origin}`,
      'x-content-type-options': 'nosniff',
    });
    res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Send Wallet</title><h1>${escape(title)}</h1>${content}</html>`);
  };
  if (req.headers.host !== local.host) return page(404, 'Page unavailable');
  if (req.url === launch && req.method === 'GET') {
    if (state === 'waiting') {
      state = 'loading';
      try {
        presentation = await prepareMdocPresentation({
          link: link.trim(), record, verifierOrigin: config.verifierOrigin, readerRoots, issuerRoots,
          vault, offlineFallback: fallback === '--offline-fallback',
          transport: httpsTransport({ ca }),
        });
        state = 'confirming';
      } catch {
        state = 'rejected';
      }
    }
    if (state === 'rejected') return page(400, 'Request rejected', '<p>Send Wallet could not validate the presentation request.</p>');
    if (state !== 'confirming') return page(404, 'Page unavailable');
    const disclosure = presentation.disclosure;
    const renewal = presentation.renewalSuggested ? '<p>Obtain a new credential from the issuer before the next presentation.</p>' : '';
    const reuse = presentation.reusing ? '<p>This credential was used before. Sharing it again can link the presentations.</p>' : '';
    const details = disclosure?.map(({ docType, claims }) =>
      `<h2>${escape(docType)}</h2>${claims.length ? `<ul>${claims.map(([ns, name]) =>
        `<li>${escape(ns)} / ${escape(name)}</li>`).join('')}</ul>` : '<p>No attributes requested.</p>'}`).join('') ?? '';
    return page(200, disclosure ? 'Share credential' : 'No matching credential',
      `<p>Verifier: ${escape(config.verifierOrigin)}</p>${renewal}${reuse}${details}<form method="post" action="${launch}/decline">` +
      (disclosure ? `<button formaction="${launch}/approve">Share</button>` : '') +
      `<button>${disclosure ? 'Decline' : 'Return to Verifier'}</button></form>`);
  }
  if (req.method === 'POST' && req.headers.origin === local.origin && state === 'confirming' &&
      [`${launch}/approve`, `${launch}/decline`].includes(req.url)) {
    state = 'submitted';
    try {
      const approved = req.url.endsWith('/approve') && !!presentation.disclosure;
      const redirect = await presentation.submit(approved);
      if (redirect) {
        res.writeHead(303, { location: redirect, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
        return res.end();
      }
      return page(200, approved ? 'Credential shared' : 'Presentation declined');
    } catch {
      return page(400, 'Presentation failed');
    }
  }
  return page(404, 'Page unavailable');
});
server.listen(Number(local.port || 443), '127.0.0.1', () => console.log(`Open ${local.origin}${launch} to review the request`));
const timer = setTimeout(() => server.close(), 5 * 60_000);
server.once('close', () => clearTimeout(timer));
