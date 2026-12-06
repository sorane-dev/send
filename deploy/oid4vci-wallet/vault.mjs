// SPDX-License-Identifier: MIT OR Apache-2.0
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { lstat, open, link, readFile, unlink } from 'node:fs/promises';
import { join } from 'node:path';

const version = 'send-oid4vci-vault-v1';

export async function openIssuanceVault(directory, key) {
  const stat = await lstat(directory);
  if (!stat.isDirectory() || (stat.mode & 0o077)) throw new Error('Wallet vault directory must be private');
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Expected a 32-byte vault key');
  const useMarker = (credential) => join(directory, '.used-' + createHmac('sha256', key)
    .update('send-wallet-once-only-v1\0').update(credential).digest('base64url'));
  return {
    async isUsed(credential) {
      try {
        await lstat(useMarker(credential));
        return true;
      } catch (error) {
        if (error.code === 'ENOENT') return false;
        throw error;
      }
    },
    async reserveOnce(credential) {
      const handle = await open(useMarker(credential), 'wx', 0o600).catch((error) => {
        if (error.code === 'EEXIST') throw new Error('Credential was already reserved for presentation');
        throw error;
      });
      try { await handle.sync(); } finally { await handle.close(); }
      const parent = await open(directory, 'r');
      try { await parent.sync(); } finally { await parent.close(); }
    },
    async save(record) {
      const id = randomBytes(24).toString('base64url');
      const iv = randomBytes(12);
      const aad = Buffer.from(`${version}:${id}`);
      const cipher = createCipheriv('aes-256-gcm', key, iv).setAAD(aad);
      const body = Buffer.concat([cipher.update(JSON.stringify(record)), cipher.final()]);
      const file = join(directory, `${id}.json`);
      const pending = join(directory, `.${id}.pending`);
      const handle = await open(pending, 'wx', 0o600);
      try {
        try {
          await handle.writeFile(JSON.stringify({
            version, iv: iv.toString('base64url'), ciphertext: body.toString('base64url'),
            tag: cipher.getAuthTag().toString('base64url'),
          }));
          await handle.sync();
        } finally { await handle.close(); }
        await link(pending, file);
      } finally { await unlink(pending); }
      return id;
    },
    async load(id) {
      if (!/^[A-Za-z0-9_-]{32}$/.test(id)) throw new Error('Invalid wallet receipt ID');
      const envelope = JSON.parse(await readFile(join(directory, `${id}.json`), 'utf8'));
      if (envelope.version !== version) throw new Error('Unsupported wallet vault format');
      const iv = Buffer.from(envelope.iv, 'base64url');
      const tag = Buffer.from(envelope.tag, 'base64url');
      if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid encrypted wallet record');
      const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
      decipher.setAAD(Buffer.from(`${version}:${id}`));
      decipher.setAuthTag(tag);
      try {
        return JSON.parse(Buffer.concat([
          decipher.update(Buffer.from(envelope.ciphertext, 'base64url')), decipher.final(),
        ]).toString('utf8'));
      } catch (cause) {
        throw new Error('Could not authenticate encrypted wallet record', { cause });
      }
    },
  };
}
