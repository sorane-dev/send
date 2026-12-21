// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';

test('release signing requires a matching pinned identity and covers both checksum lists', t => {
  const dir = mkdtempSync(join(tmpdir(), 'send-sign-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const cli = 'scripts/release-pqc-sign.mjs';
  const pin = 'docs/security/release-pqc-public.jwk.json';
  const key = 'synthetic.jwk';
  mkdirSync(join(dir, 'scripts'));
  copyFileSync(cli, join(dir, cli));
  copyFileSync('scripts/sign-release-checksums.sh', join(dir, 'scripts/sign-release-checksums.sh'));
  symlinkSync(resolve('protocol'), join(dir, 'protocol'), 'dir');
  mkdirSync(join(dir, 'docs/security'), { recursive: true });
  mkdirSync(join(dir, 'release-dist'));
  const env = { PATH: process.env.PATH, GIT_DIR: join(dir, '.git'), GITHUB_REF_NAME: 'v1.2.3' };
  const execute = (cmd, args, expected = 0) => {
    const result = spawnSync(cmd, args, { cwd: dir, env, encoding: 'utf8', timeout: 20000 });
    assert.equal(result.status, expected, result.stderr);
    return result.stdout;
  };
  execute('git', ['init', '-q']);
  execute('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
    '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '--allow-empty', '-qm', 'fixture']);
  const sign = status => execute('bash', ['scripts/sign-release-checksums.sh'], status);
  sign(1);
  env.GITHUB_REF_NAME = 'v1.2.3-preview.1';
  sign(0);
  for (const bits of [384, 512]) writeFileSync(join(dir, 'release-dist/SHA' + bits + 'SUMS.txt'), 'test\n');
  const generate = [cli, 'keygen', '--key-file', key, '--pubkey-file', pin];
  assert.equal(execute(process.execPath, generate), '');
  assert.equal(statSync(join(dir, key)).mode & 0o077, 0);
  execute(process.execPath, generate, 1);
  sign(1);
  env.RELEASE_PQC_SIGNING_KEY_JWK = readFileSync(join(dir, key), 'utf8');
  env.GITHUB_REF_NAME = 'v1.2.3';
  sign(0);
  for (const bits of [384, 512]) {
    const path = 'release-dist/SHA' + bits + 'SUMS.txt';
    const args = [cli, 'verify', '--in', path, '--sig', path + '.pqc.sig.json'];
    execute(process.execPath, args, 1);
    execute(process.execPath, [...args, '--pubkey-file', pin]);
  }
  const wrong = JSON.parse(readFileSync(join(dir, pin)));
  wrong.pub = 'invalid';
  writeFileSync(join(dir, pin), JSON.stringify(wrong));
  sign(1);
});
