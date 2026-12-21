// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { promisify } from 'node:util';
import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { GOV_PQC_2027_PROFILE, toAgilityPolicy } from '../../protocol/ds5x1-profile.js';
import { runBlackboxConformance } from '../../scripts/check-conformance-blackbox.mjs';

const policy = JSON.stringify(toAgilityPolicy(GOV_PQC_2027_PROFILE));
for (const [name, bin, ...args] of [
  ['node', process.execPath, 'deploy/container/server.mjs'],
  ['rust', 'target/debug/send-relay-bin'],
]) {
  for (const configured of [GOV_PQC_2027_PROFILE.profile, policy]) {
    test(name + ' HTTP relay / ' + (configured === policy ? 'policy JSON' : configured), async (t) => {
      const dir = await mkdtemp(join(tmpdir(), 'send-parity-'));
      t.after(() => rm(dir, { recursive: true, force: true }));
      const listener = createServer();
      listener.listen(0, '127.0.0.1');
      await once(listener, 'listening');
      const { port } = listener.address();
      await new Promise(resolve => listener.close(resolve));
      const relayUrl = 'http://127.0.0.1:' + port + '/api/delivery/v1';
      const adminToken = randomUUID();
      const child = spawn(bin, args, {
        stdio: 'inherit',
        env: {
          PATH: process.env.PATH, PORT: String(port), RELAY_PUBLIC_URL: relayUrl,
          DB_PATH: join(dir, 'relay.sqlite'), BLOB_DIR: join(dir, 'blobs'),
          DELIVERY_AGILITY_POLICY: configured, ADMIN_AUTH_TOKEN: adminToken,
        },
      });
      await once(child, 'spawn');
      const exited = once(child, 'exit');
      t.after(async () => {
        if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
        await exited;
      });
      const deadline = Date.now() + 15000;
      while (true) {
        assert.equal(child.exitCode, null, 'relay exited before readiness');
        assert.equal(child.signalCode, null);
        const ready = await fetch(relayUrl + '/receipt-issuer', { signal: AbortSignal.timeout(1000) })
          .then(r => r.ok ? r.json() : null).catch(() => null);
        if (ready) {
          const { issuer } = ready;
          const jwk = JSON.parse(Buffer.from(issuer.slice('did:jwk:'.length), 'base64url'));
          assert.equal(jwk.alg, 'ML-DSA-65');
          break;
        }
        assert.ok(Date.now() < deadline, 'relay readiness timeout');
        await delay(100);
      }
      const { stdout } = await promisify(execFile)('target/debug/send-client', ['doctor', relayUrl], { timeout: 30000 });
      const doctor = JSON.parse(stdout);
      assert.equal(doctor.passed, true);
      assert.equal(doctor.checks.length, 5);
      const report = await runBlackboxConformance({
        relayUrl, fetchImpl: (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(10000) }),
      });
      t.diagnostic(JSON.stringify({ name, policy: JSON.parse(policy), report }));
      assert.deepEqual(report.checks.map(c => c.id),
        ['BB-01', 'BB-02', 'BB-03', 'BB-04', 'BB-05', 'BB-06', 'BB-07', 'BB-08']);
      assert.ok(report.passed, JSON.stringify(report.checks.filter(c => !c.passed)));
      const posture = await fetch(relayUrl + '/admin/crypto-posture', {
        headers: { authorization: 'Bearer ' + adminToken }, signal: AbortSignal.timeout(5000),
      });
      assert.equal(posture.status, 200);
      const { summary } = await posture.json();
      assert.deepEqual(summary, {
        total_events: 10, allowed: 8, denied: 2, pqc_events: 9, classical_events: 1, classical_ratio: 0.1,
        by_alg: { 'ML-DSA-65': 7, 'ML-DSA-87': 2, ES256: 1 },
        by_event: {
          manifest_put: { allowed: 2, denied: 2 }, manifest_succeed: { allowed: 1, denied: 0 },
          blob_put: { allowed: 2, denied: 0 }, blob_delete: { allowed: 2, denied: 0 },
          submit: { allowed: 1, denied: 0 },
        },
        by_error: { manifest_policy_denied: 1, stale_manifest_seq: 1 },
      });
    });
  }
}
