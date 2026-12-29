// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies cross-stack release readiness gate and operational readiness drills.

import test from 'node:test';
import assert from 'node:assert/strict';
import { checkReleaseReadiness } from '../scripts/check-release-readiness.mjs';
import { runAllOperationalDrills } from '../scripts/ops-readiness-drill.mjs';

test('release readiness check verifies cross-stack version alignment and required artifacts', () => {
  const result = checkReleaseReadiness();
  assert.equal(result.ok, true, `Release readiness failed: ${result.errors.join('; ')}`);
  assert.equal(result.errors.length, 0);
  assert.match(result.expectedVersion, /^\d+\.\d+\.\d+/);
  assert.equal(result.versions['Cargo.toml (workspace.package)'], result.expectedVersion);
  assert.equal(result.versions['mcp/catalog.ts (SERVER_INFO)'], result.expectedVersion);
  assert.equal(result.versions['mcp/server.json'], result.expectedVersion);

  const matchingTag = checkReleaseReadiness(undefined, { tag: `v${result.expectedVersion}` });
  assert.equal(matchingTag.ok, true, `Matching tag failed: ${matchingTag.errors.join('; ')}`);

  const prereleaseTag = checkReleaseReadiness(undefined, { tag: `v${result.expectedVersion}-rc.1` });
  assert.equal(prereleaseTag.ok, true, `Prerelease tag failed: ${prereleaseTag.errors.join('; ')}`);

  const mismatchedTag = checkReleaseReadiness(undefined, { tag: 'v9.9.9' });
  assert.equal(mismatchedTag.ok, false);
  assert.ok(mismatchedTag.errors.some((e) => e.includes('v9.9.9')));
});

test('operational readiness drills pass (concurrent PQC load, rotation/revocation Fire Drill, SQLite recovery, streaming multipart)', async () => {
  const report = await runAllOperationalDrills({
    concurrency: 12,
    blobMb: 8,
    chunkMb: 4,
  });

  assert.equal(report.ok, true);

  const { concurrentLoad, credentialRotation, failureRecovery, streamingMultipart } = report.drills;
  assert.equal(concurrentLoad.ok, true);
  assert.equal(concurrentLoad.delivered, 12);
  assert.equal(concurrentLoad.decrypted, 12);
  assert.equal(concurrentLoad.acked, 12);
  assert.equal(concurrentLoad.duplicates, 0);

  assert.equal(credentialRotation.ok, true);
  assert.equal(credentialRotation.keySuccessionVerified, true);
  assert.ok(credentialRotation.seqRollbackRejectedStatus >= 400);
  assert.equal(credentialRotation.hndlSelectedKem, 'X-Wing');
  assert.equal(credentialRotation.delegatedSessionBeforeRevoke, true);
  assert.equal(credentialRotation.delegatedSessionRejectedAfterRevoke, true);

  assert.equal(failureRecovery.ok, true);
  assert.equal(failureRecovery.persistedManifestRecovered, true);
  assert.equal(failureRecovery.unackedEnvelopesRecovered, 5);
  assert.equal(failureRecovery.duplicateAckIdempotent, true);

  assert.equal(streamingMultipart.ok, true);
  assert.equal(streamingMultipart.mode, 'file-backed-s3-sim');
  assert.equal(streamingMultipart.blobMb, 8);
  assert.equal(streamingMultipart.chunkMb, 4);
  assert.equal(streamingMultipart.chunkCount, 2);
  assert.equal(streamingMultipart.sha256Verified, true);
});
