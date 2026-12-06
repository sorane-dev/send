// SPDX-License-Identifier: MIT OR Apache-2.0
// Node.js / MCP bridge to `crates/send-identity-match` via `send-client match-identity`.

import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import type {
  IdentityCandidatesOutput,
  IdentityCompareOutput,
  IdentityMatchRecord,
  RosterIdentityMatcher,
} from '../protocol/roster-identity-match.js';

export function resolveSendClientBinary(repoRoot = process.cwd()): string | null {
  const envBin = process.env.SEND_CLIENT_BIN?.trim();
  if (envBin && existsSync(envBin)) return envBin;
  const releaseBin = resolve(repoRoot, 'target/release/send-client');
  if (existsSync(releaseBin)) return releaseBin;
  const debugBin = resolve(repoRoot, 'target/debug/send-client');
  if (existsSync(debugBin)) return debugBin;
  return null;
}

function invokeMatchIdentity(binaryPath: string, payload: unknown, timeoutMs = 10_000): Promise<unknown> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = execFile(
      binaryPath,
      ['match-identity', '-'],
      { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          rejectPromise(new Error(`send-client match-identity failed: ${stderr || err.message}`));
          return;
        }
        try {
          resolvePromise(JSON.parse(stdout));
        } catch (parseErr) {
          rejectPromise(new Error(`Invalid JSON from send-client match-identity: ${String(parseErr)}`));
        }
      },
    );
    child.stdin?.end(JSON.stringify(payload));
  });
}

/** Creates a RosterIdentityMatcher backed by the local Rust `send-client match-identity` binary. */
export function createRustCliIdentityMatcher(options: { binaryPath?: string; timeoutMs?: number } = {}): RosterIdentityMatcher {
  const bin = options.binaryPath ?? resolveSendClientBinary();
  if (!bin) {
    throw new Error('send-client binary not found; set SEND_CLIENT_BIN or run `cargo build -p send-client`');
  }
  const timeoutMs = options.timeoutMs ?? 10_000;
  return {
    async compare(left: IdentityMatchRecord, right: IdentityMatchRecord): Promise<IdentityCompareOutput> {
      return (await invokeMatchIdentity(bin, { op: 'compare', left, right }, timeoutMs)) as IdentityCompareOutput;
    },
    async findCandidates(
      subject: IdentityMatchRecord,
      roster: readonly IdentityMatchRecord[],
    ): Promise<IdentityCandidatesOutput> {
      return (await invokeMatchIdentity(bin, { op: 'find_candidates', subject, roster }, timeoutMs)) as IdentityCandidatesOutput;
    },
  };
}
