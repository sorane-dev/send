// SPDX-License-Identifier: MIT OR Apache-2.0
// X.509 x5chain PKIX verification and sandboxed filesystem path helpers for MCP server.

import { X509Certificate } from 'node:crypto';
import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { canonicalPublicP256Jwk, type P256PublicJwk } from '../protocol/delivery-verify.js';
import { verifyX5chainAndExtractLeafP256Jwk } from '../protocol/oid4vp-mdoc.js';
import { defaultSendHomeDir } from './profile-store.js';

export interface VerifiedX5ChainInfo {
  leafPublicJwk: P256PublicJwk;
  leafSubject: string;
  issuerSubject: string;
  trustedRootSubject: string;
  chainLength: number;
}

/**
 * Unified X.509 `x5chain` PKIX validator against pinned trusted IACA root PEMs.
 * Converts PEM roots to DER and delegates strict BasicConstraints/KeyUsage/validity/signature
 * verification to `protocol/oid4vp-mdoc.ts::verifyX5chainAndExtractLeafP256Jwk`.
 */
export async function verifyX5ChainWithIacaPems(
  certChainDer: Uint8Array[],
  trustedIacaPems: string[],
  nowMs = Date.now(),
): Promise<VerifiedX5ChainInfo> {
  if (!certChainDer || certChainDer.length === 0) {
    throw new Error('x5chain_missing: DeviceResponse issuerAuth contains no x5chain certificates');
  }
  if (!trustedIacaPems || trustedIacaPems.length === 0) {
    throw new Error('trusted_iaca_missing: at least one trusted IACA root PEM is required');
  }

  const chain = certChainDer.map((der) => new X509Certificate(Buffer.from(der)));
  const roots = trustedIacaPems.map((pem) => new X509Certificate(pem));
  const rootDers = roots.map((r) => new Uint8Array(r.raw));

  let leafJwk: JsonWebKey;
  try {
    leafJwk = await verifyX5chainAndExtractLeafP256Jwk(
      certChainDer,
      rootDers,
      Math.floor(nowMs / 1000),
      'mdoc-document',
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('not anchored to any trusted IACA root')) {
      throw new Error(`x5chain_untrusted_root: ${msg}`);
    }
    throw new Error(`x5chain_pkix_failed: ${msg}`);
  }

  const matchedRoot = roots.find((root) =>
    chain.some((cert) => cert.raw.equals(root.raw) || (cert.checkIssued(root) && cert.verify(root.publicKey))),
  );
  const leaf = chain[0];
  if (leafJwk.kty !== 'EC' || leafJwk.crv !== 'P-256' || typeof leafJwk.x !== 'string' || typeof leafJwk.y !== 'string') {
    throw new Error('x5chain_leaf_unsupported_key: leaf certificate must contain an EC P-256 public key');
  }

  return {
    leafPublicJwk: canonicalPublicP256Jwk({
      kty: 'EC',
      crv: 'P-256',
      x: leafJwk.x,
      y: leafJwk.y,
    }),
    leafSubject: leaf.subject,
    issuerSubject: leaf.issuer,
    trustedRootSubject: matchedRoot?.subject ?? roots[0].subject,
    chainLength: chain.length,
  };
}


export function canonicalizePath(targetPath: string): string {
  const resolved = resolve(targetPath);
  if (existsSync(resolved)) {
    return realpathSync(resolved);
  }
  const trailing: string[] = [];
  let cursor = resolved;
  while (!existsSync(cursor)) {
    const parent = dirname(cursor);
    if (parent === cursor) break;
    trailing.unshift(basename(cursor));
    cursor = parent;
  }
  const realBase = existsSync(cursor) ? realpathSync(cursor) : cursor;
  return trailing.length > 0 ? join(realBase, ...trailing) : realBase;
}

export function isPathInsideDir(targetPath: string, rootDir: string): boolean {
  const rel = relative(rootDir, targetPath);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

export function resolveSandboxedFilePath(
  rawPath: string,
  mode: 'read' | 'write',
  allowedRootRaw: string,
  baseDir: string,
): string {
  if (!rawPath || rawPath.includes('\0')) {
    throw new Error('invalid_file_path: path must be a non-empty string without null bytes');
  }
  const allowedRoot = canonicalizePath(allowedRootRaw);
  const forbiddenDirs = Array.from(
    new Set([
      canonicalizePath(defaultSendHomeDir()),
      canonicalizePath(join(homedir(), '.sorane-send')),
      canonicalizePath(baseDir),
    ]),
  );

  const resolvedTarget = resolve(rawPath);
  let realTarget: string;
  if (mode === 'read') {
    if (!existsSync(resolvedTarget)) {
      throw new Error(`file_not_found: ${rawPath}`);
    }
    realTarget = realpathSync(resolvedTarget);
  } else {
    // Reject writing directly through an existing symlink
    try {
      const st = lstatSync(resolvedTarget);
      if (st.isSymbolicLink()) {
        throw new Error('symlink_write_forbidden: refusing to write through a symbolic link');
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }
    realTarget = canonicalizePath(resolvedTarget);
  }

  if (!isPathInsideDir(realTarget, allowedRoot)) {
    throw new Error(`path_outside_allowed_root: "${rawPath}" resolves outside allowed root "${allowedRoot}"`);
  }
  for (const forbidden of forbiddenDirs) {
    if (isPathInsideDir(realTarget, forbidden)) {
      throw new Error(`path_in_forbidden_send_home: access inside soraneSend home directory is forbidden`);
    }
  }
  return realTarget;
}

