#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies cross-stack version alignment, changelog entries, and required release artifacts.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function extractSemverCore(version) {
  const m = String(version || '').trim().match(/^(\d+\.\d+\.\d+)/);
  return m ? m[1] : null;
}

export function checkReleaseReadiness(repoRoot = rootDir, options = {}) {
  const errors = [];
  const warnings = [];
  const versions = {};
  const releaseTag = typeof options.tag === 'string' && options.tag.trim() ? options.tag.trim() : null;

  const pkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
  const expectedVersion = String(pkg.version || '').trim();
  if (!extractSemverCore(expectedVersion)) {
    errors.push(`package.json has invalid SemVer version: "${expectedVersion}"`);
  }
  versions['package.json'] = expectedVersion;

  if (releaseTag) {
    versions['git tag'] = releaseTag;
    const tagNoV = releaseTag.replace(/^v/, '');
    const tagCore = extractSemverCore(tagNoV);
    const expectedCore = extractSemverCore(expectedVersion);
    if (!releaseTag.startsWith('v') || !tagCore) {
      errors.push(`Release tag (${releaseTag}) must follow vX.Y.Z[-prerelease] format`);
    } else if (tagCore !== expectedCore) {
      errors.push(`Release tag (${releaseTag}) core SemVer (${tagCore}) != package.json (${expectedVersion})`);
    } else if (!tagNoV.includes('-') && tagNoV !== expectedVersion) {
      errors.push(`Stable release tag (${releaseTag}) must exactly match package.json (${expectedVersion})`);
    }
  }

  // 1. Workspace Cargo.toml
  const cargoToml = readFileSync(join(repoRoot, 'Cargo.toml'), 'utf8');
  const workspaceVerMatch = cargoToml.match(/\[workspace\.package\][\s\S]*?^\s*version\s*=\s*"([^"]+)"/m);
  const rustWorkspaceVersion = workspaceVerMatch?.[1] ?? '';
  versions['Cargo.toml (workspace.package)'] = rustWorkspaceVersion;
  if (rustWorkspaceVersion !== expectedVersion) {
    errors.push(`Cargo.toml [workspace.package].version (${rustWorkspaceVersion}) != package.json (${expectedVersion})`);
  }

  // Internal crate path dependency versions
  const cratesDir = join(repoRoot, 'crates');
  if (existsSync(cratesDir)) {
    for (const entry of readdirSync(cratesDir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === 'vendor') continue;
      const crateTomlPath = join(cratesDir, entry.name, 'Cargo.toml');
      if (!existsSync(crateTomlPath)) continue;
      const content = readFileSync(crateTomlPath, 'utf8');
      for (const m of content.matchAll(/^(\s*send-[a-z-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"[^}]*path\s*=/gm)) {
        const depName = m[1].trim();
        const depVer = m[2].trim();
        if (depVer !== expectedVersion) {
          errors.push(`crates/${entry.name}/Cargo.toml internal dep ${depName} (${depVer}) != ${expectedVersion}`);
        }
      }
    }
  }

  // 2. MCP catalog & server.json
  const mcpCatalog = readFileSync(join(repoRoot, 'mcp/catalog.ts'), 'utf8');
  const serverInfoMatch = mcpCatalog.match(/SERVER_INFO\s*=\s*\{[^}]*version:\s*'([^']+)'/);
  const mcpCatalogVersion = serverInfoMatch?.[1] ?? '';
  versions['mcp/catalog.ts (SERVER_INFO)'] = mcpCatalogVersion;
  if (mcpCatalogVersion !== expectedVersion) {
    errors.push(`mcp/catalog.ts SERVER_INFO.version (${mcpCatalogVersion}) != ${expectedVersion}`);
  }

  const mcpServerJson = JSON.parse(readFileSync(join(repoRoot, 'mcp/server.json'), 'utf8'));
  const mcpPkgVersion = mcpServerJson.packages?.[0]?.version ?? '';
  versions['mcp/server.json'] = mcpServerJson.version;
  versions['mcp/server.json (packages[0])'] = mcpPkgVersion;
  if (mcpServerJson.version !== expectedVersion || mcpPkgVersion !== expectedVersion) {
    errors.push(`mcp/server.json versions (${mcpServerJson.version} / ${mcpPkgVersion}) != ${expectedVersion}`);
  }

  // 3. Android SDK versionName (allow prerelease suffix on same core SemVer)
  const androidGradlePath = join(repoRoot, 'sdk/android/app/build.gradle.kts');
  if (existsSync(androidGradlePath)) {
    const gradle = readFileSync(androidGradlePath, 'utf8');
    const androidMatch = gradle.match(/versionName\s*=\s*[^\n]*"(\d+\.\d+\.\d+[^"]*)"/);
    const androidVersion = androidMatch?.[1] ?? '';
    versions['sdk/android/app/build.gradle.kts'] = androidVersion;
    const androidCore = extractSemverCore(androidVersion);
    const expectedCore = extractSemverCore(expectedVersion);
    if (!androidCore || androidCore !== expectedCore) {
      errors.push(`Android default versionName (${androidVersion}) core SemVer != ${expectedCore}`);
    } else if (androidVersion !== expectedVersion) {
      warnings.push(`Android default versionName (${androidVersion}) carries a prerelease suffix relative to ${expectedVersion}`);
    }
  }

  // 4. iOS MARKETING_VERSION (informational check — Apple App Store uses independent 1.0 marketing track)
  const iosProjectPath = join(repoRoot, 'sdk/ios/SendApp/project.yml');
  if (existsSync(iosProjectPath)) {
    const yml = readFileSync(iosProjectPath, 'utf8');
    const iosMatch = yml.match(/MARKETING_VERSION:\s*"([^"]+)"/);
    if (iosMatch) {
      versions['sdk/ios/SendApp/project.yml (App Store track)'] = iosMatch[1];
    }
  }

  // 5. CHANGELOG.md presence and current version section
  const changelogPath = join(repoRoot, 'CHANGELOG.md');
  if (!existsSync(changelogPath)) {
    errors.push('Missing CHANGELOG.md at repository root');
  } else {
    const changelog = readFileSync(changelogPath, 'utf8');
    const core = extractSemverCore(expectedVersion);
    const hasVersionHeading = new RegExp(`^##\\s+\\[${core.replaceAll('.', '\\.')}\\]`, 'm').test(changelog);
    const hasUnreleasedHeading = /^##\s+\[Unreleased\]/m.test(changelog);
    if (releaseTag && !hasVersionHeading) {
      errors.push(`CHANGELOG.md must contain ## [${core}] for release tag ${releaseTag}`);
    } else if (!hasVersionHeading && !hasUnreleasedHeading) {
      errors.push(`CHANGELOG.md must contain ## [Unreleased] or ## [${core}]`);
    }
  }

  // 6. Required release & operational artifacts
  const requiredArtifacts = [
    'docs/security/cbom.cdx.json',
    'docs/operations/production-readiness.md',
    'docs/operations/production-readiness-ja.md',
    'metrics/history.json',
    'scripts/ops-readiness-drill.mjs',
  ];
  for (const rel of requiredArtifacts) {
    if (!existsSync(join(repoRoot, rel))) {
      errors.push(`Missing required release/operations artifact: ${rel}`);
    }
  }

  // 7. Warn if preparing a non-preview release tag without a pinned PQC public key
  if (releaseTag && !/^v\d+\.\d+\.\d+-preview\.\d+$/.test(releaseTag)) {
    const pqcPubPath = join(repoRoot, 'docs/security/release-pqc-public.jwk.json');
    if (!existsSync(pqcPubPath)) {
      warnings.push(
        `Non-preview tag ${releaseTag} requires docs/security/release-pqc-public.jwk.json and GitHub Secret RELEASE_PQC_SIGNING_KEY_JWK for sign-release-checksums.sh`,
      );
    }
  }

  return {
    ok: errors.length === 0,
    expectedVersion,
    releaseTag,
    versions,
    warnings,
    errors,
  };
}

if (resolve(process.argv[1] || '') === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const jsonOutput = argv.includes('--json');
  const tagIdx = argv.indexOf('--tag');
  const tag = tagIdx >= 0 && argv[tagIdx + 1] ? argv[tagIdx + 1] : null;
  const result = checkReleaseReadiness(rootDir, { tag });
  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Release readiness check (target version: ${result.expectedVersion}${tag ? `, tag: ${tag}` : ''})`);
    for (const [label, ver] of Object.entries(result.versions)) {
      console.log(`  - ${label}: ${ver}`);
    }
    for (const w of result.warnings) {
      console.log(`  [WARN] ${w}`);
    }
    for (const e of result.errors) {
      console.error(`  [ERROR] ${e}`);
    }
    if (result.ok) {
      console.log('OK: cross-stack version alignment and release readiness artifacts verified.');
    }
  }
  if (!result.ok) process.exit(1);
}
