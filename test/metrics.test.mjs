// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  classifySourceFile,
  evaluateCoverageThresholds,
  inlineRustTestLines,
  parseArgs,
  parseGoCoverProfile,
  parseGoModDirectDeps,
  parseJacocoXml,
  parseLcov,
  parseRustLlvmCov,
  parseSwiftLlvmCov,
  renderCodeSizeSvg,
  renderCoverageSvg,
  renderDependencyInventoryMarkdown,
  renderStepSummaryMarkdown,
  upsertHistory,
} from '../scripts/metrics.mjs';

const publishScript = fileURLToPath(new URL('../scripts/publish-metrics.sh', import.meta.url));
const metricsFiles = ['history.json', 'code-size.svg', 'coverage.svg', 'dependency-inventory.md'];

test('classifySourceFile includes first-party stacks and excludes vendored/generated code', () => {
  assert.deepEqual(classifySourceFile('crates/send-crypto/src/cose.rs'), {
    language: 'rust',
    isTest: false,
  });
  assert.deepEqual(classifySourceFile('protocol/social-graph.ts'), {
    language: 'typescript',
    isTest: false,
  });
  assert.deepEqual(classifySourceFile('test/social-graph.test.mjs'), {
    language: 'javascript',
    isTest: true,
  });
  assert.deepEqual(classifySourceFile('interop/go/send/xwing.go'), {
    language: 'go',
    isTest: false,
  });
  assert.deepEqual(classifySourceFile('interop/go/send/protocol_test.go'), {
    language: 'go',
    isTest: true,
  });
  assert.deepEqual(classifySourceFile('sdk/android/send-core/src/main/kotlin/dev/sorane/send/Models.kt'), {
    language: 'kotlin',
    isTest: false,
  });
  assert.deepEqual(classifySourceFile('sdk/android/send-core/src/test/kotlin/dev/sorane/send/SendClientTest.kt'), {
    language: 'kotlin',
    isTest: true,
  });
  assert.deepEqual(classifySourceFile('sdk/ios/SendKit/Sources/SendKit/Models.swift'), {
    language: 'swift',
    isTest: false,
  });
  assert.deepEqual(classifySourceFile('sdk/ios/SendKit/Tests/SendKitTests/SendClientTests.swift'), {
    language: 'swift',
    isTest: true,
  });
  assert.deepEqual(classifySourceFile('docs/formal/delivery/DeliverySpec/SocialGraph.lean'), {
    language: 'lean',
    isTest: false,
  });

  // Excluded vendored and generated files
  assert.equal(classifySourceFile('crates/vendor/passauf/src/lib.rs'), null);
  assert.equal(classifySourceFile('protocol/vendor/xwing.mjs'), null);
  assert.equal(classifySourceFile('sdk/android/send-core/src/main/kotlin/uniffi/send_crypto_ffi/send_crypto_ffi.kt'), null);
  assert.equal(classifySourceFile('sdk/ios/SendKit/Sources/SendKit/Generated/send_crypto_ffi.swift'), null);
  assert.equal(classifySourceFile('sdk/ios/SendKit/Package.swift'), null);
  assert.equal(classifySourceFile('examples/quickstart.mjs'), null);
});

test('inlineRustTestLines separates #[cfg(test)] blocks while ignoring external mod declarations', () => {
  const sample = [
    'pub fn add(a: i32, b: i32) -> i32 {',
    '    a + b',
    '}',
    '',
    '#[cfg(test)]',
    'mod external_tests;',
    '',
    '#[cfg(test)]',
    'mod tests {',
    '    use super::*;',
    '    #[test]',
    '    fn works() {',
    '        assert_eq!(add(1, 2), 3);',
    '    }',
    '}',
    '',
  ].join('\n');

  assert.equal(inlineRustTestLines(sample), 7);
});

test('coverage parsers accurately parse cargo llvm-cov JSON, Node LCOV, and Go coverprofile', () => {
  const rustCov = parseRustLlvmCov(
    JSON.stringify({
      data: [
        {
          totals: {
            lines: { covered: 15695, count: 20513, percent: 76.512455516 },
            regions: { covered: 16341, count: 21995, percent: 74.294157763 },
            functions: { covered: 1237, count: 2175, percent: 56.873563218 },
          },
        },
      ],
    }),
  );
  assert.equal(rustCov.lines.covered, 15695);
  assert.equal(rustCov.regions.count, 21995);
  assert.equal(rustCov.functions.covered, 1237);

  const lcov = [
    'TN:',
    'SF:protocol/sample.js',
    'FNF:4',
    'FNH:3',
    'LF:10',
    'LH:8',
    'BRF:6',
    'BRH:4',
    'end_of_record',
    'TN:',
    'SF:test/ignored.test.mjs',
    'LF:100',
    'LH:100',
    'end_of_record',
    'TN:',
    'SF:protocol/vendor/xwing.mjs',
    'LF:50',
    'LH:50',
    'end_of_record',
    'TN:',
    'SF:dist/app/protocol/sample.js',
    'LF:40',
    'LH:1',
    'end_of_record',
  ].join('\n');
  const tsCov = parseLcov(lcov);
  assert.equal(tsCov.files, 1);
  assert.equal(tsCov.lines.covered, 8);
  assert.equal(tsCov.lines.count, 10);
  assert.equal(tsCov.lines.percent, 80);
  assert.equal(tsCov.branches.covered, 4);
  assert.equal(tsCov.functions.covered, 3);

  const goProfile = [
    'mode: atomic',
    'github.com/sorane-dev/send/interop/go/send/cbor.go:10.1,15.2 4 1',
    'github.com/sorane-dev/send/interop/go/send/cbor.go:16.1,20.2 2 0',
    // Duplicate block from another package run: higher hit count wins
    'github.com/sorane-dev/send/interop/go/send/cbor.go:16.1,20.2 2 3',
    'github.com/sorane-dev/send/interop/go/send/cose.go:1.1,5.2 4 0',
  ].join('\n');
  const goCov = parseGoCoverProfile(goProfile);
  assert.equal(goCov.statements.covered, 6);
  assert.equal(goCov.statements.count, 10);
  assert.equal(goCov.statements.percent, 60);
});

test('parseGoModDirectDeps extracts only direct Go dependencies', () => {
  const goMod = [
    'module github.com/sorane-dev/send/interop/go',
    '',
    'go 1.24.0',
    '',
    'require (',
    '\tgithub.com/fxamacker/cbor/v2 v2.10.0',
    '\tgithub.com/x448/float16 v0.8.4 // indirect',
    ')',
  ].join('\n');
  assert.deepEqual(parseGoModDirectDeps(goMod), ['github.com/fxamacker/cbor/v2']);
});

test('SVG renderers, history upsert, and markdown reports handle single and multi-day snapshots', () => {
  const snap1 = {
    date: '2026-12-02',
    commit: 'abc1234',
    code: {
      implementationLines: 75000,
      testLines: 24000,
      implementationFiles: 150,
      testFiles: 35,
      byLanguage: {
        rust: { implementationLines: 23000, testLines: 8000 },
        typescript: { implementationLines: 25000, testLines: 0 },
        javascript: { implementationLines: 5000, testLines: 11000 },
        go: { implementationLines: 8000, testLines: 3000 },
        kotlin: { implementationLines: 5200, testLines: 1000 },
        swift: { implementationLines: 5600, testLines: 1000 },
        lean: { implementationLines: 3200, testLines: 0 },
      },
    },
    dependencies: {
      npm: { runtime: 2, dev: 2 },
      rust: { runtime: 25, build: 0, dev: 2 },
      go: { runtime: 1 },
      sourceLines: { npmRuntime: 10000, rustRuntime: 200000, total: 210000 },
      sourcePackages: { npmRuntime: 12, rustRuntime: 110 },
      names: {
        npmRuntime: ['firebase-admin', 'firebase-functions'],
        npmDev: ['typescript', 'wrangler'],
        rustRuntime: ['axum', 'tokio'],
        rustBuild: [],
        rustDev: ['tower'],
        goRuntime: ['github.com/fxamacker/cbor/v2'],
      },
    },
    coverage: {
      rust: {
        lines: { covered: 15695, count: 20513, percent: 76.51 },
        regions: { covered: 16341, count: 21995, percent: 74.29 },
        functions: { covered: 1237, count: 2175, percent: 56.87 },
      },
      typescript: {
        lines: { covered: 17988, count: 21961, percent: 81.91 },
        branches: { covered: 3773, count: 5465, percent: 69.04 },
        functions: { covered: 1017, count: 1279, percent: 79.52 },
      },
      go: {
        statements: { covered: 2240, count: 3657, percent: 61.25 },
      },
    },
  };
  const snap2 = {
    ...snap1,
    date: '2026-12-03',
    commit: 'def5678',
  };

  const single = upsertHistory([], snap1);
  assert.equal(single.length, 1);
  const singleSizeSvg = renderCodeSizeSvg(single);
  const singleCovSvg = renderCoverageSvg(single);
  assert.match(singleSizeSvg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(singleSizeSvg, /Codebase growth/);
  assert.match(singleSizeSvg, /99,000 lines/);
  // Verify bars stay within the plot area (top=91)
  for (const m of singleSizeSvg.matchAll(/<rect x="380\.0" y="([^"]+)"/g)) {
    assert.ok(Number(m[1]) >= 91, `bar y=${m[1]} overflowed top plot bound`);
  }
  assert.match(singleCovSvg, /Test coverage/);
  assert.match(singleCovSvg, /Rust lines \(76\.5%\)/);
  assert.match(singleCovSvg, /TS \/ JS lines \(81\.9%\)/);
  assert.match(singleCovSvg, /Go statements \(61\.3%\)/);

  const multi = upsertHistory(single, snap2);
  assert.equal(multi.length, 2);
  assert.equal(upsertHistory(multi, { ...snap2, commit: '9999999' }).length, 2);
  const multiSizeSvg = renderCodeSizeSvg(multi);
  const multiCovSvg = renderCoverageSvg(multi);
  assert.match(multiSizeSvg, /2026-12-02/);
  assert.match(multiSizeSvg, /2026-12-03/);
  assert.match(multiCovSvg, /stroke-width="2\.5"/);

  const depMd = renderDependencyInventoryMarkdown(snap2);
  assert.match(depMd, /Direct dependency inventory/);
  assert.match(depMd, /`github\.com\/fxamacker\/cbor\/v2`/);

  const summaryMd = renderStepSummaryMarkdown(snap2);
  assert.match(summaryMd, /Rust line coverage \| 76\.51%/);
  assert.match(summaryMd, /TS \/ JS line coverage \| 81\.91%/);
  assert.match(summaryMd, /Go statement coverage \| 61\.25%/);
});

function publishFixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'send-metrics-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const remote = join(root, 'remote.git');
  const seed = join(root, 'seed');
  const worker = join(root, 'worker');
  const other = join(root, 'other');

  function git(cwd, ...args) {
    const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  }

  git(root, 'init', '--bare', '--initial-branch=main', remote);
  git(root, 'clone', remote, seed);
  git(seed, 'config', 'user.name', 'Test');
  git(seed, 'config', 'user.email', 'test@example.invalid');
  mkdirSync(join(seed, 'metrics'));
  for (const file of metricsFiles) writeFileSync(join(seed, 'metrics', file), 'initial\n');
  git(seed, 'add', '.');
  git(seed, 'commit', '-m', 'Measured source');
  git(seed, 'push', 'origin', 'main');
  const source = git(seed, 'rev-parse', 'HEAD');

  git(root, 'clone', remote, worker);
  git(root, 'clone', remote, other);
  git(other, 'config', 'user.name', 'Test');
  git(other, 'config', 'user.email', 'test@example.invalid');
  writeFileSync(join(worker, 'metrics', 'history.json'), 'updated\n');

  function advance() {
    writeFileSync(join(other, 'feature.txt'), 'new feature\n');
    git(other, 'add', '.');
    git(other, 'commit', '-m', 'New feature');
    git(other, 'push', 'origin', 'main');
    return git(other, 'rev-parse', 'HEAD');
  }

  function publish() {
    return spawnSync('bash', [publishScript], {
      cwd: worker,
      env: { ...process.env, GITHUB_SHA: source },
      encoding: 'utf8',
    });
  }

  return { remote, worker, other, source, git, advance, publish };
}

test('publish-metrics.sh publishes current-source metrics as a fast-forward', (t) => {
  const f = publishFixture(t);
  const result = f.publish();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(f.git(f.remote, 'show', 'main:metrics/history.json'), 'updated');
  assert.equal(f.git(f.remote, 'rev-parse', 'main^'), f.source);
});

test('publish-metrics.sh skips old measurements when main has advanced', (t) => {
  const f = publishFixture(t);
  const latest = f.advance();
  assert.equal(f.publish().status, 0);
  assert.equal(f.git(f.remote, 'rev-parse', 'main'), latest);
  assert.equal(f.git(f.worker, 'rev-parse', 'HEAD'), f.source);
  assert.equal(f.git(f.remote, 'show', 'main:metrics/history.json'), 'initial');
});

test('publish-metrics.sh preserves concurrent merges racing the push', (t) => {
  const f = publishFixture(t);
  writeFileSync(
    join(f.worker, '.git', 'hooks', 'pre-push'),
    `#!/usr/bin/env bash\nset -e\nprintf 'feature\\n' > '${f.other}/feature.txt'\ngit -C '${f.other}' add feature.txt\ngit -C '${f.other}' commit -m 'Concurrent merge'\ngit -C '${f.other}' push origin main\n`,
    { mode: 0o755 },
  );
  const result = f.publish();
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /advanced during publication/);
  assert.equal(f.git(f.remote, 'show', 'main:feature.txt'), 'feature');
  assert.equal(f.git(f.remote, 'show', 'main:metrics/history.json'), 'initial');
});

test('publish-metrics.sh fails when push is rejected while main is unchanged', (t) => {
  const f = publishFixture(t);
  writeFileSync(join(f.remote, 'hooks', 'pre-receive'), '#!/bin/sh\nexit 1\n', {
    mode: 0o755,
  });
  const result = f.publish();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /failed while main was unchanged/);
  assert.equal(f.git(f.remote, 'rev-parse', 'main'), f.source);
});

test('parseLcov excludes duplicate dist/app/protocol copies while retaining dist/app/app.js', () => {
  const lcov = [
    'TN:',
    'SF:dist/app/app.js',
    'LF:20',
    'LH:15',
    'BRF:10',
    'BRH:7',
    'FNF:4',
    'FNH:3',
    'end_of_record',
    'TN:',
    'SF:dist/app/protocol/delivery-client.js',
    'LF:1000',
    'LH:50',
    'end_of_record',
  ].join('\n');
  const parsed = parseLcov(lcov);
  assert.equal(parsed.files, 1);
  assert.equal(parsed.lines.covered, 15);
  assert.equal(parsed.lines.count, 20);
  assert.equal(parsed.lines.percent, 75);
});

test('parseSwiftLlvmCov and parseJacocoXml parse mobile SDK coverage and filter generated Swift files', () => {
  const swiftJson = JSON.stringify({
    data: [
      {
        files: [
          {
            filename: '/repo/sdk/ios/SendKit/Sources/SendKit/SendClient.swift',
            summary: { lines: { covered: 80, count: 100 }, functions: { covered: 8, count: 10 } },
          },
          {
            filename: '/repo/sdk/ios/SendKit/Sources/SendKit/Generated/send_crypto_ffi.swift',
            summary: { lines: { covered: 10, count: 500 }, functions: { covered: 1, count: 50 } },
          },
          {
            filename: '/repo/sdk/ios/SendKit/Tests/SendKitTests/SendClientTests.swift',
            summary: { lines: { covered: 50, count: 50 }, functions: { covered: 5, count: 5 } },
          },
        ],
      },
    ],
  });
  const swift = parseSwiftLlvmCov(swiftJson);
  assert.equal(swift.files, 1);
  assert.equal(swift.lines.covered, 80);
  assert.equal(swift.lines.count, 100);
  assert.equal(swift.lines.percent, 80);

  const jacocoXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<report name="send-core">',
    '  <package name="dev/sorane/send">',
    '    <counter type="LINE" missed="5" covered="15"/>',
    '  </package>',
    '  <counter type="INSTRUCTION" missed="40" covered="160"/>',
    '  <counter type="BRANCH" missed="6" covered="14"/>',
    '  <counter type="LINE" missed="25" covered="75"/>',
    '  <counter type="METHOD" missed="2" covered="8"/>',
    '</report>',
  ].join('\n');
  const kotlin = parseJacocoXml(jacocoXml);
  assert.equal(kotlin.lines.covered, 75);
  assert.equal(kotlin.lines.count, 100);
  assert.equal(kotlin.branches.percent, 70);
  assert.equal(kotlin.functions.percent, 80);
});

test('evaluateCoverageThresholds and parseArgs enforce multi-stack minimum thresholds', () => {
  const opts = parseArgs([
    '--min-rust-lines', '75',
    '--min-ts-lines', '82',
    '--min-ts-branches', '70',
    '--min-go-statements', '65',
  ]);
  assert.deepEqual(opts.thresholds, {
    minRustLines: 75,
    minTsLines: 82,
    minTsBranches: 70,
    minGoStatements: 65,
  });

  const passing = evaluateCoverageThresholds(
    {
      rust: { lines: { percent: 81.2 } },
      typescript: { lines: { percent: 86.5 }, branches: { percent: 74.1 } },
      go: { statements: { percent: 72.0 } },
    },
    opts.thresholds,
  );
  assert.equal(passing.ok, true);
  assert.deepEqual(passing.failures, []);

  const failing = evaluateCoverageThresholds(
    {
      rust: { lines: { percent: 73.57 } },
      typescript: { lines: { percent: 84.0 }, branches: { percent: 68.5 } },
    },
    opts.thresholds,
  );
  assert.equal(failing.ok, false);
  assert.equal(failing.failures.length, 3);
  assert.match(failing.failures[0], /rust\.lines: 73\.57% < required 75\.00%/);
  assert.match(failing.failures[1], /typescript\.branches: 68\.50% < required 70\.00%/);
  assert.match(failing.failures[2], /go\.statements: unavailable/);
});

