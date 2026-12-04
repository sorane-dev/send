#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Project code scale, multi-stack test coverage, and dependency metrics generator
// modeled after https://github.com/masanork/mikaki.

import { execFileSync } from 'node:child_process';
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const REPO_ROOT = resolve(__dirname, '..');

const INCLUDED_ROOTS = [
  'crates/',
  'protocol/',
  'worker/',
  'mcp/',
  'deploy/',
  'site/',
  'scripts/',
  'test/',
  'interop/go/',
  'sdk/android/',
  'sdk/ios/',
  'docs/formal/delivery/',
];

const EXCLUDED_PATTERNS = [
  /^crates\/vendor\//,
  /^protocol\/vendor\//,
  /(^|\/)uniffi\/send_crypto_ffi\//,
  /(^|\/)Generated\/send_crypto_ffi/,
  /(^|\/)Package\.swift$/,
  /(^|\/)(?:dist|target|node_modules|bom-out|artifacts)\//,
];

const CODE_EXTENSIONS = new Map([
  ['.rs', 'rust'],
  ['.ts', 'typescript'],
  ['.mts', 'typescript'],
  ['.js', 'javascript'],
  ['.mjs', 'javascript'],
  ['.cjs', 'javascript'],
  ['.go', 'go'],
  ['.kt', 'kotlin'],
  ['.swift', 'swift'],
  ['.lean', 'lean'],
]);

function run(cmd, args, cwd = REPO_ROOT) {
  return execFileSync(cmd, args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
}

export function countLines(text) {
  if (!text) return 0;
  const count = text.split('\n').length;
  return text.endsWith('\n') ? count - 1 : count;
}

export function isTestFile(relPath) {
  const p = relPath.replaceAll('\\', '/');
  return (
    /(^|\/)(?:test|tests|Tests)\//.test(p) ||
    /(?:^|\/)(?:tests?|test)\.rs$/.test(p) ||
    /_test\.go$/.test(p) ||
    /\.(?:test|spec)\.(?:[cm]?[jt]sx?)$/.test(p) ||
    /(?:Test|Tests)\.(?:kt|swift)$/.test(p)
  );
}

export function classifySourceFile(relPath) {
  const p = relPath.replaceAll('\\', '/');
  if (!INCLUDED_ROOTS.some((prefix) => p.startsWith(prefix))) return null;
  if (EXCLUDED_PATTERNS.some((re) => re.test(p))) return null;
  const ext = extname(p).toLowerCase();
  const language = CODE_EXTENSIONS.get(ext);
  if (!language) return null;
  return {
    language,
    isTest: isTestFile(p),
  };
}

// Count inline Rust #[cfg(test)] modules separately using a brace-counting heuristic.
export function inlineRustTestLines(text) {
  const source = text.split('\n');
  let count = 0;
  let pending = false;
  let depth = 0;
  let inside = false;
  let awaitingBrace = false;

  for (const line of source) {
    const t = line.trim();
    if (!inside) {
      if (awaitingBrace) {
        count++;
        for (const ch of line) {
          if (ch === '{') depth++;
          else if (ch === '}') depth--;
        }
        if (depth > 0) {
          awaitingBrace = false;
          inside = true;
        } else if (t.endsWith(';')) {
          awaitingBrace = false;
        }
        continue;
      }
      if (/^#\[cfg\(test\)\]/.test(t)) {
        pending = true;
        continue;
      }
      if (!pending) continue;
      if (!t || t.startsWith('//') || t.startsWith('#[')) continue;
      if (/^(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+/.test(t)) {
        pending = false;
        if (t.endsWith(';') && !t.includes('{')) {
          continue;
        }
        count++;
        for (const ch of line) {
          if (ch === '{') depth++;
          else if (ch === '}') depth--;
        }
        if (depth > 0) {
          inside = true;
        } else if (!t.includes('{')) {
          awaitingBrace = true;
        }
      } else {
        pending = false;
      }
    } else {
      count++;
      for (const ch of line) {
        if (ch === '{') depth++;
        else if (ch === '}') depth--;
      }
      if (depth <= 0) {
        inside = false;
        depth = 0;
      }
    }
  }
  return count;
}

function trackedFiles(rootDir = REPO_ROOT) {
  return run('git', ['ls-files', '-co', '--exclude-standard'], rootDir)
    .split('\n')
    .filter(Boolean);
}

export function collectCodeSize(rootDir = REPO_ROOT, fileList = null) {
  const files = fileList ?? trackedFiles(rootDir);
  const result = {
    implementationLines: 0,
    testLines: 0,
    implementationFiles: 0,
    testFiles: 0,
    byLanguage: {},
  };

  for (const relPath of files) {
    const info = classifySourceFile(relPath);
    if (!info) continue;
    let text;
    try {
      text = readFileSync(join(rootDir, relPath), 'utf8');
    } catch {
      continue;
    }

    let lineCount = countLines(text);
    const { language, isTest } = info;
    result.byLanguage[language] ??= { implementationLines: 0, testLines: 0 };

    if (language === 'rust' && !isTest) {
      const inline = Math.min(lineCount, inlineRustTestLines(text));
      result.testLines += inline;
      result.byLanguage[language].testLines += inline;
      lineCount -= inline;
    }

    if (isTest) {
      result.testLines += lineCount;
      result.testFiles++;
      result.byLanguage[language].testLines += lineCount;
    } else {
      result.implementationLines += lineCount;
      result.implementationFiles++;
      result.byLanguage[language].implementationLines += lineCount;
    }
  }

  // Sort language keys deterministically
  const sortedByLang = {};
  for (const key of Object.keys(result.byLanguage).sort()) {
    sortedByLang[key] = result.byLanguage[key];
  }
  result.byLanguage = sortedByLang;
  return result;
}

function countDirSourceLines(dir, extensions, skipNestedModules = false) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return 0;
  }
  let total = 0;
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (skipNestedModules && entry.name === 'node_modules') continue;
      total += countDirSourceLines(join(dir, entry.name), extensions, skipNestedModules);
    } else if (entry.isFile() && extensions.has(extname(entry.name).toLowerCase())) {
      try {
        const text = readFileSync(join(dir, entry.name), 'utf8');
        total += extensions.has('.rs')
          ? Math.max(0, countLines(text) - inlineRustTestLines(text))
          : countLines(text);
      } catch {
        // ignore unreadable package file
      }
    }
  }
  return total;
}

export function parseGoModDirectDeps(goModText) {
  const deps = new Set();
  let inBlock = false;
  for (const rawLine of goModText.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) continue;
    if (line.startsWith('require (')) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ')') {
      inBlock = false;
      continue;
    }
    const isIndirect = /\/\/\s*indirect\b/.test(line);
    if (isIndirect) continue;
    if (inBlock) {
      const m = line.match(/^(\S+)\s+v\S+/);
      if (m) deps.add(m[1]);
    } else {
      const m = line.match(/^require\s+(\S+)\s+v\S+/);
      if (m) deps.add(m[1]);
    }
  }
  return [...deps].sort();
}

export function collectDependencies(rootDir = REPO_ROOT) {
  const pkgJson = JSON.parse(readFileSync(join(rootDir, 'package.json'), 'utf8'));
  const lockJson = JSON.parse(readFileSync(join(rootDir, 'package-lock.json'), 'utf8'));
  const npmRuntimeNames = Object.keys(pkgJson.dependencies ?? {}).sort();
  const npmDevNames = Object.keys(pkgJson.devDependencies ?? {}).sort();

  let npmRuntimeLines = 0;
  let npmRuntimePackages = 0;
  for (const [pkgPath, info] of Object.entries(lockJson.packages ?? {})) {
    if (!pkgPath.startsWith('node_modules/') || info.dev === true) continue;
    const count = countDirSourceLines(join(rootDir, pkgPath), new Set(['.js', '.mjs', '.cjs']), true);
    if (count > 0) {
      npmRuntimeLines += count;
      npmRuntimePackages++;
    }
  }

  const rust = { runtime: new Set(), build: new Set(), dev: new Set() };
  let rustRuntimeLines = 0;
  let rustRuntimePackages = 0;

  try {
    const metadata = JSON.parse(
      run(
        'cargo',
        ['metadata', '--format-version', '1', '--filter-platform', 'x86_64-unknown-linux-gnu'],
        rootDir,
      ),
    );
    const workspaceMembers = new Set(metadata.workspace_members ?? []);
    const workspacePackages = (metadata.packages ?? []).filter((p) => workspaceMembers.has(p.id));
    const workspaceNames = new Set(workspacePackages.map((p) => p.name));

    for (const pkg of workspacePackages) {
      for (const dep of pkg.dependencies ?? []) {
        if (workspaceNames.has(dep.name)) continue;
        // Include both registry crates and vendored path crates (e.g. passauf)
        if (!dep.source && !dep.path) continue;
        const kind = dep.kind ?? 'runtime';
        if (kind === 'dev') rust.dev.add(dep.name);
        else if (kind === 'build') rust.build.add(dep.name);
        else rust.runtime.add(dep.name);
      }
    }

    const packagesById = new Map((metadata.packages ?? []).map((p) => [p.id, p]));
    const nodesById = new Map((metadata.resolve?.nodes ?? []).map((n) => [n.id, n]));
    const visited = new Set();
    const pending = [...workspaceMembers];
    while (pending.length) {
      const id = pending.pop();
      if (visited.has(id)) continue;
      visited.add(id);
      for (const dep of nodesById.get(id)?.deps ?? []) {
        if (dep.dep_kinds.some((k) => k.kind == null || k.kind === 'normal')) {
          pending.push(dep.pkg);
        }
      }
    }
    for (const id of visited) {
      const pkg = packagesById.get(id);
      if (!pkg || workspaceNames.has(pkg.name)) continue;
      const srcDir = join(dirname(pkg.manifest_path), 'src');
      const count = countDirSourceLines(srcDir, new Set(['.rs']));
      if (count > 0) {
        rustRuntimeLines += count;
        rustRuntimePackages++;
      }
    }
  } catch {
    // cargo metadata unavailable in environment
  }

  let goDirectNames = [];
  const goModPath = join(rootDir, 'interop/go/go.mod');
  if (existsSync(goModPath)) {
    goDirectNames = parseGoModDirectDeps(readFileSync(goModPath, 'utf8'));
  }

  return {
    npm: { runtime: npmRuntimeNames.length, dev: npmDevNames.length },
    rust: { runtime: rust.runtime.size, build: rust.build.size, dev: rust.dev.size },
    go: { runtime: goDirectNames.length },
    sourceLines: {
      npmRuntime: npmRuntimeLines,
      rustRuntime: rustRuntimeLines,
      total: npmRuntimeLines + rustRuntimeLines,
    },
    sourcePackages: {
      npmRuntime: npmRuntimePackages,
      rustRuntime: rustRuntimePackages,
    },
    names: {
      npmRuntime: npmRuntimeNames,
      npmDev: npmDevNames,
      rustRuntime: [...rust.runtime].sort(),
      rustBuild: [...rust.build].sort(),
      rustDev: [...rust.dev].sort(),
      goRuntime: goDirectNames,
    },
  };
}

function makeRatio(covered, count) {
  return {
    covered,
    count,
    percent: count > 0 ? (covered / count) * 100 : 0,
  };
}

export function parseRustLlvmCov(jsonText) {
  const doc = JSON.parse(jsonText);
  const totals = doc?.data?.[0]?.totals;
  if (!totals?.lines) return null;
  return {
    lines: {
      covered: totals.lines.covered,
      count: totals.lines.count,
      percent: totals.lines.percent,
    },
    regions: {
      covered: totals.regions.covered,
      count: totals.regions.count,
      percent: totals.regions.percent,
    },
    functions: {
      covered: totals.functions.covered,
      count: totals.functions.count,
      percent: totals.functions.percent,
    },
  };
}

export function parseLcov(lcovText, rootDir = REPO_ROOT) {
  let linesFound = 0;
  let linesHit = 0;
  let branchesFound = 0;
  let branchesHit = 0;
  let funcsFound = 0;
  let funcsHit = 0;
  let filesCount = 0;

  let currentFile = null;
  let recLF = null;
  let recLH = null;
  let recBRF = null;
  let recBRH = null;
  let recFNF = null;
  let recFNH = null;
  let daFound = 0;
  let daHit = 0;
  let brdaFound = 0;
  let brdaHit = 0;
  let fndaFound = 0;
  let fndaHit = 0;

  function flushRecord() {
    if (!currentFile) return;
    let rel = currentFile.replaceAll('\\', '/');
    const normalizedRoot = rootDir.replaceAll('\\', '/').replace(/\/$/, '') + '/';
    if (rel.startsWith(normalizedRoot)) {
      rel = rel.slice(normalizedRoot.length);
    }
    const excluded =
      rel.startsWith('test/') ||
      rel.startsWith('protocol/vendor/') ||
      rel.startsWith('dist/app/protocol/') ||
      rel.includes('/node_modules/');
    if (!excluded) {
      filesCount++;
      linesFound += recLF ?? daFound;
      linesHit += recLH ?? daHit;
      branchesFound += recBRF ?? brdaFound;
      branchesHit += recBRH ?? brdaHit;
      funcsFound += recFNF ?? fndaFound;
      funcsHit += recFNH ?? fndaHit;
    }
    currentFile = null;
    recLF = recLH = recBRF = recBRH = recFNF = recFNH = null;
    daFound = daHit = brdaFound = brdaHit = fndaFound = fndaHit = 0;
  }

  for (const rawLine of lcovText.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('SF:')) {
      flushRecord();
      currentFile = line.slice(3).trim();
    } else if (line === 'end_of_record') {
      flushRecord();
    } else if (line.startsWith('LF:')) {
      recLF = Number(line.slice(3));
    } else if (line.startsWith('LH:')) {
      recLH = Number(line.slice(3));
    } else if (line.startsWith('BRF:')) {
      recBRF = Number(line.slice(4));
    } else if (line.startsWith('BRH:')) {
      recBRH = Number(line.slice(4));
    } else if (line.startsWith('FNF:')) {
      recFNF = Number(line.slice(4));
    } else if (line.startsWith('FNH:')) {
      recFNH = Number(line.slice(4));
    } else if (line.startsWith('DA:')) {
      const parts = line.slice(3).split(',');
      if (parts.length >= 2) {
        daFound++;
        if (Number(parts[1]) > 0) daHit++;
      }
    } else if (line.startsWith('BRDA:')) {
      const parts = line.slice(5).split(',');
      if (parts.length >= 4 && parts[3] !== '-') {
        brdaFound++;
        if (Number(parts[3]) > 0) brdaHit++;
      }
    } else if (line.startsWith('FNDA:')) {
      const parts = line.slice(5).split(',');
      if (parts.length >= 2) {
        fndaFound++;
        if (Number(parts[0]) > 0) fndaHit++;
      }
    }
  }
  flushRecord();

  if (filesCount === 0 || linesFound === 0) return null;
  return {
    files: filesCount,
    lines: makeRatio(linesHit, linesFound),
    branches: makeRatio(branchesHit, branchesFound),
    functions: makeRatio(funcsHit, funcsFound),
  };
}

export function parseGoCoverProfile(profileText) {
  const blocks = new Map();
  for (const rawLine of profileText.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('mode:')) continue;
    const m = line.match(/^(.+:\d+\.\d+,\d+\.\d+)\s+(\d+)\s+(\d+)$/);
    if (!m) continue;
    const [, loc, stmtStr, countStr] = m;
    const numStmt = Number(stmtStr);
    const hitCount = Number(countStr);
    const prev = blocks.get(loc);
    if (prev) {
      prev.hitCount = Math.max(prev.hitCount, hitCount);
    } else {
      blocks.set(loc, { numStmt, hitCount });
    }
  }
  let total = 0;
  let covered = 0;
  for (const b of blocks.values()) {
    total += b.numStmt;
    if (b.hitCount > 0) covered += b.numStmt;
  }
  if (total === 0) return null;
  return {
    statements: makeRatio(covered, total),
  };
}

export function parseSwiftLlvmCov(jsonText) {
  const doc = JSON.parse(jsonText);
  const entry = doc?.data?.[0];
  if (!entry) return null;
  if (Array.isArray(entry.files) && entry.files.length > 0) {
    let linesCovered = 0;
    let linesCount = 0;
    let funcsCovered = 0;
    let funcsCount = 0;
    let filesCount = 0;
    for (const file of entry.files) {
      const name = String(file?.filename ?? '').replaceAll('\\', '/');
      if (
        name.includes('/.build/') ||
        name.includes('/Tests/') ||
        name.includes('/Generated/') ||
        name.endsWith('send_crypto_ffi.swift')
      ) {
        continue;
      }
      const s = file?.summary;
      if (!s?.lines) continue;
      filesCount++;
      linesCovered += Number(s.lines.covered ?? 0);
      linesCount += Number(s.lines.count ?? 0);
      funcsCovered += Number(s.functions?.covered ?? 0);
      funcsCount += Number(s.functions?.count ?? 0);
    }
    if (filesCount > 0 && linesCount > 0) {
      return {
        files: filesCount,
        lines: makeRatio(linesCovered, linesCount),
        functions: makeRatio(funcsCovered, funcsCount),
      };
    }
  }
  const totals = entry.totals;
  if (!totals?.lines) return null;
  return {
    lines: makeRatio(Number(totals.lines.covered ?? 0), Number(totals.lines.count ?? 0)),
    functions: makeRatio(Number(totals.functions?.covered ?? 0), Number(totals.functions?.count ?? 0)),
  };
}

export function parseJacocoXml(xmlText) {
  // Prefer report-level summary counters (immediately before </report>); fall back to last matching counter tags.
  const tailIdx = xmlText.lastIndexOf('</package>');
  const scope = tailIdx >= 0 ? xmlText.slice(tailIdx) : xmlText;
  const counters = new Map();
  for (const m of scope.matchAll(/<counter\s+type="([A-Z]+)"\s+missed="(\d+)"\s+covered="(\d+)"\s*\/>/g)) {
    const [, type, missedStr, coveredStr] = m;
    const missed = Number(missedStr);
    const covered = Number(coveredStr);
    counters.set(type, makeRatio(covered, covered + missed));
  }
  const lines = counters.get('LINE');
  if (!lines || lines.count === 0) return null;
  return {
    lines,
    ...(counters.has('BRANCH') ? { branches: counters.get('BRANCH') } : {}),
    ...(counters.has('METHOD') ? { functions: counters.get('METHOD') } : {}),
  };
}

export function evaluateCoverageThresholds(coverage, thresholds) {
  const failures = [];
  const checks = [
    ['rust.lines', coverage?.rust?.lines?.percent, thresholds?.minRustLines],
    ['typescript.lines', coverage?.typescript?.lines?.percent, thresholds?.minTsLines],
    ['typescript.branches', coverage?.typescript?.branches?.percent, thresholds?.minTsBranches],
    ['go.statements', coverage?.go?.statements?.percent, thresholds?.minGoStatements],
    ['swift.lines', coverage?.swift?.lines?.percent, thresholds?.minSwiftLines],
    ['kotlin.lines', coverage?.kotlin?.lines?.percent, thresholds?.minKotlinLines],
  ];
  for (const [label, actual, min] of checks) {
    if (!Number.isFinite(min)) continue;
    if (!Number.isFinite(actual)) {
      failures.push(`${label}: unavailable (required >= ${min.toFixed(2)}%)`);
    } else if (actual < min) {
      failures.push(`${label}: ${actual.toFixed(2)}% < required ${min.toFixed(2)}%`);
    }
  }
  return { ok: failures.length === 0, failures };
}

function collectCoverage(
  rootDir,
  { rustCoveragePath, tsCoveragePath, goCoveragePath, swiftCoveragePath, kotlinCoveragePath },
) {
  const out = {};

  if (rustCoveragePath && existsSync(resolve(rootDir, rustCoveragePath))) {
    const parsed = parseRustLlvmCov(readFileSync(resolve(rootDir, rustCoveragePath), 'utf8'));
    if (parsed) out.rust = parsed;
  }
  if (tsCoveragePath && existsSync(resolve(rootDir, tsCoveragePath))) {
    const parsed = parseLcov(readFileSync(resolve(rootDir, tsCoveragePath), 'utf8'), rootDir);
    if (parsed) out.typescript = parsed;
  }
  if (goCoveragePath && existsSync(resolve(rootDir, goCoveragePath))) {
    const parsed = parseGoCoverProfile(readFileSync(resolve(rootDir, goCoveragePath), 'utf8'));
    if (parsed) out.go = parsed;
  }
  if (swiftCoveragePath && existsSync(resolve(rootDir, swiftCoveragePath))) {
    const parsed = parseSwiftLlvmCov(readFileSync(resolve(rootDir, swiftCoveragePath), 'utf8'));
    if (parsed) out.swift = parsed;
  }
  if (kotlinCoveragePath && existsSync(resolve(rootDir, kotlinCoveragePath))) {
    const parsed = parseJacocoXml(readFileSync(resolve(rootDir, kotlinCoveragePath), 'utf8'));
    if (parsed) out.kotlin = parsed;
  }

  return Object.keys(out).length ? out : null;
}

const esc = (s) =>
  String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

function fmtK(value) {
  if (value >= 1000) {
    const k = value / 1000;
    return k >= 100 || Number.isInteger(k) ? `${Math.round(k)}k` : `${k.toFixed(1)}k`;
  }
  return String(value);
}

function xPosition(date, start, end, left, width) {
  const span = Math.max(1, Date.parse(end) - Date.parse(start));
  return left + ((Date.parse(date) - Date.parse(start)) / span) * width;
}

function yTicks(max) {
  const rough = max / 5;
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(rough, 1)));
  const normalized = rough / magnitude;
  const mult = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 2.5 ? 2.5 : normalized <= 5 ? 5 : 10;
  const step = mult * magnitude;
  const ticks = [0];
  while (ticks.at(-1) < max) {
    ticks.push(Math.round((ticks.at(-1) + step) * 1e6) / 1e6);
  }
  return { step, ticks };
}

const SIZE_LAYERS = [
  {
    name: 'Rust impl',
    color: '#e57038',
    fill: '#e5703833',
    value: (row) => row.code.byLanguage.rust?.implementationLines ?? 0,
  },
  {
    name: 'TS / JS impl',
    color: '#8657a6',
    fill: '#8657a633',
    value: (row) =>
      (row.code.byLanguage.typescript?.implementationLines ?? 0) +
      (row.code.byLanguage.javascript?.implementationLines ?? 0),
  },
  {
    name: 'Go impl',
    color: '#00add8',
    fill: '#00add833',
    value: (row) => row.code.byLanguage.go?.implementationLines ?? 0,
  },
  {
    name: 'Kotlin / Swift',
    color: '#3b82f6',
    fill: '#3b82f633',
    value: (row) =>
      (row.code.byLanguage.kotlin?.implementationLines ?? 0) +
      (row.code.byLanguage.swift?.implementationLines ?? 0),
  },
  {
    name: 'Lean 4 specs',
    color: '#d97706',
    fill: '#d9770633',
    value: (row) => row.code.byLanguage.lean?.implementationLines ?? 0,
  },
  {
    name: 'Tests',
    color: '#28a176',
    fill: '#28a17633',
    value: (row) => row.code.testLines ?? 0,
  },
];

export function renderCodeSizeSvg(history) {
  const rows = history.slice(-90);
  const W = 900;
  const H = 390;
  const left = 72;
  const right = 184;
  const top = 91;
  const bottom = 324;
  const plotW = W - left - right;
  const plotH = bottom - top;

  const stacks = rows.map((row) => SIZE_LAYERS.map((layer) => layer.value(row)));
  const totals = stacks.map((vals) => vals.reduce((s, v) => s + v, 0));
  const max = Math.max(1, ...totals);
  const { ticks } = yTicks(max * 1.08);
  const yMax = ticks.at(-1) || max;
  const start = rows[0]?.date ?? new Date().toISOString().slice(0, 10);
  const end = rows.at(-1)?.date ?? start;
  const xp = (date) =>
    rows.length <= 1 ? left + plotW / 2 : xPosition(date, start, end, left, plotW);
  const yp = (value) => bottom - (value / yMax) * plotH;

  let body = '';
  for (const tick of ticks) {
    const y = yp(tick);
    body += `<path d="M${left} ${y.toFixed(1)}H${W - right}" stroke="#e5e7eb"/>`;
    body += `<text x="${left - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-family="system-ui,-apple-system,sans-serif" font-size="11" fill="#667085">${esc(fmtK(tick))}</text>`;
  }

  if (rows.length > 1) {
    for (let layer = 0; layer < SIZE_LAYERS.length; layer++) {
      const lower = rows.map((_, i) => stacks[i].slice(0, layer).reduce((s, v) => s + v, 0));
      const upper = rows.map((_, i) => lower[i] + stacks[i][layer]);
      const upperPath = rows
        .map((row, i) => `${i ? 'L' : 'M'}${xp(row.date).toFixed(1)},${yp(upper[i]).toFixed(1)}`)
        .join(' ');
      const lowerPath = [...rows]
        .reverse()
        .map((row, ri) => {
          const i = rows.length - 1 - ri;
          return `L${xp(row.date).toFixed(1)},${yp(lower[i]).toFixed(1)}`;
        })
        .join(' ');
      body += `<path d="${upperPath} ${lowerPath} Z" fill="${SIZE_LAYERS[layer].fill}"/>`;
      body += `<path d="${upperPath}" fill="none" stroke="${SIZE_LAYERS[layer].color}" stroke-width="1.4"/>`;
    }
  } else if (rows.length === 1) {
    let baseline = bottom;
    const barW = 28;
    const cx = xp(rows[0].date);
    stacks[0].forEach((value, i) => {
      if (value <= 0) return;
      const height = (value / yMax) * plotH;
      body += `<rect x="${(cx - barW / 2).toFixed(1)}" y="${(baseline - height).toFixed(1)}" width="${barW}" height="${height.toFixed(1)}" fill="${SIZE_LAYERS[i].color}"/>`;
      baseline -= height;
    });
  }

  body += `<path d="M${left} ${top}V${bottom}H${W - right}" fill="none" stroke="#98a2b3"/>`;

  const labelIndexes =
    rows.length <= 8
      ? rows.map((_, i) => i)
      : [
          ...new Set([
            0,
            Math.floor((rows.length - 1) / 3),
            Math.floor(((rows.length - 1) * 2) / 3),
            rows.length - 1,
          ]),
        ];
  for (const i of labelIndexes) {
    body += `<text x="${xp(rows[i].date).toFixed(1)}" y="${bottom + 20}" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-size="10" fill="#667085">${esc(rows[i].date)}</text>`;
  }

  body += `<text x="${left}" y="42" font-family="system-ui,-apple-system,sans-serif" font-size="20" font-weight="700" fill="#172033">Codebase growth</text>`;
  body += `<text x="${left}" y="64" font-family="system-ui,-apple-system,sans-serif" font-size="12" fill="#667085">Physical source lines (first-party) · daily snapshots · latest 90 days</text>`;

  const lastRow = rows.at(-1);
  SIZE_LAYERS.forEach((layer, i) => {
    const y = 108 + i * 24;
    const val = lastRow ? layer.value(lastRow) : 0;
    body += `<rect x="${W - right + 16}" y="${y - 9}" width="11" height="11" rx="2" fill="${layer.color}"/>`;
    body += `<text x="${W - right + 34}" y="${y + 1}" font-family="system-ui,-apple-system,sans-serif" font-size="10.5" fill="#344054">${esc(layer.name)}</text>`;
    body += `<text x="${W - 12}" y="${y + 1}" text-anchor="end" font-family="system-ui,-apple-system,sans-serif" font-size="10.5" fill="#172033">${esc(val.toLocaleString())}</text>`;
  });

  if (lastRow) {
    const latestTotal = totals.at(-1);
    body += `<text x="${W - right + 16}" y="278" font-family="system-ui,-apple-system,sans-serif" font-size="11" fill="#667085">Latest snapshot</text>`;
    body += `<text x="${W - right + 16}" y="299" font-family="system-ui,-apple-system,sans-serif" font-size="16" font-weight="700" fill="#172033">${esc(latestTotal.toLocaleString())} lines</text>`;
    body += `<text x="${W - right + 16}" y="317" font-family="system-ui,-apple-system,sans-serif" font-size="10" fill="#667085">${esc(lastRow.commit)} · ${esc(lastRow.date)}</text>`;
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><rect width="100%" height="100%" fill="#fff"/>${body}</svg>\n`;
}

const COVERAGE_SERIES = [
  {
    label: 'Rust lines',
    color: '#e57038',
    dash: '',
    value: (r) => r.coverage?.rust?.lines?.percent,
  },
  {
    label: 'Rust regions',
    color: '#f59e0b',
    dash: '5 3',
    value: (r) => r.coverage?.rust?.regions?.percent,
  },
  {
    label: 'TS / JS lines',
    color: '#8657a6',
    dash: '',
    value: (r) => r.coverage?.typescript?.lines?.percent,
  },
  {
    label: 'Go statements',
    color: '#00add8',
    dash: '',
    value: (r) => r.coverage?.go?.statements?.percent,
  },
];

export function renderCoverageSvg(history) {
  const rows = history.slice(-90);
  const W = 900;
  const H = 390;
  const left = 72;
  const right = 84;
  const top = 91;
  const bottom = 324;
  const plotW = W - left - right;
  const plotH = bottom - top;
  const max = 100;
  const start = rows[0]?.date ?? new Date().toISOString().slice(0, 10);
  const end = rows.at(-1)?.date ?? start;
  const xp = (date) =>
    rows.length <= 1 ? left + plotW / 2 : xPosition(date, start, end, left, plotW);
  const yp = (value) => bottom - (value / max) * plotH;

  let body = '';
  for (let i = 0; i <= 4; i++) {
    const value = (max * i) / 4;
    const y = yp(value);
    body += `<path d="M${left} ${y.toFixed(1)}H${W - right}" stroke="#e5e7eb"/>`;
    body += `<text x="${left - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-family="system-ui,-apple-system,sans-serif" font-size="11" fill="#667085">${value.toFixed(0)}%</text>`;
  }

  let hasAnyPoint = false;
  const singlePointLabels = [];

  for (const item of COVERAGE_SERIES) {
    const points = rows
      .map((row) => ({
        x: xp(row.date),
        y: yp(item.value(row) ?? Number.NaN),
        val: item.value(row),
      }))
      .filter((p) => Number.isFinite(p.y));

    if (points.length) {
      hasAnyPoint = true;
      if (points.length > 1) {
        const dashAttr = item.dash ? ` stroke-dasharray="${item.dash}"` : '';
        body += `<path d="${points.map((p, i) => `${i ? 'L' : 'M'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ')}" fill="none" stroke="${item.color}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"${dashAttr}/>`;
      }
      const radius = points.length === 1 ? 5 : 3.5;
      for (const p of points) {
        body += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${radius}" fill="${item.color}"/>`;
      }
      const lastP = points.at(-1);
      singlePointLabels.push({
        x: lastP.x + 10,
        y: lastP.y,
        color: item.color,
        text: `${item.label}: ${lastP.val.toFixed(1)}%`,
      });
    }
  }

  // Spread overlapping right-side endpoint labels cleanly
  if (singlePointLabels.length) {
    singlePointLabels.sort((a, b) => a.y - b.y);
    for (let i = 1; i < singlePointLabels.length; i++) {
      if (singlePointLabels[i].y - singlePointLabels[i - 1].y < 14) {
        singlePointLabels[i].y = singlePointLabels[i - 1].y + 14;
      }
    }
    if (rows.length === 1) {
      for (const lbl of singlePointLabels) {
        body += `<text x="${lbl.x.toFixed(1)}" y="${(lbl.y + 4).toFixed(1)}" font-family="system-ui,-apple-system,sans-serif" font-size="11" font-weight="600" fill="${lbl.color}">${esc(lbl.text)}</text>`;
      }
    }
  }

  if (!hasAnyPoint) {
    body += `<text x="${(left + plotW / 2).toFixed(1)}" y="${(top + plotH / 2).toFixed(1)}" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-size="13" fill="#667085">No coverage snapshot recorded yet</text>`;
  }

  body += `<path d="M${left} ${top}V${bottom}H${W - right}" fill="none" stroke="#98a2b3"/>`;

  const labelIndexes =
    rows.length <= 8
      ? rows.map((_, i) => i)
      : [
          ...new Set([
            0,
            Math.floor((rows.length - 1) / 3),
            Math.floor(((rows.length - 1) * 2) / 3),
            rows.length - 1,
          ]),
        ];
  for (const i of labelIndexes) {
    body += `<text x="${xp(rows[i].date).toFixed(1)}" y="${bottom + 20}" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-size="10" fill="#667085">${esc(rows[i].date)}</text>`;
  }

  body += `<text x="${left}" y="42" font-family="system-ui,-apple-system,sans-serif" font-size="20" font-weight="700" fill="#172033">Test coverage</text>`;
  body += `<text x="${left}" y="64" font-family="system-ui,-apple-system,sans-serif" font-size="12" fill="#667085">Rust (cargo llvm-cov) · TypeScript / Node (V8 LCOV) · Go (coverprofile) · latest 90 days</text>`;

  const lastRow = rows.at(-1);
  COVERAGE_SERIES.forEach((item, i) => {
    const x = left + i * 195;
    const latestVal = lastRow ? item.value(lastRow) : undefined;
    const suffix = Number.isFinite(latestVal) ? ` (${latestVal.toFixed(1)}%)` : '';
    const dashAttr = item.dash ? ` stroke-dasharray="${item.dash}"` : '';
    body += `<path d="M${x} 366h18" stroke="${item.color}" stroke-width="3"${dashAttr}/>`;
    body += `<text x="${x + 24}" y="370" font-family="system-ui,-apple-system,sans-serif" font-size="11" fill="#344054">${esc(item.label + suffix)}</text>`;
  });

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><rect width="100%" height="100%" fill="#fff"/>${body}</svg>\n`;
}

export function renderDependencyInventoryMarkdown(current) {
  const deps = current.dependencies;
  const depGroups = [
    ['Rust runtime (incl. vendored)', deps.names.rustRuntime ?? []],
    ['Rust build', deps.names.rustBuild ?? []],
    ['Rust development', deps.names.rustDev ?? []],
    ['npm runtime', deps.names.npmRuntime ?? []],
    ['npm development', deps.names.npmDev ?? []],
    ['Go direct modules', deps.names.goRuntime ?? []],
  ];

  return [
    '# Direct dependency inventory',
    '',
    `Snapshot: \`${current.date}\` / commit \`${current.commit}\``,
    '',
    `Runtime dependency source: ${deps.sourceLines.total.toLocaleString()} lines total ` +
      `(${deps.sourceLines.npmRuntime.toLocaleString()} npm, ${deps.sourceLines.rustRuntime.toLocaleString()} Rust; ` +
      `${deps.sourcePackages.npmRuntime} npm packages, ${deps.sourcePackages.rustRuntime} Rust crates in the resolved runtime graph).`,
    '',
    '| Scope | Count | Direct dependencies |',
    '| --- | ---: | --- |',
    ...depGroups.map(
      ([name, names]) =>
        `| ${name} | ${names.length} | ${names.length ? names.map((x) => `\`${x}\``).join(', ') : '—'} |`,
    ),
    '',
    'The inventory lists direct manifest dependencies; the source-line total includes transitive packages resolved for the runtime. See [docs/security/cbom.cdx.json](../docs/security/cbom.cdx.json) and `npm run bom:generate` for the full CycloneDX 1.6 SBOM/CBOM.',
    '',
  ].join('\n');
}

function fmtCov(ratio) {
  if (!ratio || !Number.isFinite(ratio.percent)) return 'unavailable';
  return `${ratio.percent.toFixed(2)}% (${ratio.covered.toLocaleString()}/${ratio.count.toLocaleString()})`;
}

export function renderStepSummaryMarkdown(current) {
  const c = current.code;
  const cov = current.coverage ?? {};
  const deps = current.dependencies;

  return [
    '## Project metrics',
    '',
    `Snapshot: \`${current.date}\` · commit \`${current.commit}\``,
    '',
    '| Metric | Current |',
    '| --- | ---: |',
    `| Implementation (first-party) | ${c.implementationLines.toLocaleString()} lines (${c.implementationFiles} files) |`,
    `| Tests (first-party) | ${c.testLines.toLocaleString()} lines (${c.testFiles} test files + inline Rust tests) |`,
    `| Rust line coverage | ${fmtCov(cov.rust?.lines)} |`,
    `| Rust region coverage | ${fmtCov(cov.rust?.regions)} |`,
    `| Rust function coverage | ${fmtCov(cov.rust?.functions)} |`,
    `| TS / JS line coverage | ${fmtCov(cov.typescript?.lines)} |`,
    `| TS / JS branch coverage | ${fmtCov(cov.typescript?.branches)} |`,
    `| TS / JS function coverage | ${fmtCov(cov.typescript?.functions)} |`,
    `| Go statement coverage | ${fmtCov(cov.go?.statements)} |`,
    ...(cov.swift?.lines ? [`| Swift line coverage | ${fmtCov(cov.swift.lines)} |`] : []),
    ...(cov.kotlin?.lines ? [`| Kotlin line coverage | ${fmtCov(cov.kotlin.lines)} |`] : []),
    `| Direct runtime dependencies | Rust ${deps.rust.runtime}, npm ${deps.npm.runtime}, Go ${deps.go?.runtime ?? 0} |`,
    `| Runtime dependency source | ${deps.sourceLines.total.toLocaleString()} lines (${deps.sourceLines.npmRuntime.toLocaleString()} npm + ${deps.sourceLines.rustRuntime.toLocaleString()} Rust) |`,
    '',
    '| Language | Implementation | Tests |',
    '| --- | ---: | ---: |',
    ...Object.entries(c.byLanguage).map(
      ([lang, sizes]) =>
        `| ${lang} | ${sizes.implementationLines.toLocaleString()} | ${sizes.testLines.toLocaleString()} |`,
    ),
    '',
  ].join('\n');
}

export function upsertHistory(history, current) {
  const next = history.map((entry) => ({ ...entry }));
  const idx = next.findIndex((entry) => entry.date === current.date);
  if (idx >= 0) next[idx] = current;
  else next.push(current);
  next.sort((a, b) => a.date.localeCompare(b.date));
  return next;
}

function readHistory(historyPath) {
  try {
    return JSON.parse(readFileSync(historyPath, 'utf8'));
  } catch {
    return [];
  }
}

export function parseArgs(argv) {
  const opts = {
    rustCoveragePath: 'artifacts/rust-coverage.json',
    tsCoveragePath: 'artifacts/ts-coverage.lcov',
    goCoveragePath: 'artifacts/go-coverage.out',
    swiftCoveragePath: 'artifacts/swift-coverage.json',
    kotlinCoveragePath: 'artifacts/kotlin-coverage.xml',
    snapshotFile: null,
    outputDir: 'artifacts/metrics',
    historyPath: 'metrics/history.json',
    record: false,
    date: null,
    thresholds: {},
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--rust-coverage' && argv[i + 1]) opts.rustCoveragePath = argv[++i];
    else if (a === '--ts-coverage' && argv[i + 1]) opts.tsCoveragePath = argv[++i];
    else if (a === '--go-coverage' && argv[i + 1]) opts.goCoveragePath = argv[++i];
    else if (a === '--swift-coverage' && argv[i + 1]) opts.swiftCoveragePath = argv[++i];
    else if (a === '--kotlin-coverage' && argv[i + 1]) opts.kotlinCoveragePath = argv[++i];
    else if (a === '--snapshot-file' && argv[i + 1]) opts.snapshotFile = argv[++i];
    else if (a === '--output-dir' && argv[i + 1]) opts.outputDir = argv[++i];
    else if (a === '--history' && argv[i + 1]) opts.historyPath = argv[++i];
    else if (a === '--date' && argv[i + 1]) opts.date = argv[++i];
    else if (a === '--min-rust-lines' && argv[i + 1]) opts.thresholds.minRustLines = Number(argv[++i]);
    else if (a === '--min-ts-lines' && argv[i + 1]) opts.thresholds.minTsLines = Number(argv[++i]);
    else if (a === '--min-ts-branches' && argv[i + 1]) opts.thresholds.minTsBranches = Number(argv[++i]);
    else if (a === '--min-go-statements' && argv[i + 1]) opts.thresholds.minGoStatements = Number(argv[++i]);
    else if (a === '--min-swift-lines' && argv[i + 1]) opts.thresholds.minSwiftLines = Number(argv[++i]);
    else if (a === '--min-kotlin-lines' && argv[i + 1]) opts.thresholds.minKotlinLines = Number(argv[++i]);
    else if (a === '--record') opts.record = true;
  }
  return opts;
}

function buildSnapshot(opts) {
  if (opts.snapshotFile) {
    return JSON.parse(readFileSync(resolve(REPO_ROOT, opts.snapshotFile), 'utf8'));
  }
  let commit = 'unknown';
  try {
    commit = run('git', ['rev-parse', '--short', 'HEAD'], REPO_ROOT);
  } catch {
    // ignore
  }
  return {
    date: opts.date ?? new Date().toISOString().slice(0, 10),
    commit,
    code: collectCodeSize(REPO_ROOT),
    dependencies: collectDependencies(REPO_ROOT),
    coverage: collectCoverage(REPO_ROOT, opts),
  };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const current = buildSnapshot(opts);
  const absHistory = resolve(REPO_ROOT, opts.historyPath);
  const absOutputDir = resolve(REPO_ROOT, opts.outputDir);

  const existingHistory = readHistory(absHistory);
  const chartHistory = upsertHistory(existingHistory, current);

  mkdirSync(absOutputDir, { recursive: true });
  writeFileSync(join(absOutputDir, 'current.json'), JSON.stringify(current, null, 2) + '\n');
  writeFileSync(
    join(absOutputDir, 'dependency-inventory.md'),
    renderDependencyInventoryMarkdown(current),
  );
  writeFileSync(join(absOutputDir, 'code-size.svg'), renderCodeSizeSvg(chartHistory));
  writeFileSync(join(absOutputDir, 'coverage.svg'), renderCoverageSvg(chartHistory));

  if (opts.record) {
    mkdirSync(dirname(absHistory), { recursive: true });
    writeFileSync(absHistory, JSON.stringify(chartHistory, null, 2) + '\n');
    const metricsDir = dirname(absHistory);
    for (const file of ['code-size.svg', 'coverage.svg', 'dependency-inventory.md']) {
      copyFileSync(join(absOutputDir, file), join(metricsDir, file));
    }
  }

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    appendFileSync(summaryPath, renderStepSummaryMarkdown(current));
  }

  const c = current.code;
  const cov = current.coverage ?? {};
  console.log(
    `Code: ${c.implementationLines.toLocaleString()} implementation + ${c.testLines.toLocaleString()} test lines`,
  );
  console.log(`Rust coverage: ${fmtCov(cov.rust?.lines)} lines / ${fmtCov(cov.rust?.regions)} regions`);
  console.log(`TS/JS coverage: ${fmtCov(cov.typescript?.lines)} lines / ${fmtCov(cov.typescript?.branches)} branches`);
  console.log(`Go coverage: ${fmtCov(cov.go?.statements)} statements`);
  if (cov.swift?.lines) console.log(`Swift coverage: ${fmtCov(cov.swift.lines)} lines`);
  if (cov.kotlin?.lines) console.log(`Kotlin coverage: ${fmtCov(cov.kotlin.lines)} lines`);

  const check = evaluateCoverageThresholds(cov, opts.thresholds);
  if (!check.ok) {
    for (const failure of check.failures) {
      console.error(`Coverage threshold failed: ${failure}`);
    }
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  main();
}
