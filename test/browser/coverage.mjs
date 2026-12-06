// SPDX-License-Identifier: MIT OR Apache-2.0
import { readFile, writeFile } from 'node:fs/promises';
import v8ToIstanbul from 'v8-to-istanbul';

export async function mergeBrowserLineCoverage(lcovPath, origin, entries) {
  const browserFiles = new Map();
  for (const entry of entries) {
    const url = new URL(entry.url);
    // The protocol build is covered at its source path by the Node suite.
    if (url.origin !== origin || !/^\/(?:app|spot)\/[^/]+\.js$/.test(url.pathname)) continue;
    const sourcePath = `dist${url.pathname}`;
    const converter = v8ToIstanbul(sourcePath, 0, { source: entry.source });
    await converter.load();
    converter.applyCoverage(entry.functions);
    const [{ s: hits, statementMap }] = Object.values(converter.toIstanbul());
    const lines = browserFiles.get(sourcePath) ?? new Map();
    for (const [statement, count] of Object.entries(hits)) {
      const line = statementMap[statement].start.line;
      lines.set(line, Boolean(count) || lines.get(line) || false);
    }
    browserFiles.set(sourcePath, lines);
  }

  const lcov = await readFile(lcovPath, 'utf8');
  const nodeFiles = lcov.split(/^end_of_record$/m).filter((record) => record.includes('SF:'));
  const merged = nodeFiles.map((record) => {
    const sourcePath = /^SF:(.+)$/m.exec(record)[1];
    const lines = browserFiles.get(sourcePath);
    if (!lines) return record;
    browserFiles.delete(sourcePath);
    let newlyCovered = 0;
    const updated = record.replace(/^DA:(\d+),0(?=,|$)/gm, (match, line) => {
      if (!lines.get(Number(line))) return match;
      newlyCovered++;
      return `DA:${line},1`;
    });
    // Browser and Node branch IDs differ. Preserve the Node branch and function counters.
    return updated.replace(/^LH:(\d+)$/m, (_, hit) => `LH:${Number(hit) + newlyCovered}`);
  });
  for (const [sourcePath, lines] of browserFiles) {
    const data = [...lines].map(([line, hit]) => `DA:${line},${Number(hit)}`);
    const hitCount = [...lines.values()].filter(Boolean).length;
    merged.push([`SF:${sourcePath}`, ...data, `LF:${lines.size}`, `LH:${hitCount}`].join('\n'));
  }
  await writeFile(lcovPath, merged.map((record) => `${record.trim()}\nend_of_record\n`).join(''));
}
