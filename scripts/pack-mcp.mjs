// SPDX-License-Identifier: MIT OR Apache-2.0
import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const registry = JSON.parse(readFileSync(join(root, 'mcp/server.json'), 'utf8'));
const { version, license } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const metadata = registry.packages[0];
if (registry.version !== version || metadata.version !== version) {
  throw new Error('Update mcp/server.json to the package version before packing');
}
const stage = mkdtempSync(join(tmpdir(), 'sorane-send-mcp-'));
const destination = resolve(process.argv[2] ?? join(root, 'artifacts'));
mkdirSync(destination, { recursive: true });
try {
  for (const folder of ['mcp', 'protocol', 'worker']) mkdirSync(join(stage, folder));
  for (const file of readdirSync(join(root, 'mcp')).filter((entry) => entry.endsWith('.js'))) {
    copyFileSync(join(root, 'mcp', file), join(stage, 'mcp', file));
  }
  for (const file of readdirSync(join(root, 'protocol')).filter((entry) => entry.endsWith('.js'))) {
    copyFileSync(join(root, 'protocol', file), join(stage, 'protocol', file));
  }
  for (const file of ['authzen-evaluation.js', 'request-body.js']) {
    copyFileSync(join(root, 'worker', file), join(stage, 'worker', file));
  }
  cpSync(join(root, 'protocol/vendor'), join(stage, 'protocol/vendor'), {
    recursive: true, filter: (source) => !source.endsWith('.d.mts'),
  });
  cpSync(join(root, 'skills'), join(stage, 'skills'), { recursive: true });
  for (const file of ['LICENSE-MIT', 'LICENSE-APACHE']) copyFileSync(join(root, file), join(stage, file));
  copyFileSync(join(root, 'mcp/server.json'), join(stage, 'server.json'));
  writeFileSync(join(stage, 'package.json'), JSON.stringify({
    name: metadata.identifier, version, license, type: 'module',
    description: registry.description,
    engines: { node: '>=22' },
    repository: registry.repository.url,
    mcpName: registry.name,
    bin: { 'send-mcp': './mcp/server.js', 'send-cli': './mcp/cli.js' },
  }, null, 2) + '\n');
  writeFileSync(join(stage, 'README.md'), `# soraneSend MCP

Use \`send-mcp --profile <name>\` to run the stdio server with a local agent profile.
Use \`send-cli\` to set up the principal, agent and delegation.
See [the Send documentation](https://github.com/sorane-dev/send#ai-agent-delegation-cli-mcp-server--skills-profile-e--profile-d).
`);
  chmodSync(join(stage, 'mcp/server.js'), 0o755);
  chmodSync(join(stage, 'mcp/cli.js'), 0o755);
  execFileSync('npm', ['pack', '--ignore-scripts', '--pack-destination', destination], { cwd: stage, stdio: 'inherit' });
} finally {
  rmSync(stage, { recursive: true, force: true });
}
