// SPDX-License-Identifier: MIT OR Apache-2.0
import { chmodSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { listenEmploymentAgent } from '../../mcp/employment-a2a.js';

const [configPath, dbPath, rawPort = '8081'] = process.argv.slice(2);
const port = Number(rawPort);
if (!configPath || !dbPath || !Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('Usage: node deploy/container/employment-agent.mjs <config.json> <database.sqlite> [port]');
}
const { publicOrigin, ...config } = JSON.parse(readFileSync(configPath, 'utf8'));
mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
const database = new DatabaseSync(dbPath);
chmodSync(dbPath, 0o600);
const { origin, server } = await listenEmploymentAgent({ ...config, database }, { port, publicOrigin });
console.log(`Employment agent card available at ${origin}/.well-known/agent-card.json`);
server.once('close', () => database.close());
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => server.close());
}
