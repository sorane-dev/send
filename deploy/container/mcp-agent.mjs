// SPDX-License-Identifier: MIT OR Apache-2.0
import { readFileSync } from 'node:fs';
import { listenLoopback } from '../../mcp/fetch-listener.js';
import { createMcpHttpHandler } from '../../mcp/http.js';

const [configPath, rawPort = '8082'] = process.argv.slice(2);
const port = Number(rawPort);
if (!configPath || !Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('Usage: node deploy/container/mcp-agent.mjs <config.json> [port]');
}
const config = JSON.parse(readFileSync(configPath, 'utf8'));
const handler = createMcpHttpHandler({
  ...config,
  introspectionClientSecret: process.env.SEND_MCP_INTROSPECTION_SECRET,
});
const { server } = await listenLoopback(async () => handler, {
  port, publicOrigin: new URL(config.resource).origin,
});
console.log(`MCP HTTP resource ${config.resource} is listening behind the HTTPS proxy`);
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close());
