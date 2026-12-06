// SPDX-License-Identifier: MIT OR Apache-2.0
import { createServer, type Server } from 'node:http';
import { Readable } from 'node:stream';

/** Bind loopback behind an HTTPS reverse proxy, or serve an isolated local demo. */
export async function listenLoopback(
  buildHandler: (origin: string) => Promise<(request: Request) => Promise<Response>>,
  options: { port?: number; publicOrigin?: string } = {},
): Promise<{ origin: string; server: Server }> {
  let handler: Awaited<ReturnType<typeof buildHandler>> | undefined;
  const server = createServer(async (incoming, outgoing) => {
    if (!handler) {
      outgoing.writeHead(503).end();
      return;
    }
    try {
      if (!incoming.url?.startsWith('/') || incoming.url.startsWith('//') || incoming.url.includes('\\')) {
        outgoing.writeHead(400).end();
        return;
      }
      const method = incoming.method ?? 'GET';
      const headers = new Headers();
      for (const [name, value] of Object.entries(incoming.headers)) {
        for (const item of typeof value === 'string' ? [value] : value ?? []) headers.append(name, item);
      }
      const request = new Request(new URL(incoming.url, origin), {
        method, headers,
        ...(method === 'POST' ? { body: Readable.toWeb(incoming) as ReadableStream<Uint8Array>, duplex: 'half' } : {}),
      } as RequestInit);
      const response = await handler(request);
      outgoing.writeHead(response.status, Object.fromEntries(response.headers));
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      if (outgoing.headersSent) outgoing.destroy();
      else outgoing.writeHead(500).end();
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    throw new Error('Loopback listener is unavailable');
  }
  const origin = options.publicOrigin ?? `http://127.0.0.1:${address.port}`;
  try {
    handler = await buildHandler(origin);
  } catch (err) {
    server.close();
    throw err;
  }
  return { origin, server };
}
