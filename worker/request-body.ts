// SPDX-License-Identifier: MIT OR Apache-2.0

export class BodyTooLargeError extends Error {}

export async function readBody(message: Request | Response, limit: number): Promise<ArrayBuffer> {
  if (Number(message.headers.get('Content-Length')) > limit) {
    void message.body?.cancel().catch(() => undefined);
    throw new BodyTooLargeError();
  }
  if (!message.body) return new ArrayBuffer(0);

  let size = 0;
  const bounded = message.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      size += chunk.byteLength;
      if (size > limit) throw new BodyTooLargeError();
      controller.enqueue(chunk);
    },
  }));
  return new Response(bounded).arrayBuffer();
}

export async function readJsonObject(message: Request | Response, limit: number): Promise<Record<string, unknown> | null> {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(await readBody(message, limit)));
    return value && typeof value === 'object' && !Array.isArray(value)
      ? value as Record<string, unknown>
      : null;
  } catch (error) {
    if (error instanceof BodyTooLargeError) throw error;
    return null;
  }
}
