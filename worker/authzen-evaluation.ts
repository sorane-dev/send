// SPDX-License-Identifier: MIT OR Apache-2.0
import type { FetchLike } from './git-provider.js';
import { readJsonObject } from './request-body.js';

export type AuthzenDecision = 'allow' | 'deny' | 'unavailable';

export async function evaluateAuthzen(
  config: { endpoint: string; token: string },
  request: object,
  fetcher: FetchLike = fetch,
): Promise<AuthzenDecision> {
  try {
    const response = await fetcher(config.endpoint, {
      method: 'POST',
      redirect: 'manual',
      signal: AbortSignal.timeout(2000),
      headers: {
        authorization: `Bearer ${config.token}`,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify(request),
    });
    if (response.status !== 200 || response.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
      await response.body?.cancel();
      return 'unavailable';
    }
    const result = await readJsonObject(response, 16 * 1024);
    if (result?.decision === true) return 'allow';
    if (result?.decision === false) return 'deny';
  } catch {
    return 'unavailable';
  }
  return 'unavailable';
}
