// SPDX-License-Identifier: MIT OR Apache-2.0
import type { FetchLike } from './git-provider.js';
import { readJsonObject } from './request-body.js';

export interface OidcAliasAuthzenConfig {
  endpoint: string;
  issuer: string;
  aliases: ReadonlySet<string>;
  token: string;
}

export type OrganizationAliasDecision = 'allow' | 'deny' | 'unavailable';

export function organizationAliasEvaluation(issuer: string, subject: string, alias: string) {
  return {
    subject: { type: 'oidc-user', id: subject, properties: { issuer } },
    action: { name: 'publish' },
    resource: { type: 'send-organization-alias', id: alias },
  };
}

export async function evaluateOrganizationAlias(
  config: OidcAliasAuthzenConfig,
  request: ReturnType<typeof organizationAliasEvaluation>,
  fetcher: FetchLike = fetch,
): Promise<OrganizationAliasDecision> {
  if (request.subject.properties.issuer !== config.issuer) return 'deny';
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
