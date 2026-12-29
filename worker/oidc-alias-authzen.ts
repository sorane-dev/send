// SPDX-License-Identifier: MIT OR Apache-2.0
import type { FetchLike } from './git-provider.js';
import { evaluateAuthzen, type AuthzenDecision } from './authzen-evaluation.js';

export interface OidcAliasAuthzenConfig {
  endpoint: string;
  issuer: string;
  aliases: ReadonlySet<string>;
  token: string;
}

export type OrganizationAliasDecision = AuthzenDecision;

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
  return evaluateAuthzen(config, request, fetcher);
}
