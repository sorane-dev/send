// SPDX-License-Identifier: MIT OR Apache-2.0

export function deliveryApiRateLimitScope(method: string, pathname: string): string | undefined {
  const normalizedMethod = method.toUpperCase();
  if (normalizedMethod === 'OPTIONS' || !pathname.startsWith('/api/delivery/v1/')) {
    return undefined;
  }
  if (normalizedMethod === 'GET' && pathname === '/api/delivery/v1/challenge') {
    return 'challenge';
  }
  if (normalizedMethod === 'GET' && pathname === '/api/delivery/v1/attestation') {
    return 'attestation';
  }
  if (normalizedMethod === 'GET' && (pathname === '/api/delivery/v1/aliases/resolve'
    || pathname.startsWith('/api/delivery/v1/forms/'))) {
    return 'resolve';
  }
  if (normalizedMethod === 'POST' && pathname === '/api/delivery/v1/submit') {
    return 'submit';
  }
  if ((normalizedMethod === 'GET' && pathname === '/api/delivery/v1/oauth/oidc/callback')
    || (normalizedMethod === 'POST' && pathname === '/api/delivery/v1/oauth/oidc/start')) {
    return 'oauth';
  }
  if (normalizedMethod === 'POST'
    && (pathname === '/api/delivery/v1/oauth/github/exchange'
      || pathname === '/api/delivery/v1/oauth/github/refresh')) {
    return 'oauth';
  }
  if (normalizedMethod === 'POST' || normalizedMethod === 'PUT'
    || normalizedMethod === 'PATCH' || normalizedMethod === 'DELETE') {
    return 'write';
  }
  return undefined;
}
