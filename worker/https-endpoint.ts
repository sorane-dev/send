// SPDX-License-Identifier: MIT OR Apache-2.0
function isPrivateOrLoopbackIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

export function isSafeHttpsEndpointUrl(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')
    || host.endsWith('.internal') || (!host.includes('.') && !host.startsWith('['))) return false;
  const parts = host.split('.');
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    if (isPrivateOrLoopbackIpv4(parts.map(Number))) return false;
  }
  if (host.startsWith('[') && host.endsWith(']')) {
    const v6 = host.slice(1, -1).toLowerCase();
    if (
      v6.startsWith('fc') ||
      v6.startsWith('fd') ||
      v6.startsWith('fe8') ||
      v6.startsWith('fe9') ||
      v6.startsWith('fea') ||
      v6.startsWith('feb') ||
      v6.startsWith('::') || v6.startsWith('ff')
    ) {
      return false;
    }
  }
  return true;
}


export function isAllowedNotificationEndpoint(rawUrl: string, allowedHosts?: ReadonlySet<string>): boolean {
  if (!isSafeHttpsEndpointUrl(rawUrl)) return false;
  if (!allowedHosts) return true;
  const url = new URL(rawUrl);
  return !url.port && allowedHosts.has(url.hostname.toLowerCase().replace(/\.$/, ''));
}
