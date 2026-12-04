// SPDX-License-Identifier: MIT OR Apache-2.0
import { validateRelayTargetUri } from './relay-target.js';

export function isSafeHttpsEndpointUrl(rawUrl: string): boolean {
  return validateRelayTargetUri(rawUrl).ok;
}

export function isAllowedNotificationEndpoint(rawUrl: string, allowedHosts?: ReadonlySet<string>): boolean {
  const checked = validateRelayTargetUri(rawUrl);
  if (!checked.ok) return false;
  if (checked.url.port) return false;
  if (!allowedHosts) return true;
  return allowedHosts.has(checked.url.hostname.toLowerCase().replace(/\.+$/, ''));
}
