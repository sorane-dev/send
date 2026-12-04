// SPDX-License-Identifier: MIT OR Apache-2.0

const MAX_URI_LEN = 2048;

function isPrivateOrReservedIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;

  const [a, b] = nums;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast / reserved
  return false;
}

/** Expand an IPv6 literal (with or without brackets, optionally with a dotted IPv4 tail) into eight 16-bit groups. */
function parseIpv6(host: string): number[] | null {
  let text = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  text = text.toLowerCase();
  if (!text.includes(':')) return null;
  const zone = text.indexOf('%');
  if (zone >= 0) text = text.slice(0, zone);
  // A dotted IPv4 tail (`::ffff:127.0.0.1`) becomes two groups.
  const lastColon = text.lastIndexOf(':');
  const tail = text.slice(lastColon + 1);
  if (tail.includes('.')) {
    const parts = tail.split('.');
    if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
    const [a, b, c, d] = parts.map(Number);
    text = `${text.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const toGroups = (part: string): number[] | null => {
    if (!part) return [];
    const groups = part.split(':');
    if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
    return groups.map((g) => parseInt(g, 16));
  };
  const head = toGroups(halves[0]);
  const rest = halves.length === 2 ? toGroups(halves[1]) : [];
  if (!head || !rest) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const missing = 8 - head.length - rest.length;
  if (missing < 1) return null;
  return [...head, ...new Array<number>(missing).fill(0), ...rest];
}

function embeddedIpv4(hi: number, lo: number): string {
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}

function isPrivateOrReservedIpv6(host: string): boolean {
  const g = parseIpv6(host);
  if (!g) {
    // Anything that looks like an IPv6 literal but does not parse is refused rather than allowed.
    return host.includes(':');
  }
  const zeros = (from: number, to: number) => g.slice(from, to).every((x) => x === 0);
  if (zeros(0, 8)) return true; // :: unspecified
  if (zeros(0, 7) && g[7] === 1) return true; // ::1 loopback
  // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96): the URL parser writes these in hex (`[::ffff:7f00:1]`).
  if (zeros(0, 5) && (g[5] === 0xffff || g[5] === 0)) return true;
  // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48 reach IPv4 through a translator.
  if (g[0] === 0x64 && g[1] === 0xff9b) {
    if (g[2] === 1) return true;
    if (zeros(2, 6) && isPrivateOrReservedIpv4(embeddedIpv4(g[6], g[7]))) return true;
  }
  // 6to4 (2002::/16) carries an IPv4 address in its second and third groups.
  if (g[0] === 0x2002 && isPrivateOrReservedIpv4(embeddedIpv4(g[1], g[2]))) return true;
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

export function validateRelayTargetUri(raw: string): { ok: true; url: URL } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_URI_LEN) {
    return { ok: false, error: 'response_uri が空または長すぎます。' };
  }
  if (/[\s"'\\<>]/.test(trimmed)) {
    return { ok: false, error: 'response_uri に使用できない文字が含まれています。' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'response_uri の URL 形式が不正です。' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Relay 送信先は https:// のみ許可されています。' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'userinfo を含む URL は許可されていません。' };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (
    !hostname
    || hostname === 'localhost'
    || hostname.endsWith('.localhost')
    || hostname.endsWith('.local')
    || hostname.endsWith('.internal')
    || (!hostname.includes('.') && !hostname.startsWith('['))
  ) {
    return { ok: false, error: 'ローカルまたは内部ホストへの Relay 送信は禁止されています。' };
  }
  if (isPrivateOrReservedIpv4(hostname) || isPrivateOrReservedIpv6(hostname)) {
    return { ok: false, error: 'プライベート IP / メタデータ IP への Relay 送信は禁止されています。' };
  }
  return { ok: true, url: parsed };
}
