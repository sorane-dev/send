// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Valkey (Redis-compatible) RESP2 + Lua KvBackend for Sakura Cloud, VPS, and on-prem.
// Byte-compatible with `crates/send-relay-bin/src/valkey_kv.rs` and `worker/kvs-store.ts`.

import { createConnection as createNetConnection, type Socket } from 'node:net';
import { connect as createTlsConnection, type TLSSocket } from 'node:tls';
import type { KvBackend, KvItem, KvRangeOptions } from './kvs-store.js';

export interface ValkeyKvOptions {
  /** Connection URL: valkey://[user:pass@]host:port[/db] or valkeys://... (also accepts redis://, rediss://). */
  url: string;
  /** Optional password override if not embedded in URL. */
  password?: string;
  /** Optional username override if using ACL. */
  username?: string;
  /** Optional key namespace prefix (default: 'sdd_kv'). */
  keyPrefix?: string;
  /** Socket timeout in milliseconds (default: 15000). */
  timeoutMs?: number;
}

type RespValue = string | number | null | RespValue[];

const LUA_GET = `-- sdd_kv:get
local f = redis.call('HMGET', KEYS[1], 'pk', 'sk', 'rev', 'val', 'exp')
if not f[3] then return nil end
local exp = f[5] and tonumber(f[5]) or nil
if exp and exp <= tonumber(ARGV[2]) then
  redis.call('DEL', KEYS[1])
  redis.call('ZREM', KEYS[2], ARGV[1])
  return nil
end
return { f[1], f[2], f[3], f[4], f[5] or '' }`;

const LUA_PUT_IF_ABSENT = `-- sdd_kv:put_if_absent
local cur = redis.call('HMGET', KEYS[1], 'rev', 'exp')
if cur[1] then
  local exp = cur[2] and tonumber(cur[2]) or nil
  if not exp or exp > tonumber(ARGV[4]) then
    return 0
  end
end
redis.call('HSET', KEYS[1], 'pk', ARGV[1], 'sk', ARGV[2], 'rev', '1', 'val', ARGV[3])
if ARGV[5] ~= '' then
  redis.call('HSET', KEYS[1], 'exp', ARGV[5])
  redis.call('PEXPIREAT', KEYS[1], tonumber(ARGV[5]))
else
  redis.call('HDEL', KEYS[1], 'exp')
  redis.call('PERSIST', KEYS[1])
end
redis.call('ZADD', KEYS[2], 0, ARGV[2])
return 1`;

const LUA_CAS = `-- sdd_kv:cas
local cur = redis.call('HMGET', KEYS[1], 'rev', 'exp')
local now = tonumber(ARGV[5])
local exp_rev = tonumber(ARGV[3])
local live_rev = nil
if cur[1] then
  local exp = cur[2] and tonumber(cur[2]) or nil
  if not exp or exp > now then
    live_rev = tonumber(cur[1])
  end
end
local next_rev = 1
if exp_rev == 0 then
  if live_rev ~= nil then return 0 end
else
  if live_rev ~= exp_rev then return 0 end
  next_rev = exp_rev + 1
end
redis.call('HSET', KEYS[1], 'pk', ARGV[1], 'sk', ARGV[2], 'rev', tostring(next_rev), 'val', ARGV[4])
if ARGV[6] ~= '' then
  redis.call('HSET', KEYS[1], 'exp', ARGV[6])
  redis.call('PEXPIREAT', KEYS[1], tonumber(ARGV[6]))
else
  redis.call('HDEL', KEYS[1], 'exp')
  redis.call('PERSIST', KEYS[1])
end
redis.call('ZADD', KEYS[2], 0, ARGV[2])
return 1`;

const LUA_GET_AND_DELETE = `-- sdd_kv:get_and_delete
local f = redis.call('HMGET', KEYS[1], 'pk', 'sk', 'rev', 'val', 'exp')
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
if not f[3] then return nil end
local exp = f[5] and tonumber(f[5]) or nil
if exp and exp <= tonumber(ARGV[2]) then return nil end
return { f[1], f[2], f[3], f[4], f[5] or '' }`;

const LUA_DELETE = `-- sdd_kv:delete
local d = redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
return d`;

const LUA_DELETE_IF_REV = `-- sdd_kv:delete_if_rev
local rev = redis.call('HGET', KEYS[1], 'rev')
if not rev or tonumber(rev) ~= tonumber(ARGV[2]) then return 0 end
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
return 1`;

const LUA_QUERY_RANGE = `-- sdd_kv:query_range
local limit = tonumber(ARGV[5])
local now = tonumber(ARGV[6])
local out = {}
if limit <= 0 then return out end
local batch = math.min(256, math.max(limit * 2, 32))
local max_scan = math.max(limit * 8, 512)
local offset = 0
local scanned = 0
while #out < limit and scanned < max_scan do
  local sks
  if ARGV[4] == '1' then
    sks = redis.call('ZRANGEBYLEX', KEYS[1], ARGV[2], ARGV[3], 'LIMIT', offset, batch)
  else
    sks = redis.call('ZREVRANGEBYLEX', KEYS[1], ARGV[3], ARGV[2], 'LIMIT', offset, batch)
  end
  if #sks == 0 then break end
  local removed = 0
  for _, sk in ipairs(sks) do
    scanned = scanned + 1
    local ik = ARGV[1] .. sk
    local f = redis.call('HMGET', ik, 'pk', 'sk', 'rev', 'val', 'exp')
    if not f[3] then
      redis.call('ZREM', KEYS[1], sk)
      removed = removed + 1
    else
      local exp = f[5] and tonumber(f[5]) or nil
      if exp and exp <= now then
        redis.call('DEL', ik)
        redis.call('ZREM', KEYS[1], sk)
        removed = removed + 1
      else
        table.insert(out, { f[1], f[2], f[3], f[4], f[5] or '' })
        if #out >= limit then break end
      end
    end
  end
  if #sks < batch then break end
  offset = offset + (#sks - removed)
end
return out`;

const LUA_ATOMIC_ADD_BOUNDED = `-- sdd_kv:atomic_add_bounded
local cur = redis.call('HMGET', KEYS[1], 'rev', 'val', 'exp')
local now = tonumber(ARGV[6])
local cur_rev = 0
local cur_val = 0
if cur[1] then
  local exp = cur[3] and tonumber(cur[3]) or nil
  if not exp or exp > now then
    cur_rev = tonumber(cur[1]) or 0
    if cur[2] then
      local m = string.match(cur[2], '"value"%s*:%s*(-?%d+)')
      if m then cur_val = tonumber(m) or 0 end
    end
  end
end
local next_val = cur_val + tonumber(ARGV[3])
if next_val < tonumber(ARGV[4]) or next_val > tonumber(ARGV[5]) then
  return nil
end
local next_rev = cur_rev + 1
redis.call('HSET', KEYS[1], 'pk', ARGV[1], 'sk', ARGV[2], 'rev', tostring(next_rev), 'val', '{"value":' .. tostring(next_val) .. '}')
if ARGV[7] ~= '' then
  redis.call('HSET', KEYS[1], 'exp', ARGV[7])
  redis.call('PEXPIREAT', KEYS[1], tonumber(ARGV[7]))
else
  redis.call('HDEL', KEYS[1], 'exp')
  redis.call('PERSIST', KEYS[1])
end
redis.call('ZADD', KEYS[2], 0, ARGV[2])
return tostring(next_val)`;

function encodePkB64u(pk: string): string {
  return Buffer.from(pk, 'utf8').toString('base64url');
}

function encodeRespCommand(args: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`, 'ascii')];
  for (const arg of args) {
    const buf = Buffer.from(arg, 'utf8');
    parts.push(Buffer.from(`$${buf.byteLength}\r\n`, 'ascii'), buf, Buffer.from('\r\n', 'ascii'));
  }
  return Buffer.concat(parts);
}

function tryParseResp(buf: Buffer, offset = 0): { value: RespValue; nextOffset: number } | { error: string; nextOffset: number } | null {
  if (offset >= buf.byteLength) return null;
  const crlf = buf.indexOf('\r\n', offset);
  if (crlf === -1) return null;
  const prefix = buf[offset];
  const line = buf.subarray(offset + 1, crlf).toString('utf8');
  const afterLine = crlf + 2;

  if (prefix === 43 /* + */) {
    return { value: line, nextOffset: afterLine };
  }
  if (prefix === 45 /* - */) {
    return { error: line, nextOffset: afterLine };
  }
  if (prefix === 58 /* : */) {
    return { value: Number.parseInt(line, 10), nextOffset: afterLine };
  }
  if (prefix === 36 /* $ */) {
    const len = Number.parseInt(line, 10);
    if (len < 0) return { value: null, nextOffset: afterLine };
    if (buf.byteLength < afterLine + len + 2) return null;
    const str = buf.subarray(afterLine, afterLine + len).toString('utf8');
    return { value: str, nextOffset: afterLine + len + 2 };
  }
  if (prefix === 42 /* * */) {
    const count = Number.parseInt(line, 10);
    if (count < 0) return { value: null, nextOffset: afterLine };
    const arr: RespValue[] = [];
    let cursor = afterLine;
    for (let i = 0; i < count; i++) {
      const parsed = tryParseResp(buf, cursor);
      if (!parsed) return null;
      if ('error' in parsed) return parsed;
      arr.push(parsed.value);
      cursor = parsed.nextOffset;
    }
    return { value: arr, nextOffset: cursor };
  }
  return { error: `Unknown RESP prefix byte ${prefix}`, nextOffset: afterLine };
}

class MinimalRespClient {
  private readonly host: string;
  private readonly port: number;
  private readonly useTls: boolean;
  private readonly username?: string;
  private readonly password?: string;
  private readonly db?: number;
  private readonly timeoutMs: number;
  private socket: Socket | TLSSocket | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private chain: Promise<unknown> = Promise.resolve();
  private waiter: { resolve: (v: RespValue) => void; reject: (e: Error) => void } | null = null;

  constructor(options: ValkeyKvOptions) {
    const parsed = new URL(options.url);
    this.useTls = parsed.protocol === 'rediss:' || parsed.protocol === 'valkeys:';
    this.host = parsed.hostname || '127.0.0.1';
    this.port = parsed.port ? Number.parseInt(parsed.port, 10) : 6379;
    this.username = options.username ?? (parsed.username ? decodeURIComponent(parsed.username) : undefined);
    this.password = options.password ?? (parsed.password ? decodeURIComponent(parsed.password) : undefined);
    const dbStr = parsed.pathname.replace(/^\/+/, '');
    this.db = dbStr ? Number.parseInt(dbStr, 10) : undefined;
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  private resetSocket(err?: Error): void {
    const s = this.socket;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w.reject(err ?? new Error('Valkey connection closed'));
    }
    if (s && !s.destroyed) {
      s.destroy();
    }
  }

  private drainBuffer(): void {
    while (this.waiter) {
      const parsed = tryParseResp(this.buffer, 0);
      if (!parsed) return;
      this.buffer = this.buffer.subarray(parsed.nextOffset);
      const w = this.waiter;
      this.waiter = null;
      if ('error' in parsed) {
        w.reject(new Error(`Valkey error: ${parsed.error}`));
      } else {
        w.resolve(parsed.value);
      }
    }
  }

  private async ensureConnected(): Promise<Socket | TLSSocket> {
    if (this.socket && !this.socket.destroyed) return this.socket;
    const sock: Socket | TLSSocket = await new Promise((resolve, reject) => {
      const s = this.useTls
        ? createTlsConnection({ host: this.host, port: this.port, servername: this.host })
        : createNetConnection({ host: this.host, port: this.port });
      s.setNoDelay(true);
      s.setTimeout(this.timeoutMs);
      const onError = (err: Error) => {
        s.destroy();
        reject(err);
      };
      s.once('error', onError);
      s.once(this.useTls ? 'secureConnect' : 'connect', () => {
        s.off('error', onError);
        resolve(s);
      });
    });
    this.socket = sock;
    this.buffer = Buffer.alloc(0);
    sock.on('data', (chunk: Buffer) => {
      this.buffer = this.buffer.byteLength === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
      this.drainBuffer();
    });
    sock.on('error', (err) => this.resetSocket(err));
    sock.on('close', () => this.resetSocket());
    sock.on('timeout', () => this.resetSocket(new Error('Valkey socket timeout')));

    if (this.password) {
      const authArgs = this.username ? ['AUTH', this.username, this.password] : ['AUTH', this.password];
      await this.sendRaw(sock, authArgs);
    }
    if (this.db !== undefined && Number.isFinite(this.db) && this.db > 0) {
      await this.sendRaw(sock, ['SELECT', String(this.db)]);
    }
    return sock;
  }

  private sendRaw(sock: Socket | TLSSocket, args: string[]): Promise<RespValue> {
    return new Promise((resolve, reject) => {
      this.waiter = { resolve, reject };
      sock.write(encodeRespCommand(args), (err) => {
        if (err) this.resetSocket(err);
      });
    });
  }

  command(args: string[]): Promise<RespValue> {
    const run = async (): Promise<RespValue> => {
      const sock = await this.ensureConnected();
      return this.sendRaw(sock, args);
    };
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => {});
    return next;
  }

  close(): void {
    this.resetSocket();
  }
}

function decodeLuaItem(raw: RespValue): KvItem | null {
  if (!Array.isArray(raw) || raw.length < 4) return null;
  const pk = raw[0];
  const sk = raw[1];
  const revRaw = raw[2];
  const value = raw[3];
  const expRaw = raw[4];
  if (typeof pk !== 'string' || typeof sk !== 'string' || typeof value !== 'string') return null;
  const rev = typeof revRaw === 'number' ? revRaw : Number.parseInt(String(revRaw), 10);
  if (!Number.isFinite(rev) || rev < 1) return null;
  const expiresAtMs =
    typeof expRaw === 'string' && expRaw.length > 0 ? Number.parseInt(expRaw, 10) : undefined;
  return {
    pk,
    sk,
    rev,
    value,
    ...(expiresAtMs !== undefined && Number.isFinite(expiresAtMs) ? { expiresAtMs } : {}),
  };
}

export function valkeyOptionsFromEnv(env: Record<string, unknown>): ValkeyKvOptions | null {
  const url =
    (typeof env.VALKEY_URL === 'string' && env.VALKEY_URL.trim()) ||
    (typeof env.REDIS_URL === 'string' && env.REDIS_URL.trim()) ||
    '';
  if (!url) return null;
  const password =
    (typeof env.VALKEY_PASSWORD === 'string' && env.VALKEY_PASSWORD.trim()) ||
    (typeof env.REDIS_PASSWORD === 'string' && env.REDIS_PASSWORD.trim()) ||
    undefined;
  const username =
    (typeof env.VALKEY_USERNAME === 'string' && env.VALKEY_USERNAME.trim()) ||
    (typeof env.REDIS_USERNAME === 'string' && env.REDIS_USERNAME.trim()) ||
    undefined;
  const keyPrefix =
    (typeof env.VALKEY_KEY_PREFIX === 'string' && env.VALKEY_KEY_PREFIX.trim()) || 'sdd_kv';
  return { url, password, username, keyPrefix };
}

export function createValkeyKvBackend(options: ValkeyKvOptions): KvBackend & { close(): void } {
  const client = new MinimalRespClient(options);
  const prefix = (options.keyPrefix ?? 'sdd_kv').replace(/:+$/, '');

  const itemPrefixFor = (pk: string) => `${prefix}:i:${encodePkB64u(pk)}:`;
  const itemKeyFor = (pk: string, sk: string) => `${itemPrefixFor(pk)}${sk}`;
  const idxKeyFor = (pk: string) => `${prefix}:x:${encodePkB64u(pk)}`;

  return {
    async get(pk, sk, nowMs) {
      const res = await client.command([
        'EVAL',
        LUA_GET,
        '2',
        itemKeyFor(pk, sk),
        idxKeyFor(pk),
        sk,
        String(Math.floor(nowMs)),
      ]);
      return decodeLuaItem(res);
    },

    async putIfAbsent(pk, sk, value, nowMs, expiresAtMs) {
      const expStr =
        expiresAtMs !== undefined && Number.isFinite(expiresAtMs)
          ? String(Math.max(0, Math.floor(expiresAtMs)))
          : '';
      const res = await client.command([
        'EVAL',
        LUA_PUT_IF_ABSENT,
        '2',
        itemKeyFor(pk, sk),
        idxKeyFor(pk),
        pk,
        sk,
        value,
        String(Math.floor(nowMs)),
        expStr,
      ]);
      return res === 1;
    },

    async compareAndSwap(pk, sk, expectedRev, value, nowMs, expiresAtMs) {
      const expStr =
        expiresAtMs !== undefined && Number.isFinite(expiresAtMs)
          ? String(Math.max(0, Math.floor(expiresAtMs)))
          : '';
      const res = await client.command([
        'EVAL',
        LUA_CAS,
        '2',
        itemKeyFor(pk, sk),
        idxKeyFor(pk),
        pk,
        sk,
        String(Math.floor(expectedRev)),
        value,
        String(Math.floor(nowMs)),
        expStr,
      ]);
      return res === 1;
    },

    async getAndDelete(pk, sk, nowMs) {
      const res = await client.command([
        'EVAL',
        LUA_GET_AND_DELETE,
        '2',
        itemKeyFor(pk, sk),
        idxKeyFor(pk),
        sk,
        String(Math.floor(nowMs)),
      ]);
      return decodeLuaItem(res);
    },

    async delete(pk, sk) {
      const res = await client.command(['EVAL', LUA_DELETE, '2', itemKeyFor(pk, sk), idxKeyFor(pk), sk]);
      return typeof res === 'number' && res > 0;
    },

    async deleteIfRev(pk, sk, expectedRev) {
      const res = await client.command([
        'EVAL',
        LUA_DELETE_IF_REV,
        '2',
        itemKeyFor(pk, sk),
        idxKeyFor(pk),
        sk,
        String(Math.floor(expectedRev)),
      ]);
      return res === 1;
    },

    async queryRange(pk, opts: KvRangeOptions, nowMs) {
      const useGt = opts.gtSk !== undefined && (opts.gteSk === undefined || opts.gtSk >= opts.gteSk);
      const minBound = useGt
        ? `(${opts.gtSk}`
        : opts.gteSk !== undefined
          ? `[${opts.gteSk}`
          : '-';
      const maxBound = opts.lteSk !== undefined ? `[${opts.lteSk}` : '+';
      const ascFlag = opts.ascending !== false ? '1' : '0';
      const res = await client.command([
        'EVAL',
        LUA_QUERY_RANGE,
        '1',
        idxKeyFor(pk),
        itemPrefixFor(pk),
        minBound,
        maxBound,
        ascFlag,
        String(opts.limit),
        String(Math.floor(nowMs)),
      ]);
      if (!Array.isArray(res)) return [];
      const out: KvItem[] = [];
      for (const row of res) {
        const item = decodeLuaItem(row);
        if (item) out.push(item);
      }
      return out;
    },

    async atomicAddBounded(pk, sk, delta, min, max, nowMs, expiresAtMs) {
      const expStr =
        expiresAtMs !== undefined && Number.isFinite(expiresAtMs)
          ? String(Math.max(0, Math.floor(expiresAtMs)))
          : '';
      const res = await client.command([
        'EVAL',
        LUA_ATOMIC_ADD_BOUNDED,
        '2',
        itemKeyFor(pk, sk),
        idxKeyFor(pk),
        pk,
        sk,
        String(Math.trunc(delta)),
        String(Math.trunc(min)),
        String(Math.trunc(max)),
        String(Math.floor(nowMs)),
        expStr,
      ]);
      if (res === null || res === undefined) return { ok: false };
      const parsed = typeof res === 'number' ? res : Number.parseInt(String(res), 10);
      return Number.isFinite(parsed) ? { ok: true, value: parsed } : { ok: false };
    },

    close() {
      client.close();
    },
  };
}
