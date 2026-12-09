// SPDX-License-Identifier: MIT OR Apache-2.0
//! Valkey (Redis-compatible) RESP2 + Lua `KvBackend` for Sakura Cloud, VPS, and on-prem
//! deployments with native plain TCP (`valkey://`/`redis://`) and Rustls TLS
//! (`valkeys://`/`rediss://`) support. Byte-compatible with `worker/valkey-kv.ts`.

use async_trait::async_trait;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, ServerName};
use send_relay_core::kvs::{KvBackend, KvItem, KvRangeOptions};
use send_relay_core::store::StoreError;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use url::Url;

const LUA_GET: &str = "-- sdd_kv:get
local f = redis.call('HMGET', KEYS[1], 'pk', 'sk', 'rev', 'val', 'exp')
if not f[3] then return nil end
local exp = f[5] and tonumber(f[5]) or nil
if exp and exp <= tonumber(ARGV[2]) then
  redis.call('DEL', KEYS[1])
  redis.call('ZREM', KEYS[2], ARGV[1])
  return nil
end
return { f[1], f[2], f[3], f[4], f[5] or '' }";

const LUA_PUT_IF_ABSENT: &str = "-- sdd_kv:put_if_absent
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
return 1";

const LUA_CAS: &str = "-- sdd_kv:cas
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
return 1";

const LUA_GET_AND_DELETE: &str = "-- sdd_kv:get_and_delete
local f = redis.call('HMGET', KEYS[1], 'pk', 'sk', 'rev', 'val', 'exp')
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
if not f[3] then return nil end
local exp = f[5] and tonumber(f[5]) or nil
if exp and exp <= tonumber(ARGV[2]) then return nil end
return { f[1], f[2], f[3], f[4], f[5] or '' }";

const LUA_DELETE: &str = "-- sdd_kv:delete
local d = redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
return d";

const LUA_DELETE_IF_REV: &str = "-- sdd_kv:delete_if_rev
local rev = redis.call('HGET', KEYS[1], 'rev')
if not rev or tonumber(rev) ~= tonumber(ARGV[2]) then return 0 end
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
return 1";

const LUA_QUERY_RANGE: &str = "-- sdd_kv:query_range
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
return out";

const LUA_ATOMIC_ADD_BOUNDED: &str = "-- sdd_kv:atomic_add_bounded
local cur = redis.call('HMGET', KEYS[1], 'rev', 'val', 'exp')
local now = tonumber(ARGV[6])
local cur_rev = 0
local cur_val = 0
if cur[1] then
  local exp = cur[3] and tonumber(cur[3]) or nil
  if not exp or exp > now then
    cur_rev = tonumber(cur[1]) or 0
    if cur[2] then
      local m = string.match(cur[2], '\"value\"%s*:%s*(-?%d+)')
      if m then cur_val = tonumber(m) or 0 end
    end
  end
end
local next_val = cur_val + tonumber(ARGV[3])
if next_val < tonumber(ARGV[4]) or next_val > tonumber(ARGV[5]) then
  return nil
end
local next_rev = cur_rev + 1
redis.call('HSET', KEYS[1], 'pk', ARGV[1], 'sk', ARGV[2], 'rev', tostring(next_rev), 'val', '{\"value\":' .. tostring(next_val) .. '}')
if ARGV[7] ~= '' then
  redis.call('HSET', KEYS[1], 'exp', ARGV[7])
  redis.call('PEXPIREAT', KEYS[1], tonumber(ARGV[7]))
else
  redis.call('HDEL', KEYS[1], 'exp')
  redis.call('PERSIST', KEYS[1])
end
redis.call('ZADD', KEYS[2], 0, ARGV[2])
return tostring(next_val)";

const MAX_RESP_BULK_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESP_ARRAY_LEN: usize = 10_000;
const MAX_RESP_DEPTH: usize = 8;
const VALKEY_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct ValkeyKvConfig {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub key_prefix: String,
    pub ca_cert_pem: Option<String>,
}

impl ValkeyKvConfig {
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("VALKEY_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("REDIS_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })?;
        let password = std::env::var("VALKEY_PASSWORD")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("REDIS_PASSWORD")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        let username = std::env::var("VALKEY_USERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("REDIS_USERNAME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        let key_prefix = std::env::var("VALKEY_KEY_PREFIX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "sdd_kv".into());
        let ca_cert_pem = std::env::var("VALKEY_CA_CERT_PEM")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("REDIS_CA_CERT_PEM")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        Some(Self {
            url: url.trim().to_owned(),
            username,
            password,
            key_prefix: key_prefix.trim_end_matches(':').to_owned(),
            ca_cert_pem,
        })
    }
}

#[derive(Debug, Clone)]
enum RespValue {
    Simple(String),
    Int(i64),
    Bulk(String),
    Null,
    Array(Vec<RespValue>),
}

fn encode_resp_command(args: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_crlf_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<String, StoreError> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|e| StoreError::Internal(format!("Valkey read line failed: {e}")))?;
    if n == 0 {
        return Err(StoreError::Internal("Valkey unexpected EOF".into()));
    }
    if line.len() > 64 * 1024 {
        return Err(StoreError::Internal("Valkey RESP line too long".into()));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

async fn read_resp<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<RespValue, StoreError> {
    read_resp_depth(reader, 0).await
}

async fn read_resp_depth<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    depth: usize,
) -> Result<RespValue, StoreError> {
    if depth > MAX_RESP_DEPTH {
        return Err(StoreError::Internal(
            "Valkey RESP nesting depth exceeded".into(),
        ));
    }
    let line = read_crlf_line(reader).await?;
    let mut chars = line.chars();
    let Some(prefix) = chars.next() else {
        return Err(StoreError::Internal("Valkey empty RESP line".into()));
    };
    let rest = chars.as_str();
    match prefix {
        '+' => Ok(RespValue::Simple(rest.to_owned())),
        '-' => Err(StoreError::Internal(format!("Valkey error: {rest}"))),
        ':' => {
            let n: i64 = rest
                .parse()
                .map_err(|e| StoreError::Internal(format!("Valkey int parse: {e}")))?;
            Ok(RespValue::Int(n))
        }
        '$' => {
            let len: i64 = rest
                .parse()
                .map_err(|e| StoreError::Internal(format!("Valkey bulk len: {e}")))?;
            if len < 0 {
                return Ok(RespValue::Null);
            }
            let len_usize = usize::try_from(len)
                .map_err(|_| StoreError::Internal("Valkey bulk len overflow".into()))?;
            if len_usize > MAX_RESP_BULK_BYTES {
                return Err(StoreError::Internal(
                    "Valkey RESP bulk string exceeds maximum size".into(),
                ));
            }
            let mut buf = vec![0u8; len_usize + 2];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| StoreError::Internal(format!("Valkey bulk read: {e}")))?;
            buf.truncate(len_usize);
            let s = String::from_utf8(buf)
                .map_err(|e| StoreError::Internal(format!("Valkey utf8: {e}")))?;
            Ok(RespValue::Bulk(s))
        }
        '*' => {
            let count: i64 = rest
                .parse()
                .map_err(|e| StoreError::Internal(format!("Valkey array len: {e}")))?;
            if count < 0 {
                return Ok(RespValue::Null);
            }
            let count_usize = usize::try_from(count)
                .map_err(|_| StoreError::Internal("Valkey array len overflow".into()))?;
            if count_usize > MAX_RESP_ARRAY_LEN {
                return Err(StoreError::Internal(
                    "Valkey RESP array exceeds maximum length".into(),
                ));
            }
            let mut items = Vec::with_capacity(count_usize.min(256));
            for _ in 0..count_usize {
                items.push(Box::pin(read_resp_depth(reader, depth + 1)).await?);
            }
            Ok(RespValue::Array(items))
        }
        other => Err(StoreError::Internal(format!(
            "Valkey unknown RESP prefix '{other}'"
        ))),
    }
}

enum ValkeyStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ValkeyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ValkeyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, StoreError> {
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if t == "-----END CERTIFICATE-----" {
            in_block = false;
            let der = Base64::decode_vec(&b64)
                .map_err(|e| StoreError::Internal(format!("invalid Valkey CA PEM: {e}")))?;
            certs.push(CertificateDer::from(der));
        } else if in_block {
            b64.push_str(t);
        }
    }
    if certs.is_empty() {
        return Err(StoreError::Internal(
            "VALKEY_CA_CERT_PEM contained no CERTIFICATE blocks".into(),
        ));
    }
    Ok(certs)
}

fn build_tls_connector(ca_cert_pem: Option<&str>) -> Result<TlsConnector, StoreError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_cert_pem {
        for cert in parse_pem_certs(pem)? {
            roots
                .add(cert)
                .map_err(|e| StoreError::Internal(format!("invalid Valkey CA cert: {e}")))?;
        }
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| StoreError::Internal(format!("Valkey TLS config error: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

struct ParsedConn {
    host: String,
    addr: String,
    tls: Option<TlsConnector>,
    username: Option<String>,
    password: Option<String>,
    db: Option<u32>,
}

pub struct ValkeyKvBackend {
    conn_info: ParsedConn,
    prefix: String,
    stream: Arc<Mutex<Option<BufReader<ValkeyStream>>>>,
}

fn pct_decode_url_part(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_owned())
}

impl ValkeyKvBackend {
    pub fn new(config: ValkeyKvConfig) -> Result<Self, StoreError> {
        let parsed = Url::parse(&config.url)
            .map_err(|e| StoreError::Internal(format!("invalid VALKEY_URL: {e}")))?;
        let scheme = parsed.scheme();
        let use_tls = match scheme {
            "valkey" | "redis" => false,
            "valkeys" | "rediss" => true,
            other => {
                return Err(StoreError::Internal(format!(
                    "unsupported Valkey URL scheme '{other}'"
                )));
            }
        };
        let tls = if use_tls {
            Some(build_tls_connector(config.ca_cert_pem.as_deref())?)
        } else {
            None
        };
        let host = parsed.host_str().unwrap_or("127.0.0.1").to_owned();
        let port = parsed.port().unwrap_or(6379);
        let username = config.username.or_else(|| {
            let u = parsed.username();
            (!u.is_empty()).then(|| pct_decode_url_part(u))
        });
        let password = config
            .password
            .or_else(|| parsed.password().map(pct_decode_url_part));
        let db = parsed
            .path()
            .trim_start_matches('/')
            .parse::<u32>()
            .ok()
            .filter(|&n| n > 0);
        Ok(Self {
            conn_info: ParsedConn {
                addr: format!("{host}:{port}"),
                host,
                tls,
                username,
                password,
                db,
            },
            prefix: config.key_prefix,
            stream: Arc::new(Mutex::new(None)),
        })
    }

    fn item_prefix(&self, pk: &str) -> String {
        format!(
            "{}:i:{}:",
            self.prefix,
            Base64UrlUnpadded::encode_string(pk.as_bytes())
        )
    }

    fn item_key(&self, pk: &str, sk: &str) -> String {
        format!("{}{sk}", self.item_prefix(pk))
    }

    fn idx_key(&self, pk: &str) -> String {
        format!(
            "{}:x:{}",
            self.prefix,
            Base64UrlUnpadded::encode_string(pk.as_bytes())
        )
    }

    async fn command(&self, args: &[&str]) -> Result<RespValue, StoreError> {
        let mut guard = self.stream.lock().await;
        if guard.is_none() {
            let tcp =
                tokio::time::timeout(VALKEY_IO_TIMEOUT, TcpStream::connect(&self.conn_info.addr))
                    .await
                    .map_err(|_| StoreError::Internal("Valkey connect timed out".into()))?
                    .map_err(|e| StoreError::Internal(format!("Valkey connect failed: {e}")))?;
            let _ = tcp.set_nodelay(true);
            let io = if let Some(ref connector) = self.conn_info.tls {
                let server_name = ServerName::try_from(self.conn_info.host.clone())
                    .map_err(|e| StoreError::Internal(format!("invalid Valkey TLS host: {e}")))?;
                let tls_stream =
                    tokio::time::timeout(VALKEY_IO_TIMEOUT, connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| StoreError::Internal("Valkey TLS handshake timed out".into()))?
                        .map_err(|e| {
                            StoreError::Internal(format!("Valkey TLS handshake failed: {e}"))
                        })?;
                ValkeyStream::Tls(Box::new(tls_stream))
            } else {
                ValkeyStream::Plain(tcp)
            };
            let mut reader = BufReader::new(io);
            if let Some(ref pass) = self.conn_info.password {
                let auth_cmd = match self.conn_info.username {
                    Some(ref user) => encode_resp_command(&["AUTH", user, pass]),
                    None => encode_resp_command(&["AUTH", pass]),
                };
                tokio::time::timeout(VALKEY_IO_TIMEOUT, async {
                    reader
                        .get_mut()
                        .write_all(&auth_cmd)
                        .await
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    reader
                        .get_mut()
                        .flush()
                        .await
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    read_resp(&mut reader).await
                })
                .await
                .map_err(|_| StoreError::Internal("Valkey AUTH timed out".into()))??;
            }
            if let Some(db) = self.conn_info.db {
                let db_s = db.to_string();
                let sel = encode_resp_command(&["SELECT", &db_s]);
                tokio::time::timeout(VALKEY_IO_TIMEOUT, async {
                    reader
                        .get_mut()
                        .write_all(&sel)
                        .await
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    reader
                        .get_mut()
                        .flush()
                        .await
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    read_resp(&mut reader).await
                })
                .await
                .map_err(|_| StoreError::Internal("Valkey SELECT timed out".into()))??;
            }
            *guard = Some(reader);
        }
        let reader = guard.as_mut().unwrap();
        let encoded = encode_resp_command(args);
        let res = tokio::time::timeout(VALKEY_IO_TIMEOUT, async {
            reader
                .get_mut()
                .write_all(&encoded)
                .await
                .map_err(|e| StoreError::Internal(format!("Valkey write failed: {e}")))?;
            reader
                .get_mut()
                .flush()
                .await
                .map_err(|e| StoreError::Internal(format!("Valkey flush failed: {e}")))?;
            read_resp(reader).await
        })
        .await;
        match res {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                *guard = None;
                Err(e)
            }
            Err(_) => {
                *guard = None;
                Err(StoreError::Internal("Valkey command timed out".into()))
            }
        }
    }
}

fn resp_as_str(v: &RespValue) -> Option<&str> {
    match v {
        RespValue::Bulk(s) | RespValue::Simple(s) => Some(s.as_str()),
        _ => None,
    }
}

fn decode_lua_item(val: &RespValue) -> Option<KvItem> {
    let RespValue::Array(arr) = val else {
        return None;
    };
    if arr.len() < 4 {
        return None;
    }
    let pk = resp_as_str(&arr[0])?.to_owned();
    let sk = resp_as_str(&arr[1])?.to_owned();
    let rev: u64 = match &arr[2] {
        RespValue::Int(n) if *n >= 1 => *n as u64,
        other => resp_as_str(other)?.parse().ok()?,
    };
    if rev < 1 {
        return None;
    }
    let value = resp_as_str(&arr[3])?.to_owned();
    let expires_at_ms = arr
        .get(4)
        .and_then(resp_as_str)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok());
    Some(KvItem {
        pk,
        sk,
        rev,
        value,
        expires_at_ms,
    })
}

#[async_trait]
impl KvBackend for ValkeyKvBackend {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let now_s = now_ms.to_string();
        let res = self
            .command(&["EVAL", LUA_GET, "2", &ik, &xk, sk, &now_s])
            .await?;
        Ok(decode_lua_item(&res))
    }

    async fn put_if_absent(
        &self,
        pk: &str,
        sk: &str,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let now_s = now_ms.to_string();
        let exp_s = expires_at_ms.map_or_else(String::new, |v| v.to_string());
        let res = self
            .command(&[
                "EVAL",
                LUA_PUT_IF_ABSENT,
                "2",
                &ik,
                &xk,
                pk,
                sk,
                value,
                &now_s,
                &exp_s,
            ])
            .await?;
        Ok(matches!(res, RespValue::Int(1)))
    }

    async fn compare_and_swap(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let exp_rev_s = expected_rev.to_string();
        let now_s = now_ms.to_string();
        let exp_s = expires_at_ms.map_or_else(String::new, |v| v.to_string());
        let res = self
            .command(&[
                "EVAL", LUA_CAS, "2", &ik, &xk, pk, sk, &exp_rev_s, value, &now_s, &exp_s,
            ])
            .await?;
        Ok(matches!(res, RespValue::Int(1)))
    }

    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let now_s = now_ms.to_string();
        let res = self
            .command(&["EVAL", LUA_GET_AND_DELETE, "2", &ik, &xk, sk, &now_s])
            .await?;
        Ok(decode_lua_item(&res))
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let res = self
            .command(&["EVAL", LUA_DELETE, "2", &ik, &xk, sk])
            .await?;
        Ok(matches!(res, RespValue::Int(n) if n > 0))
    }

    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let exp_rev_s = expected_rev.to_string();
        let res = self
            .command(&["EVAL", LUA_DELETE_IF_REV, "2", &ik, &xk, sk, &exp_rev_s])
            .await?;
        Ok(matches!(res, RespValue::Int(1)))
    }

    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError> {
        let xk = self.idx_key(pk);
        let item_prefix = self.item_prefix(pk);
        // Pick the stricter lower bound when both gte_sk and gt_sk are provided (e.g. inbox since + cursor).
        let min_bound = match (opts.gte_sk.as_deref(), opts.gt_sk.as_deref()) {
            (Some(gte), Some(gt)) => {
                if gt >= gte {
                    format!("({gt}")
                } else {
                    format!("[{gte}")
                }
            }
            (Some(gte), None) => format!("[{gte}"),
            (None, Some(gt)) => format!("({gt}"),
            (None, None) => "-".into(),
        };
        let max_bound = opts
            .lte_sk
            .as_ref()
            .map_or_else(|| "+".into(), |lte| format!("[{lte}"));
        let asc_flag = if opts.ascending { "1" } else { "0" };
        let limit_s = opts.limit.to_string();
        let now_s = now_ms.to_string();
        let res = self
            .command(&[
                "EVAL",
                LUA_QUERY_RANGE,
                "1",
                &xk,
                &item_prefix,
                &min_bound,
                &max_bound,
                asc_flag,
                &limit_s,
                &now_s,
            ])
            .await?;
        let RespValue::Array(rows) = res else {
            return Ok(Vec::new());
        };
        Ok(rows.iter().filter_map(decode_lua_item).collect())
    }

    async fn atomic_add_bounded(
        &self,
        pk: &str,
        sk: &str,
        delta: i64,
        min: i64,
        max: i64,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<Option<i64>, StoreError> {
        let ik = self.item_key(pk, sk);
        let xk = self.idx_key(pk);
        let delta_s = delta.to_string();
        let min_s = min.to_string();
        let max_s = max.to_string();
        let now_s = now_ms.to_string();
        let exp_s = expires_at_ms.map_or_else(String::new, |v| v.to_string());
        let res = self
            .command(&[
                "EVAL",
                LUA_ATOMIC_ADD_BOUNDED,
                "2",
                &ik,
                &xk,
                pk,
                sk,
                &delta_s,
                &min_s,
                &max_s,
                &now_s,
                &exp_s,
            ])
            .await?;
        match res {
            RespValue::Null => Ok(None),
            RespValue::Int(n) => Ok(Some(n)),
            other => Ok(resp_as_str(&other).and_then(|s| s.parse::<i64>().ok())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct MockRow {
        pk: String,
        sk: String,
        rev: u64,
        val: String,
        exp: Option<u64>,
    }

    fn resp_bulk(s: &str) -> Vec<u8> {
        format!("${}\r\n{s}\r\n", s.len()).into_bytes()
    }

    fn resp_item_array(row: &MockRow) -> Vec<u8> {
        let mut out = b"*5\r\n".to_vec();
        out.extend_from_slice(&resp_bulk(&row.pk));
        out.extend_from_slice(&resp_bulk(&row.sk));
        out.extend_from_slice(&resp_bulk(&row.rev.to_string()));
        out.extend_from_slice(&resp_bulk(&row.val));
        out.extend_from_slice(&resp_bulk(
            &row.exp.map_or_else(String::new, |e| e.to_string()),
        ));
        out
    }

    #[tokio::test]
    async fn valkey_backend_full_kv_operations_against_mock_resp2_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let mut items: HashMap<String, MockRow> = HashMap::new();
            let mut idx: HashMap<String, BTreeSet<String>> = HashMap::new();
            while let Ok((socket, _)) = listener.accept().await {
                let mut reader = BufReader::new(socket);
                loop {
                    let Ok(RespValue::Array(args)) = read_resp(&mut reader).await else {
                        break;
                    };
                    let strs: Vec<&str> = args.iter().filter_map(resp_as_str).collect();
                    let reply: Vec<u8> = match strs.first().copied() {
                        Some("AUTH") | Some("SELECT") => b"+OK\r\n".to_vec(),
                        Some("EVAL") => {
                            let script = strs[1];
                            let nkeys: usize = strs[2].parse().unwrap();
                            let keys = &strs[3..3 + nkeys];
                            let argv = &strs[3 + nkeys..];
                            let op = script.lines().next().unwrap_or("");
                            match op {
                                "-- sdd_kv:get" => {
                                    let now: u64 = argv[1].parse().unwrap();
                                    match items.get(keys[0]) {
                                        Some(r) if r.exp.is_none_or(|e| e > now) => {
                                            resp_item_array(r)
                                        }
                                        _ => {
                                            items.remove(keys[0]);
                                            if let Some(s) = idx.get_mut(keys[1]) {
                                                s.remove(argv[0]);
                                            }
                                            b"$-1\r\n".to_vec()
                                        }
                                    }
                                }
                                "-- sdd_kv:put_if_absent" => {
                                    let now: u64 = argv[3].parse().unwrap();
                                    let live = items
                                        .get(keys[0])
                                        .is_some_and(|r| r.exp.is_none_or(|e| e > now));
                                    if live {
                                        b":0\r\n".to_vec()
                                    } else {
                                        let exp = argv[4].parse::<u64>().ok();
                                        items.insert(
                                            keys[0].to_owned(),
                                            MockRow {
                                                pk: argv[0].to_owned(),
                                                sk: argv[1].to_owned(),
                                                rev: 1,
                                                val: argv[2].to_owned(),
                                                exp,
                                            },
                                        );
                                        idx.entry(keys[1].to_owned())
                                            .or_default()
                                            .insert(argv[1].to_owned());
                                        b":1\r\n".to_vec()
                                    }
                                }
                                "-- sdd_kv:cas" => {
                                    let exp_rev: u64 = argv[2].parse().unwrap();
                                    let now: u64 = argv[4].parse().unwrap();
                                    let live_rev = items
                                        .get(keys[0])
                                        .filter(|r| r.exp.is_none_or(|e| e > now))
                                        .map(|r| r.rev);
                                    let next_rev = if exp_rev == 0 {
                                        if live_rev.is_some() { None } else { Some(1) }
                                    } else if live_rev == Some(exp_rev) {
                                        Some(exp_rev + 1)
                                    } else {
                                        None
                                    };
                                    if let Some(nr) = next_rev {
                                        let exp = argv[5].parse::<u64>().ok();
                                        items.insert(
                                            keys[0].to_owned(),
                                            MockRow {
                                                pk: argv[0].to_owned(),
                                                sk: argv[1].to_owned(),
                                                rev: nr,
                                                val: argv[3].to_owned(),
                                                exp,
                                            },
                                        );
                                        idx.entry(keys[1].to_owned())
                                            .or_default()
                                            .insert(argv[1].to_owned());
                                        b":1\r\n".to_vec()
                                    } else {
                                        b":0\r\n".to_vec()
                                    }
                                }
                                "-- sdd_kv:get_and_delete" => {
                                    let now: u64 = argv[1].parse().unwrap();
                                    let removed = items.remove(keys[0]);
                                    if let Some(s) = idx.get_mut(keys[1]) {
                                        s.remove(argv[0]);
                                    }
                                    match removed {
                                        Some(r) if r.exp.is_none_or(|e| e > now) => {
                                            resp_item_array(&r)
                                        }
                                        _ => b"$-1\r\n".to_vec(),
                                    }
                                }
                                "-- sdd_kv:delete" => {
                                    let removed = usize::from(items.remove(keys[0]).is_some());
                                    if let Some(s) = idx.get_mut(keys[1]) {
                                        s.remove(argv[0]);
                                    }
                                    format!(":{removed}\r\n").into_bytes()
                                }
                                "-- sdd_kv:delete_if_rev" => {
                                    let exp_rev: u64 = argv[1].parse().unwrap();
                                    if items.get(keys[0]).is_some_and(|r| r.rev == exp_rev) {
                                        items.remove(keys[0]);
                                        if let Some(s) = idx.get_mut(keys[1]) {
                                            s.remove(argv[0]);
                                        }
                                        b":1\r\n".to_vec()
                                    } else {
                                        b":0\r\n".to_vec()
                                    }
                                }
                                "-- sdd_kv:query_range" => {
                                    let item_prefix = argv[0];
                                    let min_b = argv[1];
                                    let max_b = argv[2];
                                    let asc = argv[3] == "1";
                                    let limit: usize = argv[4].parse().unwrap();
                                    let now: u64 = argv[5].parse().unwrap();
                                    let mut sks: Vec<String> = idx
                                        .get(keys[0])
                                        .into_iter()
                                        .flatten()
                                        .filter(|sk| {
                                            let lo_ok = if let Some(v) = min_b.strip_prefix('[') {
                                                sk.as_str() >= v
                                            } else if let Some(v) = min_b.strip_prefix('(') {
                                                sk.as_str() > v
                                            } else {
                                                true
                                            };
                                            let hi_ok = if let Some(v) = max_b.strip_prefix('[') {
                                                sk.as_str() <= v
                                            } else {
                                                true
                                            };
                                            lo_ok && hi_ok
                                        })
                                        .cloned()
                                        .collect();
                                    if !asc {
                                        sks.reverse();
                                    }
                                    let mut matched = Vec::new();
                                    for sk in sks {
                                        let ik = format!("{item_prefix}{sk}");
                                        if let Some(r) = items.get(&ik)
                                            && r.exp.is_none_or(|e| e > now)
                                        {
                                            matched.push(r.clone());
                                            if matched.len() >= limit {
                                                break;
                                            }
                                        }
                                    }
                                    let mut out = format!("*{}\r\n", matched.len()).into_bytes();
                                    for r in matched {
                                        out.extend_from_slice(&resp_item_array(&r));
                                    }
                                    out
                                }
                                "-- sdd_kv:atomic_add_bounded" => {
                                    let delta: i64 = argv[2].parse().unwrap();
                                    let min_v: i64 = argv[3].parse().unwrap();
                                    let max_v: i64 = argv[4].parse().unwrap();
                                    let now: u64 = argv[5].parse().unwrap();
                                    let (cur_rev, cur_val) = match items.get(keys[0]) {
                                        Some(r) if r.exp.is_none_or(|e| e > now) => {
                                            let v: serde_json::Value =
                                                serde_json::from_str(&r.val).unwrap_or_default();
                                            (r.rev, v["value"].as_i64().unwrap_or(0))
                                        }
                                        _ => (0, 0),
                                    };
                                    let next_val = cur_val + delta;
                                    if next_val < min_v || next_val > max_v {
                                        b"$-1\r\n".to_vec()
                                    } else {
                                        let exp = argv[6].parse::<u64>().ok();
                                        items.insert(
                                            keys[0].to_owned(),
                                            MockRow {
                                                pk: argv[0].to_owned(),
                                                sk: argv[1].to_owned(),
                                                rev: cur_rev + 1,
                                                val: format!("{{\"value\":{next_val}}}"),
                                                exp,
                                            },
                                        );
                                        idx.entry(keys[1].to_owned())
                                            .or_default()
                                            .insert(argv[1].to_owned());
                                        resp_bulk(&next_val.to_string())
                                    }
                                }
                                _ => b"-ERR unknown script\r\n".to_vec(),
                            }
                        }
                        _ => b"-ERR unknown cmd\r\n".to_vec(),
                    };
                    if reader.get_mut().write_all(&reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        let kv = ValkeyKvBackend::new(ValkeyKvConfig {
            url: format!("valkey://:secret@{addr}/1"),
            username: None,
            password: None,
            key_prefix: "sdd_kv".into(),
            ca_cert_pem: None,
        })
        .unwrap();

        assert!(
            kv.put_if_absent("k1", "_", "v1", 1000, Some(2000))
                .await
                .unwrap()
        );
        assert!(
            !kv.put_if_absent("k1", "_", "v2", 1500, Some(3000))
                .await
                .unwrap()
        );
        assert_eq!(kv.get("k1", "_", 1500).await.unwrap().unwrap().value, "v1");
        assert!(kv.get("k1", "_", 2000).await.unwrap().is_none());
        assert!(
            kv.put_if_absent("k1", "_", "v2", 2000, Some(5000))
                .await
                .unwrap()
        );
        assert!(
            !kv.compare_and_swap("k1", "_", 99, "bad", 2500, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("k1", "_", 1, "v3", 2500, None)
                .await
                .unwrap()
        );
        assert_eq!(kv.get("k1", "_", 999_999).await.unwrap().unwrap().rev, 2);

        let popped = kv.get_and_delete("k1", "_", 3000).await.unwrap();
        assert_eq!(popped.unwrap().value, "v3");
        assert!(kv.get_and_delete("k1", "_", 3000).await.unwrap().is_none());

        assert!(
            kv.put_if_absent("p#1", "01", "a", 1000, None)
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("p#1", "02", "b", 1000, Some(1500))
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("p#1", "03", "c", 1000, None)
                .await
                .unwrap()
        );
        let rows = kv
            .query_range(
                "p#1",
                &KvRangeOptions {
                    gte_sk: Some("01".into()),
                    gt_sk: None,
                    lte_sk: Some("03".into()),
                    ascending: true,
                    limit: 10,
                },
                2000,
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].value, "a");
        assert_eq!(rows[1].value, "c");

        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 1, 0, 2, 1000, Some(5000))
                .await
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 1, 0, 2, 1000, Some(5000))
                .await
                .unwrap(),
            Some(2)
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 1, 0, 2, 1000, Some(5000))
                .await
                .unwrap(),
            None
        );

        assert!(!kv.delete_if_rev("p#1", "01", 99).await.unwrap());
        assert!(kv.delete_if_rev("p#1", "01", 1).await.unwrap());
        assert!(kv.delete("p#1", "03").await.unwrap());
        assert!(!kv.delete("p#1", "03").await.unwrap());
    }

    #[tokio::test]
    async fn valkey_backend_tls_valkeys_handshake_and_get() {
        use rustls::ServerConfig;
        use rustls_pki_types::PrivateKeyDer;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        // Ephemeral test-only CA + localhost leaf ECDSA P-256 chain (valid 100y).
        const TEST_CA_B64: &str = concat!(
            "MIIBmTCCAT+gAwIBAgIUX0HUq3c2qXGy6a/PAAOkXy9xfhIwCgYIKoZIzj0EAwIw",
            "GTEXMBUGA1UEAwwOVGVzdCBWYWxrZXkgQ0EwIBcNMjYxMjAzMTUyNjQzWhgPMjEy",
            "NjExMDkxNTI2NDNaMBkxFzAVBgNVBAMMDlRlc3QgVmFsa2V5IENBMFkwEwYHKoZI",
            "zj0CAQYIKoZIzj0DAQcDQgAEIJ47oR9LdLdfBEWY3owkRuQD6qwCC+ytk6N3M3yz",
            "GkEGYh7qSRnl7daddzTv994fWbRFgaf0GfTUWQi2qyonE6NjMGEwHQYDVR0OBBYE",
            "FJv6veLoxkyEP8qOGS5Wz3oqqcXDMB8GA1UdIwQYMBaAFJv6veLoxkyEP8qOGS5W",
            "z3oqqcXDMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49",
            "BAMCA0gAMEUCIGchvYGEhdV28n/+nfNLuU2nyuTaBtyLx+3l8CooFF7tAiEA4L/4",
            "n4dPXTQMSyNL9pETAaaq6o7ik6M2Jlrr0HBqGZw="
        );
        const TEST_LEAF_B64: &str = concat!(
            "MIIBxDCCAWqgAwIBAgIUPKh0bgELtSoJp5ogn8TqiB0Uqk0wCgYIKoZIzj0EAwIw",
            "GTEXMBUGA1UEAwwOVGVzdCBWYWxrZXkgQ0EwIBcNMjYxMjAzMTUyNjQzWhgPMjEy",
            "NjExMDkxNTI2NDNaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEG",
            "CCqGSM49AwEHA0IABJuogGW0Riu/QkG3uNd92yL6WVlYnpRfGwipTdvr9pBsNski",
            "Fujxpt7hvxkLgQfzOEY7hzAHzaSlaWo/kJnu+WyjgZIwgY8wDAYDVR0TAQH/BAIw",
            "ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMw",
            "EYIJbG9jYWxob3N0hwR/AAABMB0GA1UdDgQWBBTiRZpWVx0+/mOXLKn8nMCOQZ6X",
            "VjAfBgNVHSMEGDAWgBSb+r3i6MZMhD/KjhkuVs96KqnFwzAKBggqhkjOPQQDAgNI",
            "ADBFAiBSdQfou92/CHaoZYT1oQ+VgAHyMq8fgJ87Ci3Yil9YaAIhANfKeSBmScbO",
            "/2q0D76Xp533Ved8oGPAO9edZqdJS3oe"
        );
        const TEST_KEY_PKCS8_B64: &str = concat!(
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgzKXD/CghhTS28QaB",
            "naOIbuFk2mHYuSChr2x1RWswFzOhRANCAASbqIBltEYrv0JBt7jXfdsi+llZWJ6U",
            "XxsIqU3b6/aQbDbJIhbo8abe4b8ZC4EH8zhGO4cwB82kpWlqP5CZ7vls"
        );

        let leaf_der = CertificateDer::from(Base64::decode_vec(TEST_LEAF_B64).unwrap());
        let key_der = PrivateKeyDer::try_from(Base64::decode_vec(TEST_KEY_PKCS8_B64).unwrap())
            .expect("valid test PKCS#8 key");
        let server_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], key_der)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(tls) = acceptor.accept(tcp).await
            {
                let mut reader = BufReader::new(tls);
                while let Ok(RespValue::Array(args)) = read_resp(&mut reader).await {
                    let cmd = args
                        .first()
                        .and_then(resp_as_str)
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    let reply: Vec<u8> = match cmd.as_str() {
                        "AUTH" => b"+OK\r\n".to_vec(),
                        "EVAL" => {
                            let script = args.get(1).and_then(resp_as_str).unwrap_or("");
                            if script.starts_with("-- sdd_kv:get\n") {
                                b"*5\r\n$3\r\ntls\r\n$1\r\n_\r\n$1\r\n1\r\n$9\r\nencrypted\r\n$0\r\n\r\n".to_vec()
                            } else {
                                b":1\r\n".to_vec()
                            }
                        }
                        _ => b"-ERR unexpected\r\n".to_vec(),
                    };
                    if reader.get_mut().write_all(&reply).await.is_err()
                        || reader.get_mut().flush().await.is_err()
                    {
                        break;
                    }
                }
            }
        });

        let ca_pem =
            format!("-----BEGIN CERTIFICATE-----\n{TEST_CA_B64}\n-----END CERTIFICATE-----\n");
        let kv = ValkeyKvBackend::new(ValkeyKvConfig {
            url: format!("valkeys://:tlssecret@localhost:{port}"),
            username: None,
            password: None,
            key_prefix: "sdd_kv".into(),
            ca_cert_pem: Some(ca_pem),
        })
        .unwrap();

        let item = kv.get("tls", "_", 1000).await.unwrap().unwrap();
        assert_eq!(item.value, "encrypted");
        assert_eq!(item.rev, 1);
    }

    #[test]
    fn rustls_prefers_x25519_mlkem768_hybrid_kx() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(
            !provider.kx_groups.is_empty(),
            "rustls provider must have key exchange groups"
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "X25519MLKEM768 hybrid PQC key exchange must be the highest-priority TLS 1.3 group"
        );
    }
}
