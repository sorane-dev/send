// SPDX-License-Identifier: MIT OR Apache-2.0
//! OIDC and SET verification use separate, explicitly configured key sets.
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use send_relay_core::store::AccountSignal;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

#[derive(Clone, Deserialize)]
pub struct Receiver {
    issuer: String,
    audience: String,
    jwks: KeySet,
    stream_id: Option<String>,
    verification_state: Option<String>,
}
#[derive(Clone, Deserialize)]
struct KeySet {
    keys: Vec<Value>,
}

fn identifier(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
}
impl Receiver {
    pub fn parse(raw: &str) -> Option<Self> {
        let c: Self = serde_json::from_str(raw).ok()?;
        let u = url::Url::parse(&c.issuer).ok()?;
        (u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && !c.audience.trim().is_empty()
            && (1..=16).contains(&c.jwks.keys.len())
            && c.jwks.keys.iter().all(Value::is_object)
            && c.stream_id.as_deref().is_none_or(identifier)
            && c.verification_state
                .as_deref()
                .is_none_or(|s| c.stream_id.is_some() && identifier(s)))
        .then_some(c)
    }
}

pub type Issuers = HashMap<String, Vec<Value>>;
pub fn issuer_keys(raw: &str) -> Option<Issuers> {
    let map: Map<String, Value> = serde_json::from_str(raw).ok()?;
    map.into_iter()
        .map(|(name, v)| {
            let keys = match v {
                Value::Array(keys) => keys,
                Value::Object(_) => vec![v],
                _ => return None,
            };
            Some((name, keys))
        })
        .collect()
}
struct Token<'a> {
    header: Map<String, Value>,
    claims: Map<String, Value>,
    input: &'a str,
    sig: Vec<u8>,
}
impl<'a> Token<'a> {
    fn parse(jwt: &'a str) -> Option<Self> {
        let (input, sig) = jwt.rsplit_once('.')?;
        let (h, c) = input.split_once('.')?;
        let decode =
            |s: &str| serde_json::from_slice::<Map<String, Value>>(&B64::decode_vec(s).ok()?).ok();
        let header = decode(h)?;
        if header.contains_key("crit")
            || header.contains_key("b64")
            || header
                .get("kid")
                .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
            || !matches!(header.get("alg")?.as_str()?, "ES256" | "RS256")
        {
            return None;
        }
        Some(Self {
            header,
            claims: decode(c)?,
            input,
            sig: B64::decode_vec(sig).ok()?,
        })
    }
    fn verify(&self, keys: &[Value]) -> bool {
        let alg = &self.header["alg"];
        let kid = self.header.get("kid");
        let mut matched = keys.iter().filter(|k| {
            k.get("use").is_none_or(|v| v == "sig")
                && k.get("alg").is_none_or(|v| v == alg)
                && kid.is_none_or(|id| k.get("kid") == Some(id))
                && if alg == "ES256" {
                    k["kty"] == "EC" && k["crv"] == "P-256"
                } else {
                    k["kty"] == "RSA"
                }
        });
        if kid.is_none() && matched.clone().count() != 1 {
            return false;
        }
        matched.any(|k| {
            if alg == "ES256" {
                serde_json::from_value(k.clone()).is_ok_and(|key| {
                    send_crypto::cose::verify_es256_jwk(&key, self.input.as_bytes(), &self.sig)
                        .is_ok()
                })
            } else {
                use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
                let decode = |v: &Value| B64::decode_vec(v.as_str()?).ok();
                let (Some(n), Some(e)) = (decode(&k["n"]), decode(&k["e"])) else {
                    return false;
                };
                RsaPublicKeyComponents { n, e }
                    .verify(
                        &RSA_PKCS1_2048_8192_SHA256,
                        self.input.as_bytes(),
                        &self.sig,
                    )
                    .is_ok()
            }
        })
    }
}
pub(crate) fn oidc(
    jwt: &str,
    opts: &crate::router::RouterOptions,
    now: u64,
) -> Option<(String, Map<String, Value>)> {
    let token = Token::parse(jwt)?;
    let iss = token.claims.get("iss")?.as_str()?.to_owned();
    let fallback;
    let keys = if let Some(keys) = opts.oidc_keys.get(&iss) {
        keys
    } else {
        fallback = opts
            .trusted_issuer_jwks
            .get(&iss)?
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        &fallback
    };
    let exp = token.claims.get("exp")?.as_u64()?;
    if exp <= now
        || exp > 9007199254740991
        || token
            .claims
            .get("nbf")
            .is_some_and(|n| n.as_u64().is_none_or(|x| x > now + 60))
        || !token.verify(keys)
    {
        return None;
    }
    Some((iss, token.claims))
}

fn validate(
    body: &[u8],
    cfg: &Receiver,
    now: u64,
) -> Result<Option<(String, AccountSignal)>, &'static str> {
    let bad = "invalid_request";
    let t = Token::parse(std::str::from_utf8(body).map_err(|_| bad)?).ok_or(bad)?;
    let c = &t.claims;
    if !matches!(
        t.header.get("typ").and_then(Value::as_str),
        Some("secevent+jwt" | "application/secevent+jwt")
    ) || c.contains_key("exp")
        || c.contains_key("sub")
        || c.get("jti")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(bad);
    }
    let issued_at = c
        .get("iat")
        .and_then(Value::as_u64)
        .filter(|n| *n <= now + 60)
        .ok_or(bad)?;
    if c.get("iss").and_then(Value::as_str) != Some(&cfg.issuer) {
        return Err("invalid_issuer");
    }
    let aud = c.get("aud").ok_or("invalid_audience")?;
    if aud != &cfg.audience
        && !aud
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string) && a.iter().any(|x| x == &cfg.audience))
    {
        return Err("invalid_audience");
    }
    if !t.verify(&cfg.jwks.keys) {
        return Err("invalid_key");
    }
    let events = c
        .get("events")
        .and_then(Value::as_object)
        .filter(|e| !e.is_empty() && e.values().all(Value::is_object))
        .ok_or(bad)?;
    let id = c.get("sub_id").ok_or(bad)?;
    let format = id["format"].as_str().filter(|s| !s.is_empty()).ok_or(bad)?;
    if let Some(v) = events.get("https://schemas.openid.net/secevent/ssf/event-type/verification") {
        let stream = id["id"].as_str().filter(|s| identifier(s)).ok_or(bad)?;
        if format != "opaque" || cfg.stream_id.as_ref().is_some_and(|s| s != stream) {
            return Err(bad);
        }
        if let Some(state) = v.get("state")
            && (state.as_str().is_none_or(|s| !identifier(s))
                || cfg.stream_id.is_some() && state.as_str() != cfg.verification_state.as_deref())
        {
            return Err("invalid_state");
        }
    }
    let disabled =
        events.contains_key("https://schemas.openid.net/secevent/risc/event-type/account-disabled");
    let enabled =
        events.contains_key("https://schemas.openid.net/secevent/risc/event-type/account-enabled");
    if !disabled && !enabled {
        return Ok(None);
    }
    if disabled == enabled || format != "iss_sub" || id["iss"] != cfg.issuer {
        return Err(bad);
    }
    let sub = id["sub"].as_str().filter(|s| identifier(s)).ok_or(bad)?;
    Ok(Some((
        sub.into(),
        AccountSignal {
            issued_at,
            disabled,
        },
    )))
}

pub(crate) async fn receive(
    cfg: &Receiver,
    store: &dyn send_relay_core::store::RelayStore,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
) -> Response {
    let err = |status, code| {
        (
            status,
            [("cache-control", "no-store")],
            Json(json!({"err":code,"description":"Security Event Token rejected."})),
        )
            .into_response()
    };
    if !headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/secevent+jwt")
        })
    {
        return err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    if body.len() > 16384 {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request");
    }
    match validate(body, cfg, now) {
        Err(code) => return err(StatusCode::BAD_REQUEST, code),
        Ok(Some((sub, next))) => {
            if store.record_signal(&cfg.issuer, &sub, next).await.is_err() {
                return err(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            }
        }
        Ok(None) => {}
    }
    (StatusCode::ACCEPTED, [("cache-control", "no-store")]).into_response()
}
