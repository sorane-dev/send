// SPDX-License-Identifier: MIT OR Apache-2.0
use send_relay_core::directory::{normalize_alias_key, parse_corporate_alias_key};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

type Owners = HashMap<String, HashMap<String, HashSet<String>>>;

#[derive(Clone, Default)]
pub struct OrganizationPolicy {
    owners: Owners,
    pdp: Option<(Authzen, String, reqwest::Client)>,
}

#[derive(Clone, Deserialize)]
struct Authzen {
    endpoint: String,
    issuer: String,
    aliases: HashSet<String>,
}

fn https(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn canonical(alias: &str) -> bool {
    (alias.starts_with("corp:jp:") || alias.starts_with("google:hd:"))
        && normalize_alias_key(alias).as_deref() == Some(alias)
}

impl OrganizationPolicy {
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, &'static str> {
        let owners: Owners = serde_json::from_str(
            &get("DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS").unwrap_or_else(|| "{}".into()),
        )
        .map_err(|_| "invalid organization owners")?;
        for (alias, issuers) in &owners {
            if !canonical(alias)
                || issuers.iter().any(|(issuer, subjects)| {
                    !https(issuer) || subjects.iter().any(String::is_empty)
                })
            {
                return Err("invalid organization owner mapping");
            }
        }
        let pdp = if let Some(raw) = get("DELIVERY_OIDC_ALIAS_AUTHZEN") {
            let config: Authzen =
                serde_json::from_str(&raw).map_err(|_| "invalid AuthZEN configuration")?;
            let token = get("DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN").ok_or("missing AuthZEN token")?;
            let bare = token.trim_end_matches('=');
            if !https(&config.endpoint)
                || !https(&config.issuer)
                || config.aliases.is_empty()
                || !config.aliases.iter().all(|a| canonical(a))
                || bare.is_empty()
                || !bare
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b))
            {
                return Err("invalid AuthZEN configuration");
            }
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()
                .map_err(|_| "AuthZEN client unavailable")?;
            Some((config, token, client))
        } else {
            None
        };
        Ok(Self { owners, pdp })
    }

    // None means unavailable. A delegated decision never falls back to local grants.
    pub(crate) async fn allows(&self, alias: &str, issuer: &str, sub: &str) -> Option<bool> {
        if !canonical(alias) {
            return Some(false);
        }
        if let Some((config, token, client)) = &self.pdp
            && config.aliases.contains(alias)
        {
            if config.issuer != issuer {
                return Some(false);
            }
            let mut response = client
                .post(&config.endpoint)
                .bearer_auth(token)
                .header("accept", "application/json")
                .json(&serde_json::json!({
                    "subject":{"type":"oidc-user","id":sub,"properties":{"issuer":issuer}},
                    "action":{"name":"publish"},
                    "resource":{"type":"send-organization-alias","id":alias}
                }))
                .send()
                .await
                .ok()?;
            if response.status() != 200
                || !response
                    .headers()
                    .get("content-type")?
                    .to_str()
                    .ok()?
                    .split(';')
                    .next()?
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            {
                return None;
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.ok()? {
                if bytes.len() + chunk.len() > 16 * 1024 {
                    return None;
                }
                bytes.extend_from_slice(&chunk);
            }
            #[derive(Deserialize)]
            struct Decision {
                decision: bool,
            }
            return Some(serde_json::from_slice::<Decision>(&bytes).ok()?.decision);
        }
        let granted = |key: &str| {
            self.owners
                .get(key)
                .and_then(|map| map.get(issuer))
                .is_some_and(|subjects| subjects.contains(sub))
        };
        Some(
            granted(alias)
                || parse_corporate_alias_key(alias).is_some_and(|(corp, dept)| {
                    dept.is_some() && granted(&format!("corp:jp:{corp}"))
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ownership_is_scoped_to_issuer_and_organization() {
        let alias = "corp:jp:8000012010038";
        let issuer = "https://idp.example";
        let policy = OrganizationPolicy::from_env(|key| {
            (key == "DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS")
                .then(|| serde_json::json!({alias:{issuer:["owner"]}}).to_string())
        })
        .unwrap();
        assert_eq!(policy.allows(alias, issuer, "owner").await, Some(true));
        assert_eq!(
            policy
                .allows(&format!("{alias}#dept"), issuer, "owner")
                .await,
            Some(true)
        );
        assert_eq!(policy.allows(alias, issuer, "other").await, Some(false));
        assert_eq!(
            policy.allows(alias, "https://other.example", "owner").await,
            Some(false)
        );
        assert_eq!(
            OrganizationPolicy::default()
                .allows(alias, issuer, "owner")
                .await,
            Some(false)
        );
        assert!(OrganizationPolicy::from_env(|_| Some("invalid".into())).is_err());
    }

    #[tokio::test]
    async fn delegated_decision_is_authoritative() {
        use axum::{Json, Router, routing::post};
        let app = Router::new().route(
            "/evaluate",
            post(
                |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(headers["authorization"], "Bearer test-only");
                    assert_eq!(body["action"]["name"], "publish");
                    assert_eq!(body["resource"]["id"], "corp:jp:8000012010038");
                    assert_eq!(
                        body["subject"]["properties"]["issuer"],
                        "https://idp.example"
                    );
                    Json(match body["subject"]["id"].as_str() {
                        Some("delegate") => serde_json::json!({"decision":true}),
                        Some("owner") => serde_json::json!({"decision":false}),
                        _ => serde_json::json!({"decision":"true"}),
                    })
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut policy = OrganizationPolicy::from_env(|key| match key {
            "DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS" => Some(r#"{"corp:jp:8000012010038":{"https://idp.example":["owner","invalid"]}}"#.into()),
            "DELIVERY_OIDC_ALIAS_AUTHZEN" => Some(r#"{"issuer":"https://idp.example","endpoint":"https://pdp.example/evaluate","aliases":["corp:jp:8000012010038"]}"#.into()),
            "DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN" => Some("test-only".into()),
            _ => None,
        }).unwrap();
        // Only the local transport fixture uses plain HTTP.
        policy.pdp.as_mut().unwrap().0.endpoint = format!("http://{addr}/evaluate");
        let alias = "corp:jp:8000012010038";
        let issuer = "https://idp.example";
        assert_eq!(policy.allows(alias, issuer, "delegate").await, Some(true));
        assert_eq!(policy.allows(alias, issuer, "owner").await, Some(false));
        assert_eq!(policy.allows(alias, issuer, "invalid").await, None);
        assert_eq!(
            policy
                .allows(alias, "https://other.example", "delegate")
                .await,
            Some(false)
        );
        server.abort();
    }
}
