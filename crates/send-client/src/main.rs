// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compact CLI for Sorane Send (`keygen`, `manifest`, `send`, `inbox`, `ack`, `alias-*`, `delegate-*`, `audit-verify`).

use send_client::{IdentityBundle, SendClient};
use send_crypto::delegation::{
    compute_delegation_digest, issue_delegation_credential, verify_audit_chain_v2,
    verify_delegation_credential,
};
use send_types::{
    AgentDelegationCredential, DelegationConstraints, DelegationScope, DeliveryBody, DidJwk,
    EnvelopeId, KeyHash, OrgOpenAuditEntryV2,
};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn parse_scopes_csv(csv: &str) -> Result<Vec<DelegationScope>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for raw in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let scope: DelegationScope = serde_json::from_value(serde_json::Value::String(raw.into()))
            .map_err(|_| format!("invalid delegation scope: {raw}"))?;
        out.push(scope);
    }
    if out.is_empty() {
        return Err("at least one scope is required".into());
    }
    Ok(out)
}

fn print_usage() {
    eprintln!(
        "Usage:
  send-client keygen <keyfile.json>
  send-client manifest <keyfile.json> <relay_base_url> [seq]
  send-client send <keyfile.json> <relay_base_url> <recipient_key_hash> <text>
  send-client inbox <keyfile.json> <relay_base_url>
  send-client ack <keyfile.json> <relay_base_url> <envelope_id>
  send-client alias-bind <keyfile.json> <relay_base_url> <alias> [display_name]
  send-client alias-resolve <relay_base_url> <alias> [bearer_token]
  send-client delegate-grant <principal_keyfile.json> <agent_did> <scopes_csv> <ttl_hours> [agent_label]
  send-client delegate-verify <delegation_vc.json> [principal_did]
  send-client audit-verify <audit_log.jsonl> <expected_actor_did>"
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }

    let res: Result<(), Box<dyn std::error::Error>> = async {
        match args[1].as_str() {
            "keygen" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let id = IdentityBundle::generate()?;
                id.save_to_file(path)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "keyfile": path,
                        "did": id.signing.did,
                        "key_hash": id.key_hash()?,
                    })
                );
            }
            "manifest" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let seq: u64 = args.get(4).map(|s| s.parse()).transpose()?.unwrap_or(1);
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let m = client.publish_manifest(&id, seq).await?;
                println!("{}", serde_json::to_string_pretty(&m)?);
            }
            "send" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let recipient: KeyHash =
                    args.get(4).ok_or("missing <recipient_key_hash>")?.parse()?;
                let text = args.get(5).ok_or("missing <text>")?;
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let out = client.send_text(&id, &recipient, text).await?;
                println!(
                    "{}",
                    serde_json::json!({
                        "envelope_id": out.envelope_id,
                        "has_submission_receipt": out.submission_receipt.is_some(),
                    })
                );
            }
            "inbox" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let items = client.fetch_inbox(&id).await?;
                let summary: Vec<_> = items
                    .iter()
                    .map(|it| {
                        let text = match &it.payload.body {
                            DeliveryBody::Text { text } => Some(text.as_str()),
                            _ => None,
                        };
                        serde_json::json!({
                            "envelope_id": it.envelope_id,
                            "sender_did": it.sender_did,
                            "kind": it.payload.kind,
                            "text": text,
                            "received_at": it.received_at,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&summary)?);
            }
            "ack" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let eid: EnvelopeId = args.get(4).ok_or("missing <envelope_id>")?.parse()?;
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let out = client.ack_envelope(&id, &eid).await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
            "alias-bind" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let alias = args.get(4).ok_or("missing <alias>")?;
                let display_name = args.get(5).map(String::as_str);
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let out = client.bind_alias(&id, alias, display_name).await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
            "alias-resolve" => {
                let relay = args.get(2).ok_or("missing <relay_base_url>")?;
                let alias = args.get(3).ok_or("missing <alias>")?;
                let token = args.get(4).map(String::as_str);
                let client = SendClient::new(relay);
                let out = client.resolve_alias(alias, token).await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
            "delegate-grant" => {
                let path = args.get(2).ok_or("missing <principal_keyfile.json>")?;
                let agent_did: DidJwk = args.get(3).ok_or("missing <agent_did>")?.parse()?;
                let scopes = parse_scopes_csv(args.get(4).ok_or("missing <scopes_csv>")?)?;
                let ttl_hours: u64 = args.get(5).ok_or("missing <ttl_hours>")?.parse()?;
                let agent_label = args
                    .get(6)
                    .cloned()
                    .unwrap_or_else(|| "delegated-agent".into());
                let principal = IdentityBundle::load_from_file(path)?;
                let now = now_ms();
                let vc = issue_delegation_credential(
                    &principal.signing,
                    send_types::AgentDelegationSubject {
                        id: agent_did,
                        principal_did: principal.signing.did.clone(),
                        signing_key_id: "#agent-1".into(),
                        encryption_key_id: None,
                        actor_type: send_types::ActorType::AiAgent,
                        agent_label,
                        scopes,
                        constraints: Some(DelegationConstraints::default()),
                        min_manifest_seq: Some(1),
                        parent_delegation: None,
                    },
                    None,
                    now,
                    now + ttl_hours.saturating_mul(3_600_000),
                )?;
                let digest = compute_delegation_digest(&vc)?.to_hex();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "delegation_digest": digest,
                        "delegation_vc": vc,
                    }))?
                );
            }
            "delegate-verify" => {
                let vc_path = args.get(2).ok_or("missing <delegation_vc.json>")?;
                let expected_principal: Option<DidJwk> =
                    args.get(3).map(|s| s.parse()).transpose()?;
                let raw = std::fs::read_to_string(vc_path)?;
                let vc: AgentDelegationCredential = serde_json::from_str(&raw)?;
                let verified = verify_delegation_credential(
                    &vc,
                    now_ms(),
                    expected_principal.as_ref(),
                    None,
                    None,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "delegation_digest": verified.digest,
                        "principal_did": verified.principal_did,
                        "actor_did": verified.actor_did,
                        "scopes": verified.scopes,
                        "depth": verified.depth,
                    }))?
                );
            }
            "audit-verify" => {
                let log_path = args.get(2).ok_or("missing <audit_log.jsonl>")?;
                let expected_actor: Option<DidJwk> = args.get(3).map(|s| s.parse()).transpose()?;
                let raw = std::fs::read_to_string(log_path)?;
                let mut entries = Vec::new();
                for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let entry: OrgOpenAuditEntryV2 = serde_json::from_str(line)?;
                    if let Some(ref exp) = expected_actor
                        && &entry.opened_by_did != exp
                    {
                        return Err(format!(
                            "audit entry seq {} actor mismatch: expected {}, got {}",
                            entry.seq, exp, entry.opened_by_did
                        )
                        .into());
                    }
                    entries.push(entry);
                }
                let head =
                    verify_audit_chain_v2(&entries, send_types::Digest32::from_bytes([0u8; 32]))
                        .map_err(|(idx, e)| format!("audit chain error at index {idx}: {e}"))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "count": entries.len(),
                        "head_hash": head,
                    }))?
                );
            }
            _ => {
                print_usage();
                return Err("unknown subcommand".into());
            }
        }
        Ok(())
    }
    .await;

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
