// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compact CLI for Sorane Send (`keygen`, `manifest`, `send`, `inbox`, `ack`, `alias-*`, `delegate-*`, `audit-verify`).

use base64ct::{Base64UrlUnpadded, Encoding};
use send_client::{FileUpload, IdentityBundle, SendClient, StorageBucketRegistration};
use send_crypto::delegation::{
    compute_delegation_digest, format_rfc3339_utc_ms, issue_delegation_credential,
    verify_audit_chain_v2, verify_delegation_credential,
};
use send_crypto::mdoc::{
    DcqlClaimSpec, Oid4vpVerifierSession, StatutoryBasis, validate_dcql_policy,
};
use send_types::{
    AgentDelegationCredential, DelegationConstraints, DelegationScope, DeliveryBody, DidJwk,
    EnvelopeId, KeyHash, OrgOpenAuditEntryV2, PublicJwk,
};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_rfc3339() -> String {
    format_rfc3339_utc_ms(now_ms())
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
  send-client send-file <keyfile.json> <relay_base_url> <recipient_key_hash> <file> [storage_id]
  send-client save-file <keyfile.json> <relay_base_url> <envelope_id> <output>
  send-client storage-list <keyfile.json> <relay_base_url>
  send-client storage-register <keyfile.json> <relay_base_url> <registration.json>
  send-client storage-default <keyfile.json> <relay_base_url> [storage_id]
  send-client storage-disable <keyfile.json> <relay_base_url> <storage_id>
  send-client inbox <keyfile.json> <relay_base_url>
  send-client ack <keyfile.json> <relay_base_url> <envelope_id>
  send-client alias-bind <keyfile.json> <relay_base_url> <alias> [display_name]
  send-client alias-resolve <relay_base_url> <alias> [bearer_token]
  send-client delegate-grant <principal_keyfile.json> <agent_did> <scopes_csv> <ttl_hours> [agent_label]
  send-client delegate-verify <delegation_vc.json> [principal_did]
  send-client audit-verify <audit_log.jsonl> <expected_actor_did>
  send-client oid4vp-dcql-check <dcql.json> [--signed] [--statutory-basis <basis.json>]
  send-client oid4vp-session-create <verifier_did> <holder_did> <origin> <client_id> <claims_csv> [ttl_sec]
  send-client oid4vp-verify <session.json> <sender_did> <credential.json> <issuer_jwk.json> [query_id]"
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
            "send-file" => {
                let identity =
                    IdentityBundle::load_from_file(args.get(2).ok_or("missing keyfile")?)?;
                let client = SendClient::new(args.get(3).ok_or("missing relay URL")?);
                let recipient = args.get(4).ok_or("missing recipient key hash")?.parse()?;
                let path = Path::new(args.get(5).ok_or("missing attachment")?);
                let file = File::open(path)?;
                let filename = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("invalid filename")?;
                let result = client
                    .send_file(
                        &identity,
                        &recipient,
                        FileUpload {
                            filename,
                            mime_type: "application/octet-stream",
                            size: file.metadata()?.len(),
                            source: file,
                            storage_id: args.get(6).map(String::as_str),
                        },
                    )
                    .await?;
                println!("{}", serde_json::json!({"envelope_id": result.envelope_id}));
            }
            "save-file" => {
                let identity =
                    IdentityBundle::load_from_file(args.get(2).ok_or("missing keyfile")?)?;
                let client = SendClient::new(args.get(3).ok_or("missing relay URL")?);
                let id: EnvelopeId = args.get(4).ok_or("missing envelope ID")?.parse()?;
                let output = Path::new(args.get(5).ok_or("missing output path")?);
                let item = client
                    .fetch_inbox(&identity)
                    .await?
                    .into_iter()
                    .find(|item| item.envelope_id == id)
                    .ok_or("envelope not found")?;
                let temporary =
                    output.with_extension(format!("send-{}-{}.tmp", std::process::id(), now_ms()));
                let mut options = OpenOptions::new();
                options.create_new(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options.open(&temporary)?;
                let result: Result<(), Box<dyn std::error::Error>> = async {
                    match &item.payload.body {
                        DeliveryBody::Blob { blob_ref } => {
                            client
                                .download_blob_to_writer(
                                    &identity,
                                    blob_ref,
                                    &item.doc_id,
                                    None,
                                    send_types::TrustLevel::SelfAsserted,
                                    &mut file,
                                )
                                .await?
                        }
                        DeliveryBody::Inline { bytes_b64 } => {
                            file.write_all(&Base64UrlUnpadded::decode_vec(bytes_b64)?)?
                        }
                        _ => return Err("envelope has no attachment".into()),
                    }
                    file.sync_all()?;
                    std::fs::hard_link(&temporary, output)?;
                    Ok(())
                }
                .await;
                drop(file);
                let _ = std::fs::remove_file(&temporary);
                result?;
                println!("{}", serde_json::json!({"saved": output}));
            }
            "storage-list" | "storage-register" | "storage-default" | "storage-disable" => {
                let identity =
                    IdentityBundle::load_from_file(args.get(2).ok_or("missing keyfile")?)?;
                let client = SendClient::new(args.get(3).ok_or("missing relay URL")?);
                let value = args.get(4).map(String::as_str);
                match args[1].as_str() {
                    "storage-register" => {
                        let raw = std::fs::read(value.ok_or("missing registration JSON")?)?;
                        let registration: StorageBucketRegistration = serde_json::from_slice(&raw)?;
                        let profile = client
                            .register_storage_bucket(&identity, &registration)
                            .await?;
                        println!("{}", serde_json::to_string(&profile)?);
                    }
                    "storage-default" => {
                        client.set_default_storage_bucket(&identity, value).await?;
                        println!("{{\"ok\":true}}");
                    }
                    "storage-disable" => {
                        client
                            .disable_storage_bucket(&identity, value.ok_or("missing storage ID")?)
                            .await?;
                        println!("{{\"ok\":true}}");
                    }
                    _ => println!(
                        "{}",
                        serde_json::to_string(&client.storage_buckets(&identity).await?)?
                    ),
                }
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
                            "filename": it.payload.filename,
                            "size": match &it.payload.body {
                                DeliveryBody::Blob { blob_ref } => Some(blob_ref.size),
                                _ => None,
                            },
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
            "oid4vp-dcql-check" => {
                let path = args.get(2).ok_or("missing <dcql.json>")?;
                let raw = std::fs::read_to_string(path)?;
                let is_signed = args.iter().any(|a| a == "--signed");
                let basis: Option<StatutoryBasis> = args
                    .iter()
                    .position(|a| a == "--statutory-basis")
                    .and_then(|i| args.get(i + 1))
                    .map(|p| -> Result<StatutoryBasis, Box<dyn std::error::Error>> {
                        Ok(serde_json::from_str(&std::fs::read_to_string(p)?)?)
                    })
                    .transpose()?;
                let claims = validate_dcql_policy(&raw, is_signed, basis.as_ref())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "is_signed": is_signed,
                        "claims": claims,
                    }))?
                );
            }
            "oid4vp-session-create" => {
                let verifier_did = args.get(2).ok_or("missing <verifier_did>")?;
                let holder_did = args.get(3).ok_or("missing <holder_did>")?;
                let origin = args.get(4).ok_or("missing <origin>")?;
                let client_id = args.get(5).ok_or("missing <client_id>")?;
                let claims_csv = args.get(6).ok_or("missing <claims_csv>")?;
                let ttl_sec: u64 = args.get(7).map(|s| s.parse()).transpose()?.unwrap_or(300);
                let mut claims = Vec::new();
                for entry in claims_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let (ns, name) = entry
                        .split_once(':')
                        .ok_or("claim must be in <namespace>:<claim_name> format")?;
                    claims.push(DcqlClaimSpec {
                        namespace: ns.to_string(),
                        claim_name: name.to_string(),
                    });
                }
                let now_sec = now_ms() / 1000;
                let mut sid_bytes = [0u8; 8];
                getrandom::fill(&mut sid_bytes).expect("OS randomness unavailable");
                let session_id = format!("vp-{now_sec}-{}", hex::encode(sid_bytes));
                let mut salt_bytes = [0u8; 16];
                getrandom::fill(&mut salt_bytes).expect("OS randomness unavailable");
                let salt_hex = hex::encode(salt_bytes);
                let session = Oid4vpVerifierSession::create(
                    session_id,
                    verifier_did,
                    holder_did,
                    origin,
                    client_id,
                    &salt_hex,
                    claims,
                    None,
                    now_sec + ttl_sec,
                )?;
                println!("{}", serde_json::to_string_pretty(&session)?);
            }
            "oid4vp-verify" => {
                let session_path = args.get(2).ok_or("missing <session.json>")?;
                let sender_did = args.get(3).ok_or("missing <sender_did>")?;
                let cred_path = args.get(4).ok_or("missing <credential.json>")?;
                let issuer_jwk_path = args.get(5).ok_or("missing <issuer_jwk.json>")?;
                let query_id = args.get(6).map(String::as_str).unwrap_or("mdl");

                let mut session: Oid4vpVerifierSession =
                    serde_json::from_str(&std::fs::read_to_string(session_path)?)?;
                let issuer_jwk: PublicJwk =
                    serde_json::from_str(&std::fs::read_to_string(issuer_jwk_path)?)?;
                let cred_raw = std::fs::read_to_string(cred_path)?;
                let cred_val: serde_json::Value = serde_json::from_str(&cred_raw)?;
                let is_jwe = cred_val
                    .get("data")
                    .and_then(|d| d.get("response"))
                    .and_then(|v| v.as_str())
                    .is_some();
                let cbor_bytes = if let Some(jwe) = cred_val
                    .get("data")
                    .and_then(|d| d.get("response"))
                    .and_then(|v| v.as_str())
                {
                    let plain = session.ephemeral_jwe_key.decrypt_jwe_compact(jwe)?;
                    if plain.first() == Some(&b'{') {
                        let inner: serde_json::Value = serde_json::from_slice(&plain)?;
                        let b64 = inner
                            .get("vp_token")
                            .and_then(|v| v.get(query_id))
                            .and_then(|v| v.get(0))
                            .and_then(|v| v.as_str())
                            .ok_or("decrypted JWE missing vp_token entry")?;
                        Base64UrlUnpadded::decode_vec(b64)?
                    } else {
                        plain
                    }
                } else {
                    let b64 = cred_val
                        .get("data")
                        .and_then(|d| d.get("vp_token"))
                        .and_then(|v| v.get(query_id))
                        .and_then(|v| v.get(0))
                        .and_then(|v| v.as_str())
                        .ok_or("credential_json missing data.vp_token or data.response")?;
                    Base64UrlUnpadded::decode_vec(b64)?
                };
                let thumbprint = if is_jwe {
                    Some(send_crypto::mdoc::jwk_thumbprint_sha256(
                        &session.ephemeral_jwe_key.public_jwk,
                    )?)
                } else {
                    None
                };
                let now_iso = now_rfc3339();
                let docs = session.verify_and_consume_with_thumbprint(
                    sender_did,
                    &cbor_bytes,
                    &issuer_jwk,
                    thumbprint.as_deref(),
                    now_ms() / 1000,
                    Some(&now_iso),
                )?;
                std::fs::write(session_path, serde_json::to_string_pretty(&session)?)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": true,
                        "session_id": session.session_id,
                        "documents": docs,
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
