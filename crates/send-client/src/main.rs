// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compact CLI for soraneSend (`keygen`, `manifest`, `send`, `inbox`, `ack`, `alias-*`, `delegate-*`, `audit-verify`).

use base64ct::{Base64UrlUnpadded, Encoding};
use send_client::{
    FileUpload, IdentityBundle, ReceiptCertificateOptions, ReceiptEvidenceBundle, SendClient,
    StorageBucketRegistration, compute_receipt_bundle_sha256, export_markdown_to_pdf_with_typeset,
    render_receipt_evidence_markdown, verify_receipt_evidence_bundle,
};
use send_crypto::cose::CoseSigner;
use send_crypto::delegation::{
    compute_delegation_digest, format_rfc3339_utc_ms, issue_delegation_credential,
    verify_audit_chain_v2, verify_delegation_credential,
};
use send_crypto::mdoc::{
    DcqlClaimSpec, Oid4vpVerifierSession, StatutoryBasis, validate_dcql_policy,
};
use send_types::{
    AgentDelegationCredential, DelegationConstraints, DelegationScope, DeliveryBody, DidJwk,
    EnvelopeId, KeyHash, OrgOpenAuditEntryV2, OrganizationDepartmentEndpoint, PublicJwk,
};
use sha2::{Digest, Sha256};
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

fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn parse_department_spec(
    spec: &str,
) -> Result<OrganizationDepartmentEndpoint, Box<dyn std::error::Error>> {
    let mut parts = spec.splitn(3, ':');
    let department = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("invalid --department spec (expected <name>:<key_hash>[:<display_name>])")?;
    let key_hash: KeyHash = parts
        .next()
        .map(str::trim)
        .ok_or("missing key_hash in --department spec")?
        .parse()?;
    let display_name = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(OrganizationDepartmentEndpoint {
        department: department.to_string(),
        display_name,
        key_hash,
        did: None,
        relays: Vec::new(),
    })
}

async fn resolve_recipient_arg(
    client: &SendClient,
    raw: &str,
) -> Result<(KeyHash, Option<String>), Box<dyn std::error::Error>> {
    if let Some(org_ref) = raw.strip_prefix("org:") {
        let (domain, dept) = match org_ref.split_once('#') {
            Some((d, dep)) => (d, Some(dep)),
            None => (org_ref, None),
        };
        let desc = client.resolve_well_known(domain).await?;
        let (kh, relay_opt, _did) = SendClient::select_well_known_target(&desc, dept)?;
        return Ok((kh, relay_opt));
    }
    Ok((raw.parse()?, None))
}

fn print_usage() {
    eprintln!(
        "Usage:
  send-client keygen <keyfile.json> [--alg ml-dsa-65|ml-dsa-87|es256]
  send-client manifest <keyfile.json> <relay_base_url> [seq]
  send-client send <keyfile.json> <relay_base_url> <recipient_key_hash|org:domain[#dept]> <text>
  send-client send-file <keyfile.json> <relay_base_url> <recipient_key_hash|org:domain[#dept]> <file> [storage_id]
  send-client save-file <keyfile.json> <relay_base_url> <envelope_id> <output> [--ack]
  send-client storage-list <keyfile.json> <relay_base_url>
  send-client storage-register <keyfile.json> <relay_base_url> <registration.json>
  send-client storage-default <keyfile.json> <relay_base_url> [storage_id]
  send-client storage-disable <keyfile.json> <relay_base_url> <storage_id>
  send-client inbox <keyfile.json> <relay_base_url>
  send-client ack <keyfile.json> <relay_base_url> <envelope_id> [--doc-sha256 <hex>] [--sender-did <did>]
  send-client receipts <keyfile.json> <relay_base_url> <envelope_id> [--recipient-bucket <key_hash>] [--profile gov-pqc-2027|compat-default] [--relay-issuer <did>] [--recipient-did <did>] [--doc-sha256 <hex>] [--tsa-did <did>] [--require-timestamp] [--require-all-layers] [--out <bundle.json>]
  send-client receipt-verify <bundle.json> [--profile gov-pqc-2027|compat-default] [--relay-issuer <did>] [--recipient-did <did>] [--doc-sha256 <hex>] [--tsa-did <did>] [--require-timestamp] [--require-all-layers]
  send-client receipt-report <bundle.json> [--posture <posture.json>] [--profile gov-pqc-2027|compat-default] [--relay-issuer <did>] [--recipient-did <did>] [--doc-sha256 <hex>] [--tsa-did <did>] [--title <text>] [--org <name>] [--out-md <cert.md>] [--out-pdf <cert.pdf>] [--pdf-standard pdf-a2b|pdf-ua1|pdf-a2b-ua1] [--typeset-bin <path>] [--require-timestamp] [--require-all-layers]
  send-client alias-bind <keyfile.json> <relay_base_url> <alias> [display_name]
  send-client alias-resolve <relay_base_url> <alias> [bearer_token]
  send-client well-known-init <keyfile.json> <relay_base_url> [output.json] [--domain <domain>] [--acct <user@domain>] [--department <name:key_hash[:display_name]>]... [--site-dir <dir>]
  send-client resolve-org <domain> [--department <dept>] [--url <override_url>]
  send-client watch <keyfile.json> <relay_base_url> --quarantine-dir <dir> [--dest-dir <dir>] [--on-receive <cmd>]
  send-client doctor <relay_base_url>
  send-client delegate-grant <principal_keyfile.json> <agent_did> <scopes_csv> <ttl_hours> [agent_label]
  send-client delegate-verify <delegation_vc.json> [principal_did]
  send-client audit-verify <audit_log.jsonl> <expected_actor_did>
  send-client oid4vp-dcql-check <dcql.json> [--signed] [--statutory-basis <basis.json>]
  send-client oid4vp-session-create <verifier_did> <holder_did> <origin> <client_id> <claims_csv> [ttl_sec]
  send-client oid4vp-verify <session.json> <sender_did> <credential.json> <issuer_jwk.json> [query_id]
  send-client match-identity [request.json|-]"
    );
}

async fn run_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args[1].as_str() {
        "keygen" => {
            let path = args.get(2).ok_or("missing <keyfile.json>")?;
            let alg = parse_flag_value(&args[3..], "--alg").unwrap_or("ml-dsa-65");
            let id = IdentityBundle::generate_with_alg(alg)?;
            id.save_to_file(path)?;
            println!(
                "{}",
                serde_json::json!({
                    "keyfile": path,
                    "did": id.did(),
                    "key_hash": id.key_hash()?,
                    "signing_alg": id.signing_alg(),
                    "encryption_alg": id.encryption.alg_name(),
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
            let raw_recipient = args.get(4).ok_or("missing <recipient_key_hash>")?;
            let text = args.get(5).ok_or("missing <text>")?;
            let id = IdentityBundle::load_from_file(path)?;
            let base_client = SendClient::new(relay);
            let (recipient, resolved_relay) =
                resolve_recipient_arg(&base_client, raw_recipient).await?;
            let effective_client = resolved_relay
                .as_deref()
                .map(SendClient::new)
                .unwrap_or(base_client);
            let out = effective_client.send_text(&id, &recipient, text).await?;
            println!(
                "{}",
                serde_json::json!({
                    "envelope_id": out.envelope_id,
                    "recipient_key_hash": recipient,
                    "has_submission_receipt": out.submission_receipt.is_some(),
                })
            );
        }
        "send-file" => {
            let identity = IdentityBundle::load_from_file(args.get(2).ok_or("missing keyfile")?)?;
            let base_client = SendClient::new(args.get(3).ok_or("missing relay URL")?);
            let raw_recipient = args.get(4).ok_or("missing recipient key hash")?;
            let (recipient, resolved_relay) =
                resolve_recipient_arg(&base_client, raw_recipient).await?;
            let client = resolved_relay
                .as_deref()
                .map(SendClient::new)
                .unwrap_or(base_client);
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
            println!(
                "{}",
                serde_json::json!({
                    "envelope_id": result.envelope_id,
                    "recipient_key_hash": recipient,
                    "doc_sha256": result.doc_sha256,
                    "has_submission_receipt": result.submission_receipt.is_some(),
                    "submission_receipt": result.submission_receipt,
                })
            );
        }
        "save-file" => {
            let identity = IdentityBundle::load_from_file(args.get(2).ok_or("missing keyfile")?)?;
            let client = SendClient::new(args.get(3).ok_or("missing relay URL")?);
            let id: EnvelopeId = args.get(4).ok_or("missing envelope ID")?.parse()?;
            let output = Path::new(args.get(5).ok_or("missing output path")?);
            let do_ack = args[6..].iter().any(|a| a == "--ack");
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
            let result: Result<String, Box<dyn std::error::Error>> = async {
                let expected_sha256 = match &item.payload.body {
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
                            .await?;
                        Some(blob_ref.plain_sha256.0.to_hex())
                    }
                    DeliveryBody::Inline { bytes_b64 } => {
                        let decoded = Base64UrlUnpadded::decode_vec(bytes_b64)?;
                        file.write_all(&decoded)?;
                        None
                    }
                    _ => return Err("envelope has no attachment".into()),
                };
                file.sync_all()?;
                let saved_bytes = std::fs::read(&temporary)?;
                let actual_sha256 = hex::encode(Sha256::digest(&saved_bytes));
                if let Some(exp) = expected_sha256
                    && actual_sha256 != exp
                {
                    return Err("decrypted attachment sha256 mismatch".into());
                }
                std::fs::hard_link(&temporary, output)?;
                Ok(actual_sha256)
            }
            .await;
            drop(file);
            let _ = std::fs::remove_file(&temporary);
            let doc_sha256 = result?;
            let ack_result = if do_ack {
                Some(
                    client
                        .ack_envelope_with_options(
                            &identity,
                            &id,
                            Some(&doc_sha256),
                            Some(&item.sender_did),
                        )
                        .await?,
                )
            } else {
                None
            };
            println!(
                "{}",
                serde_json::json!({
                    "saved": output,
                    "envelope_id": id,
                    "sender_did": item.sender_did,
                    "doc_sha256": doc_sha256,
                    "acknowledged": do_ack,
                    "ack_response": ack_result,
                })
            );
        }
        "storage-list" | "storage-register" | "storage-default" | "storage-disable" => {
            let identity = IdentityBundle::load_from_file(args.get(2).ok_or("missing keyfile")?)?;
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
                        "doc_sha256": match &it.payload.body {
                            DeliveryBody::Blob { blob_ref } => Some(blob_ref.plain_sha256.0.to_hex()),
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
            let doc_sha256 = parse_flag_value(&args[5..], "--doc-sha256");
            let sender_did: Option<DidJwk> = parse_flag_value(&args[5..], "--sender-did")
                .map(|s| s.parse())
                .transpose()?;
            let id = IdentityBundle::load_from_file(path)?;
            let client = SendClient::new(relay);
            let out = client
                .ack_envelope_with_options(&id, &eid, doc_sha256, sender_did.as_ref())
                .await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        "receipts" => {
            let path = args.get(2).ok_or("missing <keyfile.json>")?;
            let relay = args.get(3).ok_or("missing <relay_base_url>")?;
            let eid: EnvelopeId = args.get(4).ok_or("missing <envelope_id>")?.parse()?;
            let tail = &args[5..];
            let recipient_bucket: Option<KeyHash> = parse_flag_value(tail, "--recipient-bucket")
                .map(|s| s.parse())
                .transpose()?;
            let profile = parse_flag_value(tail, "--profile");
            let pinned_issuer: Option<DidJwk> = parse_flag_value(tail, "--relay-issuer")
                .map(|s| s.parse())
                .transpose()?;
            let recipient_did: Option<DidJwk> = parse_flag_value(tail, "--recipient-did")
                .map(|s| s.parse())
                .transpose()?;
            let doc_sha256 = parse_flag_value(tail, "--doc-sha256");
            let tsa_did: Option<DidJwk> = parse_flag_value(tail, "--tsa-did")
                .map(|s| s.parse())
                .transpose()?;
            let require_timestamp = tail.iter().any(|a| a == "--require-timestamp");
            let require_all = tail.iter().any(|a| a == "--require-all-layers");
            let out_path = parse_flag_value(tail, "--out");

            let id = IdentityBundle::load_from_file(path)?;
            let client = SendClient::new(relay);
            let bundle = client
                .collect_receipt_bundle(&id.signing, &eid, recipient_bucket, profile)
                .await?;
            if let Some(dest) = out_path {
                let json = serde_json::to_string_pretty(&bundle)?;
                send_client::write_private_file(dest, json.as_bytes())?;
            }
            let report = verify_receipt_evidence_bundle(
                &bundle,
                pinned_issuer.as_ref(),
                recipient_did.as_ref(),
                doc_sha256,
                profile,
                tsa_did.as_ref(),
                require_timestamp,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "bundle": bundle,
                    "verification": report,
                }))?
            );
            if !report.valid || (require_all && !report.all_three_layers_verified) {
                return Err("3-layer receipt verification failed".into());
            }
        }
        "receipt-verify" => {
            let bundle_path = args.get(2).ok_or("missing <bundle.json>")?;
            let tail = &args[3..];
            let profile = parse_flag_value(tail, "--profile");
            let pinned_issuer: Option<DidJwk> = parse_flag_value(tail, "--relay-issuer")
                .map(|s| s.parse())
                .transpose()?;
            let recipient_did: Option<DidJwk> = parse_flag_value(tail, "--recipient-did")
                .map(|s| s.parse())
                .transpose()?;
            let doc_sha256 = parse_flag_value(tail, "--doc-sha256");
            let tsa_did: Option<DidJwk> = parse_flag_value(tail, "--tsa-did")
                .map(|s| s.parse())
                .transpose()?;
            let require_timestamp = tail.iter().any(|a| a == "--require-timestamp");
            let require_all = tail.iter().any(|a| a == "--require-all-layers");

            let raw = std::fs::read_to_string(bundle_path)?;
            let bundle: ReceiptEvidenceBundle = serde_json::from_str(&raw)?;
            let report = verify_receipt_evidence_bundle(
                &bundle,
                pinned_issuer.as_ref(),
                recipient_did.as_ref(),
                doc_sha256,
                profile,
                tsa_did.as_ref(),
                require_timestamp,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.valid || (require_all && !report.all_three_layers_verified) {
                return Err("offline receipt bundle verification failed".into());
            }
        }
        "receipt-report" => {
            let bundle_path = args.get(2).ok_or("missing <bundle.json>")?;
            let tail = &args[3..];
            let profile = parse_flag_value(tail, "--profile");
            let pinned_issuer: Option<DidJwk> = parse_flag_value(tail, "--relay-issuer")
                .map(|s| s.parse())
                .transpose()?;
            let recipient_did: Option<DidJwk> = parse_flag_value(tail, "--recipient-did")
                .map(|s| s.parse())
                .transpose()?;
            let doc_sha256 = parse_flag_value(tail, "--doc-sha256");
            let tsa_did: Option<DidJwk> = parse_flag_value(tail, "--tsa-did")
                .map(|s| s.parse())
                .transpose()?;
            let posture_path = parse_flag_value(tail, "--posture");
            let title = parse_flag_value(tail, "--title");
            let organization = parse_flag_value(tail, "--org");
            let out_md = parse_flag_value(tail, "--out-md");
            let out_pdf = parse_flag_value(tail, "--out-pdf");
            let pdf_standard = parse_flag_value(tail, "--pdf-standard").or(Some("pdf-a2b"));
            let typeset_bin = parse_flag_value(tail, "--typeset-bin");
            let require_timestamp = tail.iter().any(|a| a == "--require-timestamp");
            let require_all = tail.iter().any(|a| a == "--require-all-layers");

            let raw = std::fs::read_to_string(bundle_path)?;
            let bundle: ReceiptEvidenceBundle = serde_json::from_str(&raw)?;
            let posture: Option<serde_json::Value> = posture_path
                .map(
                    |p| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                        Ok(serde_json::from_str(&std::fs::read_to_string(p)?)?)
                    },
                )
                .transpose()?;
            let report = verify_receipt_evidence_bundle(
                &bundle,
                pinned_issuer.as_ref(),
                recipient_did.as_ref(),
                doc_sha256,
                profile,
                tsa_did.as_ref(),
                require_timestamp,
            )?;
            let bundle_sha256 = compute_receipt_bundle_sha256(&bundle)?;
            let markdown = render_receipt_evidence_markdown(
                &bundle,
                &report,
                &ReceiptCertificateOptions {
                    title,
                    organization,
                    bundle_sha256: Some(&bundle_sha256),
                    crypto_posture: posture.as_ref(),
                    generated_at_iso: Some(&now_rfc3339()),
                },
            );

            let mut temp_md_path: Option<std::path::PathBuf> = None;
            let md_path_for_pdf = if let Some(md_out) = out_md {
                std::fs::write(md_out, &markdown)?;
                Some(std::path::PathBuf::from(md_out))
            } else if out_pdf.is_some() {
                let p = std::env::temp_dir().join(format!(
                    "sorane-receipt-cert-{}-{}.md",
                    std::process::id(),
                    now_ms()
                ));
                std::fs::write(&p, &markdown)?;
                temp_md_path = Some(p.clone());
                Some(p)
            } else {
                None
            };

            let pdf_res =
                if let (Some(pdf_out), Some(md_in)) = (out_pdf, md_path_for_pdf.as_deref()) {
                    export_markdown_to_pdf_with_typeset(
                        md_in,
                        Path::new(pdf_out),
                        pdf_standard,
                        typeset_bin,
                    )
                } else {
                    Ok(())
                };
            if let Some(tmp) = temp_md_path {
                let _ = std::fs::remove_file(tmp);
            }
            pdf_res?;

            if out_md.is_some() || out_pdf.is_some() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": report.valid,
                        "all_three_layers_verified": report.all_three_layers_verified,
                        "profile": report.profile,
                        "bundle_sha256": bundle_sha256,
                        "out_md": out_md,
                        "out_pdf": out_pdf,
                        "pdf_standard": if out_pdf.is_some() { pdf_standard } else { None },
                    }))?
                );
            } else {
                print!("{markdown}");
            }
            if !report.valid || (require_all && !report.all_three_layers_verified) {
                return Err("offline receipt bundle verification failed".into());
            }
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
                    principal_did: principal.signing.did().clone(),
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
            let expected_principal: Option<DidJwk> = args.get(3).map(|s| s.parse()).transpose()?;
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
            let head = verify_audit_chain_v2(&entries, send_types::Digest32::from_bytes([0u8; 32]))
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
            send_client::write_private_file(
                session_path,
                serde_json::to_string_pretty(&session)?.as_bytes(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "session_id": session.session_id,
                    "documents": docs,
                }))?
            );
        }
        "well-known-init" => {
            let path = args.get(2).ok_or("missing <keyfile.json>")?;
            let relay = args.get(3).ok_or("missing <relay_base_url>")?;
            let tail = &args[4..];
            let mut positional_out: Option<&str> = None;
            let mut domain: Option<&str> = None;
            let mut acct: Option<&str> = None;
            let mut site_dir: Option<&Path> = None;
            let mut departments: Vec<OrganizationDepartmentEndpoint> = Vec::new();
            let mut idx = 0;
            while idx < tail.len() {
                match tail[idx].as_str() {
                    "--domain" => {
                        domain = tail.get(idx + 1).map(String::as_str);
                        idx += 2;
                    }
                    "--acct" => {
                        acct = tail.get(idx + 1).map(String::as_str);
                        idx += 2;
                    }
                    "--site-dir" => {
                        site_dir = tail.get(idx + 1).map(Path::new);
                        idx += 2;
                    }
                    "--department" => {
                        let spec = tail.get(idx + 1).ok_or("missing value for --department")?;
                        departments.push(parse_department_spec(spec)?);
                        idx += 2;
                    }
                    other if !other.starts_with('-') && positional_out.is_none() => {
                        positional_out = Some(other);
                        idx += 1;
                    }
                    other => return Err(format!("unknown well-known-init option: {other}").into()),
                }
            }
            let id = IdentityBundle::load_from_file(path)?;
            let client = SendClient::new(relay);
            let desc = client.build_signed_well_known_descriptor_with_departments(
                &id,
                Vec::new(),
                departments,
            )?;
            let effective_domain = domain.or_else(|| {
                acct.and_then(|a| {
                    a.trim_start_matches("acct:")
                        .split_once('@')
                        .map(|(_, d)| d)
                })
            });
            let webfinger = effective_domain
                .map(|d| SendClient::build_static_webfinger_document(d, acct, Some(id.did())))
                .transpose()?;
            if let Some(dir) = site_dir {
                let written =
                    SendClient::export_well_known_site_dir(dir, &desc, webfinger.as_ref())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "written": written,
                        "descriptor": desc,
                        "webfinger": webfinger,
                    }))?
                );
            } else {
                let json = serde_json::to_string_pretty(&desc)?;
                if let Some(out) = positional_out {
                    std::fs::write(out, format!("{json}\n"))?;
                }
                println!("{json}");
            }
        }
        "resolve-org" => {
            let domain = args.get(2).ok_or("missing <domain>")?;
            let tail = &args[3..];
            let dept = parse_flag_value(tail, "--department");
            let override_url = parse_flag_value(tail, "--url");
            let client = SendClient::new("https://send.sorane.dev/api/delivery/v1");
            let desc = if let Some(url) = override_url {
                client.fetch_and_verify_well_known_url(url).await?
            } else {
                client.resolve_well_known(domain).await?
            };
            if let Some(dept_name) = dept {
                let (key_hash, relay_url, did) =
                    SendClient::select_well_known_target(&desc, Some(dept_name))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "domain": domain,
                        "department": dept_name,
                        "key_hash": key_hash,
                        "did": did,
                        "relay_url": relay_url,
                        "descriptor": desc,
                    }))?
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&desc)?);
            }
        }
        "watch" => {
            let path = args.get(2).ok_or("missing <keyfile.json>")?;
            let relay = args.get(3).ok_or("missing <relay_base_url>")?;
            let mut quarantine_dir: Option<&Path> = None;
            let mut dest_dir: Option<&Path> = None;
            let mut on_receive: Option<&str> = None;
            let mut idx = 4;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--quarantine-dir" => {
                        quarantine_dir = args.get(idx + 1).map(Path::new);
                        idx += 2;
                    }
                    "--dest-dir" => {
                        dest_dir = args.get(idx + 1).map(Path::new);
                        idx += 2;
                    }
                    "--on-receive" => {
                        on_receive = args.get(idx + 1).map(String::as_str);
                        idx += 2;
                    }
                    other => return Err(format!("unknown watch option: {other}").into()),
                }
            }
            let qdir = quarantine_dir.ok_or("missing --quarantine-dir <dir>")?;
            let id = IdentityBundle::load_from_file(path)?;
            let client = SendClient::new(relay);
            let files = client
                .watch_inbox_once_with_quarantine(&id, qdir, dest_dir, on_receive)
                .await?;
            println!("{}", serde_json::json!({ "saved_files": files }));
        }
        "doctor" => {
            let relay = args.get(2).ok_or("missing <relay_base_url>")?;
            let client = SendClient::new(relay);
            let report = client.diagnose_relay_path().await;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                return Err("relay path diagnostic check failed".into());
            }
        }
        "match-identity" => {
            use std::io::Read;
            let raw = match args.get(2).map(String::as_str) {
                Some("-") | None => {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                }
                Some(path) => std::fs::read_to_string(path)?,
            };
            let out = run_match_identity_json(&raw)?;
            println!("{}", serde_json::to_string(&out)?);
        }
        _ => {
            print_usage();
            return Err("unknown subcommand".into());
        }
    }
    Ok(())
}

#[derive(serde::Deserialize, Default)]
struct IdentityRecordInput {
    name: Option<String>,
    former_name: Option<String>,
    kana: Option<String>,
    birth_date: Option<String>,
    address: Option<String>,
}

impl IdentityRecordInput {
    fn as_borrowed(&self) -> send_identity_match::IdentityRecord<'_> {
        send_identity_match::IdentityRecord {
            name: self.name.as_deref(),
            former_name: self.former_name.as_deref(),
            kana: self.kana.as_deref(),
            birth_date: self.birth_date.as_deref(),
            address: self.address.as_deref(),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum MatchIdentityRequest {
    Compare {
        left: IdentityRecordInput,
        right: IdentityRecordInput,
    },
    FindCandidates {
        subject: IdentityRecordInput,
        roster: Vec<IdentityRecordInput>,
    },
}

fn serialize_field_match(fm: send_identity_match::FieldMatch) -> serde_json::Value {
    use send_identity_match::{FieldMatch, ReviewReason, UnavailableReason};
    match fm {
        FieldMatch::Exact => serde_json::json!({ "status": "exact" }),
        FieldMatch::Different => serde_json::json!({ "status": "different" }),
        FieldMatch::Review(reason) => {
            let r = match reason {
                ReviewReason::VariantCharacter => "VariantCharacter",
                ReviewReason::SubstituteCharacter => "SubstituteCharacter",
                ReviewReason::FormerName => "FormerName",
                ReviewReason::LongVowel => "LongVowel",
                ReviewReason::PartialDate => "PartialDate",
                ReviewReason::AddressSpelling => "AddressSpelling",
            };
            serde_json::json!({ "status": "review", "reason": r })
        }
        FieldMatch::Unavailable(reason) => {
            let r = match reason {
                UnavailableReason::Missing => "Missing",
                UnavailableReason::UnsupportedValue => "UnsupportedValue",
                UnavailableReason::IncomparableScripts => "IncomparableScripts",
                UnavailableReason::InsufficientText => "InsufficientText",
            };
            serde_json::json!({ "status": "unavailable", "reason": r })
        }
    }
}

fn serialize_comparison(c: send_identity_match::Comparison) -> serde_json::Value {
    serde_json::json!({
        "name": serialize_field_match(c.name),
        "kana": serialize_field_match(c.kana),
        "birth_date": serialize_field_match(c.birth_date),
        "address": serialize_field_match(c.address),
    })
}

fn run_match_identity_json(raw: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let req: MatchIdentityRequest = serde_json::from_str(raw)?;
    match req {
        MatchIdentityRequest::Compare { left, right } => {
            let cmp = send_identity_match::compare(left.as_borrowed(), right.as_borrowed());
            let candidate = send_identity_match::RosterCandidate {
                row_index: 0,
                comparison: cmp,
            };
            Ok(serde_json::json!({
                "variant_data_revision": send_identity_match::VARIANT_DATA_REVISION,
                "has_exact_core": candidate.has_exact_core(),
                "comparison": serialize_comparison(cmp),
            }))
        }
        MatchIdentityRequest::FindCandidates { subject, roster } => {
            let borrowed: Vec<_> = roster
                .iter()
                .map(IdentityRecordInput::as_borrowed)
                .collect();
            match send_identity_match::find_candidates(subject.as_borrowed(), &borrowed) {
                Ok(candidates) => {
                    let list: Vec<_> = candidates
                        .into_iter()
                        .map(|c| {
                            serde_json::json!({
                                "row_index": c.row_index,
                                "has_exact_core": c.has_exact_core(),
                                "comparison": serialize_comparison(c.comparison),
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({
                        "variant_data_revision": send_identity_match::VARIANT_DATA_REVISION,
                        "candidates": list,
                    }))
                }
                Err(err) => Ok(serde_json::json!({
                    "variant_data_revision": send_identity_match::VARIANT_DATA_REVISION,
                    "error": err.to_string(),
                    "candidates": [],
                })),
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }

    match run_cli(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes, to_bytes};
    use axum::extract::{Request, State};
    use axum::http::{Method, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::{Json, Router};
    use send_crypto::cose::Es256SigningKeyPair;
    use send_crypto::delegation::{
        GENESIS_AUDIT_HASH, compute_audit_entry_hash, create_audit_entry_v2,
    };
    use send_crypto::mdoc::{
        build_dcql_query, build_oid4vp_session_transcript, encrypt_jwe_compact_ecdh_es,
        jwk_thumbprint_sha256,
    };
    use send_relay_bin::router::{AppState, build_router};
    use send_relay_bin::sqlite_store::SqliteRelayStore;
    use send_relay_core::store::MAX_BLOB_BYTES_PER_KEY;
    use send_relay_core::stream::StreamHub;
    use send_types::{ActorType, OrgOpenAuditAction};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("sorane_cli_{tag}_{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cbor_head(major: u8, n: u64) -> Vec<u8> {
        let m = major << 5;
        if n <= 23 {
            vec![m | (n as u8)]
        } else if n <= 0xff {
            vec![m | 24, n as u8]
        } else if n <= 0xffff {
            let b = (n as u16).to_be_bytes();
            vec![m | 25, b[0], b[1]]
        } else {
            let b = (n as u32).to_be_bytes();
            vec![m | 26, b[0], b[1], b[2], b[3]]
        }
    }
    fn cbor_uint(n: u64) -> Vec<u8> {
        cbor_head(0, n)
    }
    fn cbor_neg(n: i64) -> Vec<u8> {
        cbor_head(1, (-1 - n) as u64)
    }
    fn cbor_bytes(b: &[u8]) -> Vec<u8> {
        [cbor_head(2, b.len() as u64), b.to_vec()].concat()
    }
    fn cbor_text(s: &str) -> Vec<u8> {
        [cbor_head(3, s.len() as u64), s.as_bytes().to_vec()].concat()
    }
    fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = cbor_head(4, items.len() as u64);
        for it in items {
            out.extend_from_slice(it);
        }
        out
    }
    fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = cbor_head(5, entries.len() as u64);
        for (k, v) in entries {
            out.extend_from_slice(k);
            out.extend_from_slice(v);
        }
        out
    }
    fn cbor_tag(tag: u64, inner: &[u8]) -> Vec<u8> {
        [cbor_head(6, tag), inner.to_vec()].concat()
    }

    fn build_test_device_response(
        issuer: &Es256SigningKeyPair,
        device: &Es256SigningKeyPair,
        transcript: &[u8],
    ) -> Vec<u8> {
        let PublicJwk::Ec { x, y, .. } = &device.public_jwk else {
            panic!();
        };
        let cose_key = cbor_map(&[
            (cbor_uint(1), cbor_uint(2)),
            (cbor_neg(-1), cbor_uint(1)),
            (
                cbor_neg(-2),
                cbor_bytes(&Base64UrlUnpadded::decode_vec(x).unwrap()),
            ),
            (
                cbor_neg(-3),
                cbor_bytes(&Base64UrlUnpadded::decode_vec(y).unwrap()),
            ),
        ]);
        let item_inner = cbor_map(&[
            (cbor_text("digestID"), cbor_uint(0)),
            (cbor_text("random"), cbor_bytes(&[1, 2, 3])),
            (cbor_text("elementIdentifier"), cbor_text("family_name")),
            (cbor_text("elementValue"), cbor_text("Sorane")),
        ]);
        let item = cbor_tag(24, &cbor_bytes(&item_inner));
        let d0: [u8; 32] = Sha256::digest(&item).into();
        let mso = cbor_map(&[
            (cbor_text("version"), cbor_text("1.0")),
            (cbor_text("digestAlgorithm"), cbor_text("SHA-256")),
            (cbor_text("docType"), cbor_text("org.iso.18013.5.1.mDL")),
            (
                cbor_text("valueDigests"),
                cbor_map(&[(
                    cbor_text("org.iso.18013.5.1"),
                    cbor_map(&[(cbor_uint(0), cbor_bytes(&d0))]),
                )]),
            ),
            (
                cbor_text("deviceKeyInfo"),
                cbor_map(&[(cbor_text("deviceKey"), cose_key)]),
            ),
            (
                cbor_text("validityInfo"),
                cbor_map(&[
                    (cbor_text("validFrom"), cbor_text("2020-01-01T00:00:00Z")),
                    (cbor_text("validUntil"), cbor_text("2099-01-01T00:00:00Z")),
                ]),
            ),
        ]);
        let mso_wrapped = cbor_tag(24, &cbor_bytes(&mso));
        let prot = cbor_map(&[(cbor_uint(1), cbor_neg(-7))]);
        let issuer_sig_struct = cbor_array(&[
            cbor_text("Signature1"),
            cbor_bytes(&prot),
            cbor_bytes(&[]),
            cbor_bytes(&mso_wrapped),
        ]);
        let issuer_sig = issuer.sign(&issuer_sig_struct).unwrap();
        let issuer_auth = cbor_tag(
            18,
            &cbor_array(&[
                cbor_bytes(&prot),
                cbor_map(&[]),
                cbor_bytes(&mso_wrapped),
                cbor_bytes(&issuer_sig),
            ]),
        );
        let dev_ns = cbor_tag(24, &cbor_bytes(&cbor_map(&[])));
        let dev_auth_arr = cbor_array(&[
            cbor_text("DeviceAuthentication"),
            transcript.to_vec(),
            cbor_text("org.iso.18013.5.1.mDL"),
            dev_ns.clone(),
        ]);
        let dev_auth_payload = cbor_tag(24, &cbor_bytes(&dev_auth_arr));
        let dev_sig_struct = cbor_array(&[
            cbor_text("Signature1"),
            cbor_bytes(&prot),
            cbor_bytes(&[]),
            cbor_bytes(&dev_auth_payload),
        ]);
        let dev_sig = device.sign(&dev_sig_struct).unwrap();
        let device_sig = cbor_tag(
            18,
            &cbor_array(&[
                cbor_bytes(&prot),
                cbor_map(&[]),
                vec![0xf6], // CBOR null
                cbor_bytes(&dev_sig),
            ]),
        );
        cbor_map(&[
            (cbor_text("version"), cbor_text("1.0")),
            (
                cbor_text("documents"),
                cbor_array(&[cbor_map(&[
                    (cbor_text("docType"), cbor_text("org.iso.18013.5.1.mDL")),
                    (
                        cbor_text("issuerSigned"),
                        cbor_map(&[
                            (
                                cbor_text("nameSpaces"),
                                cbor_map(&[(cbor_text("org.iso.18013.5.1"), cbor_array(&[item]))]),
                            ),
                            (cbor_text("issuerAuth"), issuer_auth),
                        ]),
                    ),
                    (
                        cbor_text("deviceSigned"),
                        cbor_map(&[
                            (cbor_text("nameSpaces"), dev_ns),
                            (
                                cbor_text("deviceAuth"),
                                cbor_map(&[(cbor_text("deviceSignature"), device_sig)]),
                            ),
                        ]),
                    ),
                ])]),
            ),
        ])
    }

    #[test]
    fn cli_helpers_parse_scopes_and_format_time() {
        let scopes = parse_scopes_csv("inbox:read, envelope:send , inbox:ack").unwrap();
        assert_eq!(
            scopes,
            vec![
                DelegationScope::InboxRead,
                DelegationScope::EnvelopeSend,
                DelegationScope::InboxAck
            ]
        );
        assert!(parse_scopes_csv(" , ").is_err());
        assert!(parse_scopes_csv("not:a:scope").is_err());

        assert!(now_ms() > 1_000_000_000_000);
        let iso = now_rfc3339();
        assert!(iso.ends_with('Z'));
        assert_eq!(iso.len(), 20);
        assert_eq!(format_rfc3339_utc_ms(0), "1970-01-01T00:00:00Z");
        print_usage();
    }

    #[tokio::test]
    async fn cli_relay_commands_keygen_manifest_send_inbox_ack_alias_and_save_inline() {
        let dir = temp_test_dir("relay");
        let alice_key = dir.join("alice.json");
        let bob_key = dir.join("bob.json");

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_base = format!("http://{addr}/api/delivery/v1");
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: relay_base.clone(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        // keygen
        run_cli(&s(&["send-client", "keygen", alice_key.to_str().unwrap()]))
            .await
            .unwrap();
        run_cli(&s(&["send-client", "keygen", bob_key.to_str().unwrap()]))
            .await
            .unwrap();
        let alice = IdentityBundle::load_from_file(&alice_key).unwrap();
        let bob = IdentityBundle::load_from_file(&bob_key).unwrap();
        let bob_kh = bob.key_hash().unwrap().to_string();

        // manifest
        run_cli(&s(&[
            "send-client",
            "manifest",
            alice_key.to_str().unwrap(),
            &relay_base,
        ]))
        .await
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "manifest",
            bob_key.to_str().unwrap(),
            &relay_base,
            "1",
        ]))
        .await
        .unwrap();

        // send & inbox & ack
        run_cli(&s(&[
            "send-client",
            "send",
            alice_key.to_str().unwrap(),
            &relay_base,
            &bob_kh,
            "hello from cli test",
        ]))
        .await
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "inbox",
            bob_key.to_str().unwrap(),
            &relay_base,
        ]))
        .await
        .unwrap();

        let client = SendClient::new(&relay_base);
        let items = client.fetch_inbox(&bob).await.unwrap();
        assert_eq!(items.len(), 1);
        let text_eid = items[0].envelope_id.to_string();

        // save-file on text-only envelope fails with "envelope has no attachment"
        let no_attach_out = dir.join("no_attach.bin");
        assert!(
            run_cli(&s(&[
                "send-client",
                "save-file",
                bob_key.to_str().unwrap(),
                &relay_base,
                &text_eid,
                no_attach_out.to_str().unwrap(),
            ]))
            .await
            .is_err()
        );

        run_cli(&s(&[
            "send-client",
            "ack",
            bob_key.to_str().unwrap(),
            &relay_base,
            &text_eid,
        ]))
        .await
        .unwrap();

        // Inline attachment saved via save-file
        let inline_res = client
            .send_inline(
                &alice,
                &bob.key_hash().unwrap(),
                b"inline-attachment-bytes",
                Some("note.bin"),
                "application/octet-stream",
            )
            .await
            .unwrap();
        let saved_inline = dir.join("saved_inline.bin");
        run_cli(&s(&[
            "send-client",
            "save-file",
            bob_key.to_str().unwrap(),
            &relay_base,
            &inline_res.envelope_id.to_string(),
            saved_inline.to_str().unwrap(),
        ]))
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(&saved_inline).unwrap(),
            b"inline-attachment-bytes"
        );

        // alias-bind & alias-resolve
        run_cli(&s(&[
            "send-client",
            "alias-bind",
            alice_key.to_str().unwrap(),
            &relay_base,
            "local:cli-alice",
            "CLI Alice",
        ]))
        .await
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "alias-resolve",
            &relay_base,
            "local:cli-alice",
        ]))
        .await
        .unwrap();

        // Unknown subcommand fails
        assert!(run_cli(&s(&["send-client", "nonexistent"])).await.is_err());

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cli_offline_commands_delegate_audit_and_oid4vp() {
        let dir = temp_test_dir("offline");
        let principal_key = dir.join("principal.json");
        let principal = IdentityBundle::generate().unwrap();
        principal.save_to_file(&principal_key).unwrap();
        let agent = IdentityBundle::generate().unwrap();
        let other = IdentityBundle::generate().unwrap();

        // delegate-grant
        run_cli(&s(&[
            "send-client",
            "delegate-grant",
            principal_key.to_str().unwrap(),
            agent.signing.did().as_str(),
            "inbox:read,envelope:send",
            "2",
            "cli-agent",
        ]))
        .await
        .unwrap();

        // delegate-verify
        let vc = issue_delegation_credential(
            &principal.signing,
            send_types::AgentDelegationSubject {
                id: agent.signing.did().clone(),
                principal_did: principal.signing.did().clone(),
                signing_key_id: "#agent-1".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "cli-agent".into(),
                scopes: vec![DelegationScope::InboxRead],
                constraints: None,
                min_manifest_seq: None,
                parent_delegation: None,
            },
            None,
            now_ms() - 1000,
            now_ms() + 3_600_000,
        )
        .unwrap();
        let vc_path = dir.join("vc.json");
        std::fs::write(&vc_path, serde_json::to_string(&vc).unwrap()).unwrap();
        run_cli(&s(&[
            "send-client",
            "delegate-verify",
            vc_path.to_str().unwrap(),
            principal.signing.did().as_str(),
        ]))
        .await
        .unwrap();

        // audit-verify (valid chain + actor mismatch error)
        let e1 = create_audit_entry_v2(
            1,
            GENESIS_AUDIT_HASH,
            OrgOpenAuditAction::Open,
            None,
            Some("d1".into()),
            principal.signing.did().clone(),
            &agent.signing,
            format!("{}#agent-1", principal.signing.did()),
            principal.signing.did().clone(),
            ActorType::AiAgent,
            None,
            None,
            None,
            now_ms() / 1000,
        )
        .unwrap();
        let h1 = compute_audit_entry_hash(&e1).unwrap();
        let e2 = create_audit_entry_v2(
            2,
            h1,
            OrgOpenAuditAction::Ack,
            None,
            Some("d1".into()),
            principal.signing.did().clone(),
            &agent.signing,
            format!("{}#agent-1", principal.signing.did()),
            principal.signing.did().clone(),
            ActorType::AiAgent,
            None,
            None,
            None,
            now_ms() / 1000 + 1,
        )
        .unwrap();
        let audit_path = dir.join("audit.jsonl");
        std::fs::write(
            &audit_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&e1).unwrap(),
                serde_json::to_string(&e2).unwrap()
            ),
        )
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "audit-verify",
            audit_path.to_str().unwrap(),
            agent.signing.did().as_str(),
        ]))
        .await
        .unwrap();
        assert!(
            run_cli(&s(&[
                "send-client",
                "audit-verify",
                audit_path.to_str().unwrap(),
                other.signing.did().as_str(),
            ]))
            .await
            .is_err()
        );

        // oid4vp-dcql-check (unsigned & signed with statutory basis)
        let basis = StatutoryBasis {
            law_name: "番号法".into(),
            provision: "第9条".into(),
            purpose: "税務手続".into(),
            authorized_verifier_id: "jp:gov:nta".into(),
        };
        let basis_path = dir.join("basis.json");
        std::fs::write(&basis_path, serde_json::to_string(&basis).unwrap()).unwrap();
        let dcql = build_dcql_query(
            "mdl",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &[DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "individual_number".into(),
            }],
            Some(&basis),
        )
        .unwrap();
        let dcql_path = dir.join("dcql.json");
        std::fs::write(&dcql_path, &dcql).unwrap();
        run_cli(&s(&[
            "send-client",
            "oid4vp-dcql-check",
            dcql_path.to_str().unwrap(),
            "--signed",
            "--statutory-basis",
            basis_path.to_str().unwrap(),
        ]))
        .await
        .unwrap();
        assert!(
            run_cli(&s(&[
                "send-client",
                "oid4vp-dcql-check",
                dcql_path.to_str().unwrap(),
            ]))
            .await
            .is_err()
        );

        // oid4vp-session-create (valid & malformed claim)
        run_cli(&s(&[
            "send-client",
            "oid4vp-session-create",
            principal.signing.did().as_str(),
            agent.signing.did().as_str(),
            "https://verifier.example",
            principal.signing.did().as_str(),
            "org.iso.18013.5.1:family_name",
            "300",
        ]))
        .await
        .unwrap();
        assert!(
            run_cli(&s(&[
                "send-client",
                "oid4vp-session-create",
                principal.signing.did().as_str(),
                agent.signing.did().as_str(),
                "https://verifier.example",
                principal.signing.did().as_str(),
                "missing_colon",
            ]))
            .await
            .is_err()
        );

        // oid4vp-verify (both unencrypted vp_token and JWE-encrypted JSON & raw CBOR)
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let device = Es256SigningKeyPair::generate().unwrap();
        let issuer_jwk_path = dir.join("issuer_jwk.json");
        std::fs::write(
            &issuer_jwk_path,
            serde_json::to_string(&issuer.public_jwk).unwrap(),
        )
        .unwrap();

        let claims = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "family_name".into(),
        }];
        let session_plain = Oid4vpVerifierSession::create(
            "cli-vp-1",
            principal.signing.did().as_str(),
            agent.signing.did().as_str(),
            "https://verifier.example",
            principal.signing.did().as_str(),
            "deadbeef",
            claims.clone(),
            None,
            now_ms() / 1000 + 600,
        )
        .unwrap();
        let sess_plain_path = dir.join("sess_plain.json");
        std::fs::write(
            &sess_plain_path,
            serde_json::to_string(&session_plain).unwrap(),
        )
        .unwrap();
        let t_plain = build_oid4vp_session_transcript(
            &session_plain.client_id,
            &session_plain.bound_nonce,
            None,
            &session_plain.expected_origin,
        )
        .unwrap();
        let dr_plain = build_test_device_response(&issuer, &device, &t_plain);
        let cred_plain_path = dir.join("cred_plain.json");
        std::fs::write(
            &cred_plain_path,
            serde_json::json!({
                "data": { "vp_token": { "mdl": [Base64UrlUnpadded::encode_string(&dr_plain)] } }
            })
            .to_string(),
        )
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "oid4vp-verify",
            sess_plain_path.to_str().unwrap(),
            agent.signing.did().as_str(),
            cred_plain_path.to_str().unwrap(),
            issuer_jwk_path.to_str().unwrap(),
            "mdl",
        ]))
        .await
        .unwrap();

        // JWE-encrypted JSON vp_token path
        let session_jwe = Oid4vpVerifierSession::create(
            "cli-vp-2",
            principal.signing.did().as_str(),
            agent.signing.did().as_str(),
            "https://verifier.example",
            principal.signing.did().as_str(),
            "cafebabe",
            claims.clone(),
            None,
            now_ms() / 1000 + 600,
        )
        .unwrap();
        let sess_jwe_path = dir.join("sess_jwe.json");
        std::fs::write(&sess_jwe_path, serde_json::to_string(&session_jwe).unwrap()).unwrap();
        let tp = jwk_thumbprint_sha256(&session_jwe.ephemeral_jwe_key.public_jwk).unwrap();
        let t_jwe = build_oid4vp_session_transcript(
            &session_jwe.client_id,
            &session_jwe.bound_nonce,
            Some(&tp),
            &session_jwe.expected_origin,
        )
        .unwrap();
        let dr_jwe = build_test_device_response(&issuer, &device, &t_jwe);
        let inner_json = serde_json::json!({
            "vp_token": { "mdl": [Base64UrlUnpadded::encode_string(&dr_jwe)] }
        })
        .to_string();
        let jwe_str = encrypt_jwe_compact_ecdh_es(
            &session_jwe.ephemeral_jwe_key.public_jwk,
            inner_json.as_bytes(),
        )
        .unwrap();
        let cred_jwe_path = dir.join("cred_jwe.json");
        std::fs::write(
            &cred_jwe_path,
            serde_json::json!({ "data": { "response": jwe_str } }).to_string(),
        )
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "oid4vp-verify",
            sess_jwe_path.to_str().unwrap(),
            agent.signing.did().as_str(),
            cred_jwe_path.to_str().unwrap(),
            issuer_jwk_path.to_str().unwrap(),
        ]))
        .await
        .unwrap();

        // JWE-encrypted raw CBOR path
        let session_raw = Oid4vpVerifierSession::create(
            "cli-vp-3",
            principal.signing.did().as_str(),
            agent.signing.did().as_str(),
            "https://verifier.example",
            principal.signing.did().as_str(),
            "11223344",
            claims,
            None,
            now_ms() / 1000 + 600,
        )
        .unwrap();
        let sess_raw_path = dir.join("sess_raw.json");
        std::fs::write(&sess_raw_path, serde_json::to_string(&session_raw).unwrap()).unwrap();
        let tp_raw = jwk_thumbprint_sha256(&session_raw.ephemeral_jwe_key.public_jwk).unwrap();
        let t_raw = build_oid4vp_session_transcript(
            &session_raw.client_id,
            &session_raw.bound_nonce,
            Some(&tp_raw),
            &session_raw.expected_origin,
        )
        .unwrap();
        let dr_raw = build_test_device_response(&issuer, &device, &t_raw);
        let jwe_raw =
            encrypt_jwe_compact_ecdh_es(&session_raw.ephemeral_jwe_key.public_jwk, &dr_raw)
                .unwrap();
        let cred_raw_path = dir.join("cred_raw.json");
        std::fs::write(
            &cred_raw_path,
            serde_json::json!({ "data": { "response": jwe_raw } }).to_string(),
        )
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "oid4vp-verify",
            sess_raw_path.to_str().unwrap(),
            agent.signing.did().as_str(),
            cred_raw_path.to_str().unwrap(),
            issuer_jwk_path.to_str().unwrap(),
        ]))
        .await
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cli_storage_send_file_and_save_file_blob_roundtrip() {
        #[derive(Default)]
        struct StorageMock {
            manifest: Option<serde_json::Value>,
            profile: Option<serde_json::Value>,
            default_id: Option<String>,
            parts: BTreeMap<u64, Bytes>,
            envelopes: Vec<(String, Vec<u8>)>,
        }

        async fn handler(State(st): State<Arc<Mutex<StorageMock>>>, req: Request) -> Response {
            let (head, body) = req.into_parts();
            let data = to_bytes(body, 10 * 1024 * 1024).await.unwrap();
            let json_body = serde_json::from_slice::<serde_json::Value>(&data)
                .unwrap_or(serde_json::Value::Null);
            let path = head.uri.path().trim_start_matches("/api/delivery/v1");
            let host = head.headers[header::HOST].to_str().unwrap();
            let mut st = st.lock().unwrap();
            let out = match path {
                "/challenge" => serde_json::json!({"nonce": "cli-mock-nonce"}),
                "/storage/buckets" => match head.method {
                    Method::POST => {
                        let p = serde_json::json!({
                            "id": "cli-bucket",
                            "label": json_body["label"],
                            "endpoint": json_body["endpoint"],
                            "bucket": json_body["bucket"],
                            "region": json_body["region"],
                            "forcePathStyle": true,
                            "maxFileBytes": 100_000_000u64,
                            "active": true,
                        });
                        st.profile = Some(p.clone());
                        serde_json::json!({"bucket": p})
                    }
                    Method::PATCH => {
                        st.default_id = json_body["storage_id"].as_str().map(str::to_owned);
                        serde_json::json!({"ok": true})
                    }
                    Method::DELETE => {
                        if let Some(p) = st.profile.as_mut() {
                            p["active"] = serde_json::json!(false);
                        }
                        serde_json::json!({"ok": true})
                    }
                    Method::GET => serde_json::json!({
                        "buckets": st.profile.iter().collect::<Vec<_>>(),
                        "default_id": st.default_id,
                    }),
                    _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
                },
                "/blobs/multipart/initiate" => {
                    serde_json::json!({"upload_id": "up-1", "part_grant": "grant-1"})
                }
                "/blobs/multipart/presign-part" => {
                    let part = json_body["part_number"].as_u64().unwrap();
                    serde_json::json!({
                        "upload_url": format!("http://{host}/parts/{part}"),
                        "required_headers": {},
                        "part_grant": "grant-1",
                    })
                }
                p if p.starts_with("/parts/") => {
                    let part: u64 = p.rsplit('/').next().unwrap().parse().unwrap();
                    st.parts.insert(part, data);
                    return (StatusCode::OK, [("etag", "\"e1\"")], "").into_response();
                }
                "/blobs/multipart/complete" => serde_json::json!({"ok": true}),
                "/submit" => {
                    let eid_digest: [u8; 32] = Sha256::digest(&data).into();
                    let eid = hex::encode(eid_digest);
                    st.envelopes.push((eid, data.to_vec()));
                    serde_json::json!({"ok": true})
                }
                "/inbox" => {
                    let items: Vec<_> = st
                        .envelopes
                        .iter()
                        .map(|(eid, bytes)| {
                            serde_json::json!({
                                "envelope_id": eid,
                                "envelope": format!("sdd1:{}", Base64UrlUnpadded::encode_string(bytes)),
                                "received_at": 1_780_000_000u64,
                            })
                        })
                        .collect();
                    serde_json::json!({"items": items, "next_cursor": null})
                }
                "/object" => {
                    let all: Vec<u8> = st.parts.values().flat_map(|b| b.iter().copied()).collect();
                    return Body::from(all).into_response();
                }
                p if p.ends_with("/presign-download") => {
                    serde_json::json!({"download_url": format!("http://{host}/object")})
                }
                p if p.starts_with("/manifests/") => {
                    if head.method == Method::PUT {
                        st.manifest = Some(json_body);
                        serde_json::json!({"ok": true})
                    } else {
                        st.manifest.clone().unwrap()
                    }
                }
                _ => return StatusCode::NOT_FOUND.into_response(),
            };
            Json(out).into_response()
        }

        let dir = temp_test_dir("storage_cli");
        let st = Arc::new(Mutex::new(StorageMock::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/api/delivery/v1", listener.local_addr().unwrap());
        let app = Router::new().fallback(handler).with_state(st.clone());
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let sender_key = dir.join("sender.json");
        let recip_key = dir.join("recip.json");
        let sender = IdentityBundle::generate().unwrap();
        let recip = IdentityBundle::generate().unwrap();
        sender.save_to_file(&sender_key).unwrap();
        recip.save_to_file(&recip_key).unwrap();
        let recip_kh = recip.key_hash().unwrap().to_string();

        run_cli(&s(&[
            "send-client",
            "manifest",
            recip_key.to_str().unwrap(),
            &base,
        ]))
        .await
        .unwrap();

        let reg_path = dir.join("reg.json");
        std::fs::write(
            &reg_path,
            serde_json::to_string(&StorageBucketRegistration {
                label: "CLI Bucket".into(),
                endpoint: "https://s3.example".into(),
                bucket: "b".into(),
                region: "auto".into(),
                force_path_style: true,
                access_key_id: "ak".into(),
                secret_access_key: "sk".into(),
            })
            .unwrap(),
        )
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "storage-register",
            sender_key.to_str().unwrap(),
            &base,
            reg_path.to_str().unwrap(),
        ]))
        .await
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "storage-default",
            sender_key.to_str().unwrap(),
            &base,
            "cli-bucket",
        ]))
        .await
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "storage-list",
            sender_key.to_str().unwrap(),
            &base,
        ]))
        .await
        .unwrap();

        // send-file + inbox (blob size branch) + save-file (blob download branch)
        let input_file = dir.join("payload.bin");
        std::fs::write(&input_file, b"blob-file-content-12345").unwrap();
        run_cli(&s(&[
            "send-client",
            "send-file",
            sender_key.to_str().unwrap(),
            &base,
            &recip_kh,
            input_file.to_str().unwrap(),
            "cli-bucket",
        ]))
        .await
        .unwrap();
        run_cli(&s(&[
            "send-client",
            "inbox",
            recip_key.to_str().unwrap(),
            &base,
        ]))
        .await
        .unwrap();

        let eid = st.lock().unwrap().envelopes[0].0.clone();
        let output_file = dir.join("restored.bin");
        run_cli(&s(&[
            "send-client",
            "save-file",
            recip_key.to_str().unwrap(),
            &base,
            &eid,
            output_file.to_str().unwrap(),
        ]))
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(&output_file).unwrap(),
            b"blob-file-content-12345"
        );

        run_cli(&s(&[
            "send-client",
            "storage-disable",
            sender_key.to_str().unwrap(),
            &base,
            "cli-bucket",
        ]))
        .await
        .unwrap();

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
