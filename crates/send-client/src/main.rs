// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compact CLI for Sorane Send (`keygen`, `manifest`, `send`, `inbox`, `ack`, `alias-*`, `thread-*`).

use send_client::{IdentityBundle, SendClient};
use send_types::{DeliveryThreadMessageKind, EnvelopeId, KeyHash};
use std::process::ExitCode;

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
  send-client thread-create <keyfile.json> <relay_base_url> <procedure> <participant_key_hash...>
  send-client thread-post <keyfile.json> <relay_base_url> <thread_id> <kind> <envelope>"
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
                        serde_json::json!({
                            "envelope_id": it.envelope_id,
                            "sender_did": it.sender_did,
                            "text": it.payload.text,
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
            "thread-create" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let procedure = args.get(4).ok_or("missing <procedure>")?;
                let mut participants = Vec::new();
                for raw in args.iter().skip(5) {
                    participants.push(raw.parse::<KeyHash>()?);
                }
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let out = client.create_thread(&id, procedure, &participants).await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
            "thread-post" => {
                let path = args.get(2).ok_or("missing <keyfile.json>")?;
                let relay = args.get(3).ok_or("missing <relay_base_url>")?;
                let thread_id = args.get(4).ok_or("missing <thread_id>")?;
                let kind_str = args.get(5).ok_or("missing <kind>")?;
                let envelope = args.get(6).ok_or("missing <envelope>")?;
                let kind: DeliveryThreadMessageKind =
                    serde_json::from_value(serde_json::Value::String(kind_str.clone()))?;
                let id = IdentityBundle::load_from_file(path)?;
                let client = SendClient::new(relay);
                let out = client
                    .post_thread_message(&id, thread_id, kind, envelope)
                    .await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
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
