// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Self-contained 3-layer eDelivery receipt evidence bundle for offline audit verification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptEvidenceBundle {
    pub schema: String,
    pub envelope_id: EnvelopeId,
    pub relay_base: String,
    pub relay_issuer_did: DidJwk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_did: Option<DidJwk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_did: Option<DidJwk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub collected_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_receipt: Option<DeliveryReceiptCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_receipt: Option<DeliveryReceiptCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_receipt: Option<DeliveryReceiptCredential>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptLayerVerification {
    pub layer: String,
    pub present: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_sha256: Option<String>,
    pub timestamp_present: bool,
    pub timestamp_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_gen_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptVerificationReport {
    pub valid: bool,
    pub all_three_layers_verified: bool,
    pub envelope_id: EnvelopeId,
    pub profile: String,
    pub relay_issuer_did: DidJwk,
    pub submission: ReceiptLayerVerification,
    pub delivery: ReceiptLayerVerification,
    pub recipient: ReceiptLayerVerification,
}

fn did_jwk_alg_label(did: &DidJwk) -> Option<String> {
    match did.decode_public_jwk().ok()? {
        PublicJwk::Ec { crv, .. } if crv == "P-256" => Some("ES256".into()),
        PublicJwk::Akp { alg, .. } => Some(alg),
        _ => None,
    }
}

pub fn resolve_agility_profile(name: Option<&str>) -> Result<(String, AgilityPolicy), ClientError> {
    let label = name.unwrap_or("gov-pqc-2027").trim();
    let policy = AgilityPolicy::parse(label).map_err(|e| ClientError::Malformed(e.to_string()))?;
    Ok((label.into(), policy))
}

#[allow(clippy::too_many_arguments)]
fn verify_one_receipt_layer(
    layer: &str,
    expected_vc_type: &str,
    vc_opt: Option<&DeliveryReceiptCredential>,
    expected_envelope_id: &EnvelopeId,
    expected_issuer: Option<&DidJwk>,
    expected_doc_sha256: Option<&str>,
    policy: &AgilityPolicy,
    expected_tsa_did: Option<&DidJwk>,
    require_timestamp: bool,
) -> ReceiptLayerVerification {
    let Some(vc) = vc_opt else {
        return ReceiptLayerVerification {
            layer: layer.into(),
            present: false,
            verified: false,
            issuer: None,
            alg: None,
            valid_from: None,
            receipt_level: None,
            doc_sha256: None,
            timestamp_present: false,
            timestamp_verified: false,
            timestamp_gen_time: None,
            error: Some("missing_receipt".into()),
        };
    };
    let alg = did_jwk_alg_label(&vc.issuer);
    let receipt_level = vc
        .credential_subject
        .get("receipt_level")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let doc_sha256 = vc
        .credential_subject
        .get("doc_sha256")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let has_ts = vc
        .evidence
        .as_ref()
        .and_then(|e| e.get("pqc_timestamp"))
        .is_some();

    let mut error: Option<String> = None;
    if vc.vc_type.get(1).map(String::as_str) != Some(expected_vc_type) {
        error = Some(format!(
            "unexpected_vc_type: expected {expected_vc_type}, got {:?}",
            vc.vc_type.get(1)
        ));
    } else if vc
        .credential_subject
        .get("envelope_id")
        .and_then(|v| v.as_str())
        != Some(expected_envelope_id.0.to_hex().as_str())
    {
        error = Some("envelope_id_mismatch".into());
    } else if let Err(e) =
        verify_receipt_credential_with_policy(vc, expected_issuer, Some(policy), true)
    {
        error = Some(format!("receipt_verification_failed: {e}"));
    } else if let Some(exp_doc) = expected_doc_sha256
        && doc_sha256.as_deref() != Some(exp_doc)
    {
        error = Some(format!(
            "doc_sha256_mismatch: expected {exp_doc}, got {:?}",
            doc_sha256
        ));
    }

    let mut ts_verified = false;
    let mut ts_gen_time: Option<String> = None;
    if error.is_none() && has_ts {
        match verify_receipt_timestamp_evidence(vc, expected_tsa_did, expected_issuer, Some(policy))
        {
            Ok(()) => {
                ts_verified = true;
                ts_gen_time = vc
                    .evidence
                    .as_ref()
                    .and_then(|e| e.get("pqc_timestamp"))
                    .and_then(|v| serde_json::from_value::<PqcTimestampEvidence>(v.clone()).ok())
                    .map(|ts| ts.gen_time);
            }
            Err(e) => {
                error = Some(format!("timestamp_verification_failed: {e}"));
            }
        }
    } else if error.is_none() && require_timestamp && !has_ts {
        error = Some("missing_pqc_timestamp".into());
    }

    ReceiptLayerVerification {
        layer: layer.into(),
        present: true,
        verified: error.is_none(),
        issuer: Some(vc.issuer.as_str().into()),
        alg,
        valid_from: Some(vc.valid_from.clone()),
        receipt_level,
        doc_sha256,
        timestamp_present: has_ts,
        timestamp_verified: ts_verified,
        timestamp_gen_time: ts_gen_time,
        error,
    }
}

/// Verifies a 3-layer `ReceiptEvidenceBundle` offline against a pinned relay issuer DID,
/// optional recipient DID, optional expected plaintext `doc_sha256`, DS-5x1 agility profile,
/// and optional pinned PQC TSA DID.
#[allow(clippy::too_many_arguments)]
pub fn verify_receipt_evidence_bundle(
    bundle: &ReceiptEvidenceBundle,
    pinned_relay_issuer: Option<&DidJwk>,
    expected_recipient_did: Option<&DidJwk>,
    expected_doc_sha256: Option<&str>,
    profile_name: Option<&str>,
    expected_tsa_did: Option<&DidJwk>,
    require_timestamp: bool,
) -> Result<ReceiptVerificationReport, ClientError> {
    if bundle.schema != "sorane.delivery.receipt_bundle.v1" {
        return Err(ClientError::Malformed(format!(
            "unsupported receipt bundle schema: {}",
            bundle.schema
        )));
    }
    let effective_profile = profile_name.or(bundle.profile.as_deref());
    let (resolved_profile, policy) = resolve_agility_profile(effective_profile)?;
    let relay_issuer = pinned_relay_issuer.unwrap_or(&bundle.relay_issuer_did);
    let recipient_did = expected_recipient_did.or(bundle.recipient_did.as_ref());
    let doc_sha256 = expected_doc_sha256.or(bundle.doc_sha256.as_deref());

    let submission = verify_one_receipt_layer(
        "L1:SubmissionReceiptCredential",
        "SubmissionReceiptCredential",
        bundle.submission_receipt.as_ref(),
        &bundle.envelope_id,
        Some(relay_issuer),
        None,
        &policy,
        expected_tsa_did,
        require_timestamp,
    );
    let delivery = verify_one_receipt_layer(
        "L2:RelayDeliveryReceiptCredential",
        "RelayDeliveryReceiptCredential",
        bundle.delivery_receipt.as_ref(),
        &bundle.envelope_id,
        Some(relay_issuer),
        None,
        &policy,
        expected_tsa_did,
        require_timestamp,
    );
    let recipient = verify_one_receipt_layer(
        "L3:RecipientReceiptCredential",
        "RecipientReceiptCredential",
        bundle.recipient_receipt.as_ref(),
        &bundle.envelope_id,
        recipient_did,
        doc_sha256,
        &policy,
        expected_tsa_did,
        require_timestamp,
    );

    let all_three_layers_verified = submission.verified && delivery.verified && recipient.verified;
    let present_layers_valid = (!submission.present || submission.verified)
        && (!delivery.present || delivery.verified)
        && (!recipient.present || recipient.verified);
    let valid =
        (submission.present || delivery.present || recipient.present) && present_layers_valid;

    Ok(ReceiptVerificationReport {
        valid,
        all_three_layers_verified,
        envelope_id: bundle.envelope_id,
        profile: resolved_profile,
        relay_issuer_did: relay_issuer.clone(),
        submission,
        delivery,
        recipient,
    })
}

pub const RECEIPT_CERTIFICATE_SCHEMA_V1: &str = "sorane.delivery.receipt_certificate.v1";

#[derive(Clone, Debug, Default)]
pub struct ReceiptCertificateOptions<'a> {
    pub title: Option<&'a str>,
    pub organization: Option<&'a str>,
    pub bundle_sha256: Option<&'a str>,
    pub crypto_posture: Option<&'a serde_json::Value>,
    pub generated_at_iso: Option<&'a str>,
}

fn escape_md_cell(value: &str) -> String {
    if value.is_empty() {
        return "—".into();
    }
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace("\r\n", " ")
        .replace('\n', " ")
}

fn shorten_did_md(did: Option<&str>) -> String {
    match did {
        None | Some("") => "—".into(),
        Some(d) if d.len() <= 44 => format!("`{d}`"),
        Some(d) => format!("`{}…{}`", &d[..26], &d[d.len() - 12..]),
    }
}

pub fn compute_receipt_bundle_sha256(
    bundle: &ReceiptEvidenceBundle,
) -> Result<String, ClientError> {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(bundle)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn render_receipt_evidence_markdown(
    bundle: &ReceiptEvidenceBundle,
    report: &ReceiptVerificationReport,
    opts: &ReceiptCertificateOptions<'_>,
) -> String {
    let title = opts
        .title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("soraneSend 送達・受領証明書（3層 PQC 証跡）");
    let generated_at = opts
        .generated_at_iso
        .map(str::to_string)
        .unwrap_or_else(|| send_crypto::delegation::format_rfc3339_utc_ms(bundle.collected_at));
    let collected_iso = send_crypto::delegation::format_rfc3339_utc_ms(bundle.collected_at);
    let status_badge = if report.all_three_layers_verified {
        "3層すべて検証済み（PASS）"
    } else if report.valid {
        "一部受領済み（未到達層あり）"
    } else {
        "検証失敗（FAIL）"
    };

    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!(
        "title: {}\n",
        serde_json::to_string(title).unwrap_or_default()
    ));
    out.push_str(&format!(
        "schema: {}\n",
        serde_json::to_string(RECEIPT_CERTIFICATE_SCHEMA_V1).unwrap_or_default()
    ));
    out.push_str(&format!(
        "bundle_schema: {}\n",
        serde_json::to_string(&bundle.schema).unwrap_or_default()
    ));
    out.push_str(&format!("envelope_id: \"{}\"\n", bundle.envelope_id));
    out.push_str(&format!(
        "profile: {}\n",
        serde_json::to_string(&report.profile).unwrap_or_default()
    ));
    out.push_str(&format!("valid: {}\n", report.valid));
    out.push_str(&format!(
        "all_three_layers_verified: {}\n",
        report.all_three_layers_verified
    ));
    if let Some(org) = opts.organization {
        out.push_str(&format!(
            "organization: {}\n",
            serde_json::to_string(org).unwrap_or_default()
        ));
    }
    if let Some(sha) = opts.bundle_sha256 {
        out.push_str(&format!(
            "bundle_sha256: {}\n",
            serde_json::to_string(sha).unwrap_or_default()
        ));
    }
    out.push_str(&format!(
        "generated_at: {}\n",
        serde_json::to_string(&generated_at).unwrap_or_default()
    ));
    out.push_str("---\n\n");

    out.push_str(&format!("# {title}\n\n"));
    if report.all_three_layers_verified {
        out.push_str("> [!NOTE]\n> L1（受付証明）・L2（リレー引渡証明）・L3（受信者受領証明）の3層すべての暗号署名と整合性が検証されました。\n\n");
    } else if report.valid {
        out.push_str("> [!WARNING]\n> 存在している受領証跡は検証済みですが、3層すべてが揃っていません。相手側の受領確認後に再取得してください。\n\n");
    } else {
        out.push_str("> [!CAUTION]\n> 1つ以上の受領証跡またはタイムスタンプの検証に失敗しました。詳細は下表を確認してください。\n\n");
    }

    out.push_str("## 1. 送達サマリー\n\n| 項目 | 値 |\n| --- | --- |\n");
    out.push_str(&format!("| 検証結果 | **{status_badge}** |\n"));
    out.push_str(&format!(
        "| 検証プロファイル | `{}` |\n",
        escape_md_cell(&report.profile)
    ));
    out.push_str(&format!("| Envelope ID | `{}` |\n", bundle.envelope_id));
    out.push_str(&format!(
        "| 文書 SHA-256 | {} |\n",
        bundle
            .doc_sha256
            .as_deref()
            .map(|s| format!("`{}`", escape_md_cell(s)))
            .unwrap_or_else(|| "—".into())
    ));
    out.push_str(&format!(
        "| 送信者 DID | {} |\n",
        shorten_did_md(bundle.sender_did.as_ref().map(|d| d.as_str()))
    ));
    out.push_str(&format!(
        "| 受信者 DID | {} |\n",
        shorten_did_md(bundle.recipient_did.as_ref().map(|d| d.as_str()))
    ));
    out.push_str(&format!(
        "| リレー URL | `{}` |\n",
        escape_md_cell(&bundle.relay_base)
    ));
    out.push_str(&format!(
        "| リレー発行者 DID | {} |\n",
        shorten_did_md(Some(bundle.relay_issuer_did.as_str()))
    ));
    out.push_str(&format!("| 証跡収集時刻 | {collected_iso} |\n"));
    if let Some(org) = opts.organization {
        out.push_str(&format!("| 作成組織 | {} |\n", escape_md_cell(org)));
    }
    if let Some(sha) = opts.bundle_sha256 {
        out.push_str(&format!(
            "| 証跡バンドル SHA-256 | `{}` |\n",
            escape_md_cell(sha)
        ));
    }

    out.push_str("\n## 2. 3層 PQC 受領証跡の検証結果\n\n");
    out.push_str("| 証跡レイヤー | 状態 | アルゴリズム | 発行者 DID | 発行時刻 | PQC タイムスタンプ | 備考 |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
    let layers = [
        (
            "L1: 受付証明 (SubmissionReceiptCredential)",
            &report.submission,
        ),
        (
            "L2: リレー引渡証明 (RelayDeliveryReceiptCredential)",
            &report.delivery,
        ),
        (
            "L3: 受信者受領証明 (RecipientReceiptCredential)",
            &report.recipient,
        ),
    ];
    for (label, layer) in layers {
        let state = if layer.verified {
            "PASS"
        } else if layer.present {
            "FAIL"
        } else {
            "未発行"
        };
        let ts = if layer.timestamp_verified {
            format!(
                "TSA検証済 ({})",
                escape_md_cell(layer.timestamp_gen_time.as_deref().unwrap_or("OK"))
            )
        } else {
            "—".into()
        };
        let mut notes = Vec::new();
        if let Some(lvl) = layer.receipt_level.as_deref() {
            notes.push(format!("level={lvl}"));
        }
        if let Some(doc) = layer.doc_sha256.as_deref() {
            let prefix = &doc[..doc.len().min(12)];
            notes.push(format!("doc={prefix}…"));
        }
        if let Some(err) = layer.error.as_deref() {
            notes.push(err.to_string());
        }
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            escape_md_cell(label),
            state,
            escape_md_cell(layer.alg.as_deref().unwrap_or("—")),
            shorten_did_md(layer.issuer.as_deref()),
            escape_md_cell(layer.valid_from.as_deref().unwrap_or("—")),
            ts,
            escape_md_cell(&notes.join(" / ")),
        ));
    }

    let has_posture = opts
        .crypto_posture
        .and_then(|v| v.as_object())
        .is_some_and(|m| !m.is_empty());
    if let Some(map) = opts.crypto_posture.and_then(|v| v.as_object())
        && !map.is_empty()
    {
        out.push_str("\n## 3. 暗号ポスチャ監査スナップショット\n\n");
        let scalar_rows: Vec<String> = map
            .iter()
            .filter(|(_, v)| !v.is_null() && !v.is_object() && !v.is_array())
            .map(|(k, v)| {
                let val_str = match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                format!("| `{}` | {} |", escape_md_cell(k), escape_md_cell(&val_str))
            })
            .collect();
        if !scalar_rows.is_empty() {
            out.push_str("| 項目 | 値 |\n| --- | --- |\n");
            for row in scalar_rows {
                out.push_str(&row);
                out.push('\n');
            }
        } else {
            out.push_str("```json\n");
            out.push_str(&serde_json::to_string_pretty(map).unwrap_or_default());
            out.push_str("\n```\n");
        }
    }

    let sec_num = if has_posture { 4 } else { 3 };
    out.push_str(&format!("\n## {sec_num}. オフライン再検証手順\n\n"));
    out.push_str("本証明書は `sorane.delivery.receipt_bundle.v1` JSON バンドルから決定的に生成されています。第三者監査時は JSON バンドルの SHA-256 一致を確認のうえ、以下のコマンドでオフライン再検証できます。\n\n```sh\n");
    out.push_str("send-client receipt-verify receipt-bundle.json \\\n");
    out.push_str(&format!("  --profile {} \\\n", report.profile));
    if let Some(doc) = bundle.doc_sha256.as_deref() {
        out.push_str(&format!("  --doc-sha256 {doc} \\\n"));
    }
    out.push_str("  --require-all-layers\n```\n\n");
    out.push_str("PDF/A-2b 形式での長期保存用出力（`soraneMark` / `sorane-typeset` 連携）:\n\n```sh\nsorane-typeset --auto-fonts --page-size A4 --pdf-standard pdf-a2b -o receipt-certificate.pdf receipt-certificate.md\n```\n");
    out
}

pub fn export_markdown_to_pdf_with_typeset(
    md_path: &Path,
    pdf_path: &Path,
    pdf_standard: Option<&str>,
    typeset_bin: Option<&str>,
) -> Result<(), ClientError> {
    if let Some(std_name) = pdf_standard
        && !matches!(std_name, "pdf-a2b" | "pdf-ua1" | "pdf-a2b-ua1")
    {
        return Err(ClientError::Malformed(format!(
            "unsupported pdf standard: {std_name}"
        )));
    }
    let bin = typeset_bin
        .map(str::to_string)
        .or_else(|| std::env::var("SORANE_TYPESET_BIN").ok())
        .unwrap_or_else(|| "sorane-typeset".into());
    let mut cmd = std::process::Command::new(&bin);
    cmd.args(["--auto-fonts", "--page-size", "A4"]);
    if let Some(std_name) = pdf_standard {
        cmd.args(["--pdf-standard", std_name]);
    }
    cmd.arg("-o").arg(pdf_path).arg(md_path);
    let output = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ClientError::Malformed(format!(
                "sorane-typeset binary not found ({bin}). Install soraneMark / sorane-typeset or set SORANE_TYPESET_BIN."
            ))
        } else {
            ClientError::Io(e)
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClientError::Malformed(format!(
            "sorane-typeset failed ({}): {}",
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}
