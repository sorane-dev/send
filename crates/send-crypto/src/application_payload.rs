// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic RFC 8610 CDDL compilation and RFC 8949 Section 4.2 dCBOR
//! `ApplicationPayloadV1` pin builder/verifier, byte-for-byte compatible with
//! `protocol/application-payload.ts`.

use std::collections::{BTreeSet, HashMap};

use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::value::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cbor::{CborError, decode_deterministic_cbor, encode_deterministic_cbor};

pub const APPLICATION_PAYLOAD_SCHEMA: &str = "sorane.application.payload.v1";
pub const MAX_INLINE_CBOR_BYTES: usize = 256 * 1024;
const FULL_DATE_TAG: u64 = 1004;

#[derive(Debug, Error)]
pub enum ApplicationPayloadError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid CBOR: {0}")]
    Cbor(#[from] CborError),
    #[error("invalid application payload: {0}")]
    Invalid(String),
    #[error("floating-point values are forbidden in deterministic application CBOR")]
    FloatDisallowed,
    #[error("verification mismatch: {0}")]
    Mismatch(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledProcedureCddl {
    pub schema_uri: String,
    pub schema_version: String,
    pub cddl: String,
    pub cddl_sha256: [u8; 32],
    pub cddl_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpotApplicationPayloadPin {
    pub schema: String,
    pub schema_uri: String,
    pub schema_version: String,
    pub cddl_sha256: String,
    pub payload_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cbor_b64u: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedApplicationPayloadSummary {
    pub schema: String,
    pub schema_uri: String,
    pub schema_version: String,
    pub cddl_sha256: String,
    pub payload_sha256: String,
    pub procedure_id: String,
    pub field_count: usize,
    pub field_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct SubfieldDef {
    id: String,
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    required: bool,
    options: Option<Vec<String>>,
    max_length: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct FieldDef {
    id: String,
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    required: bool,
    sensitivity: Option<String>,
    allowed_roles: Option<Vec<String>>,
    options: Option<Vec<String>>,
    min_items: Option<u64>,
    max_items: Option<u64>,
    max_files: Option<u64>,
    max_length: Option<u64>,
    subfields: Option<Vec<SubfieldDef>>,
    item_fields: Option<Vec<SubfieldDef>>,
}

#[derive(Debug, Clone, Deserialize)]
struct ProcedureMeta {
    id: Option<String>,
    version: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct SpotFormLike {
    id: Option<String>,
    #[serde(rename = "rosterId")]
    roster_id: Option<String>,
    #[serde(rename = "receiverDid")]
    receiver_did: Option<String>,
    fields: Vec<FieldDef>,
    procedure: Option<ProcedureMeta>,
}

fn is_my_number_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "individual_number" | "my_number" | "personal_number"
    )
}

fn is_iso_full_date(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn escape_cddl_string(s: &str) -> Result<String, ApplicationPayloadError> {
    Ok(serde_json::to_string(s)?)
}

fn non_empty_str(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().filter(|s| !s.is_empty())
}

fn procedure_id_and_version(form: &SpotFormLike) -> (String, String) {
    let proc_id = form
        .procedure
        .as_ref()
        .and_then(|p| non_empty_str(&p.id))
        .or_else(|| non_empty_str(&form.roster_id))
        .or_else(|| non_empty_str(&form.id))
        .unwrap_or("spot-form")
        .to_string();
    let version = form
        .procedure
        .as_ref()
        .and_then(|p| p.version.as_ref())
        .and_then(|v| match v {
            serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| "1.0.0".to_string());
    (proc_id, version)
}

fn cddl_type_for_subfield(sf: &SubfieldDef) -> Result<String, ApplicationPayloadError> {
    match sf.field_type.as_str() {
        "text" | "textarea" => {
            let default_max = if sf.field_type == "textarea" {
                2000
            } else {
                256
            };
            let max_len = sf.max_length.unwrap_or(default_max);
            Ok(format!("tstr .size (0..{max_len})"))
        }
        "date" => Ok("full-date".into()),
        "number" => Ok("int".into()),
        "boolean" => Ok("bool".into()),
        "select" => {
            if let Some(opts) = &sf.options
                && !opts.is_empty()
            {
                let quoted: Result<Vec<String>, _> =
                    opts.iter().map(|o| escape_cddl_string(o)).collect();
                return Ok(quoted?.join(" / "));
            }
            Ok("tstr".into())
        }
        "multiselect" => {
            if let Some(opts) = &sf.options
                && !opts.is_empty()
            {
                let quoted: Result<Vec<String>, _> =
                    opts.iter().map(|o| escape_cddl_string(o)).collect();
                return Ok(format!("[* ({})]", quoted?.join(" / ")));
            }
            Ok("[* tstr]".into())
        }
        _ => Ok("FieldValue".into()),
    }
}

fn cddl_type_for_field(field: &FieldDef) -> Result<String, ApplicationPayloadError> {
    match field.field_type.as_str() {
        "text" | "textarea" => {
            let default_max = if field.field_type == "textarea" {
                2000
            } else {
                256
            };
            let max_len = field.max_length.unwrap_or(default_max);
            Ok(format!("tstr .size (0..{max_len})"))
        }
        "date" => Ok("full-date".into()),
        "number" => Ok("int".into()),
        "boolean" => Ok("bool".into()),
        "select" => {
            if let Some(opts) = &field.options
                && !opts.is_empty()
            {
                let quoted: Result<Vec<String>, _> =
                    opts.iter().map(|o| escape_cddl_string(o)).collect();
                return Ok(quoted?.join(" / "));
            }
            Ok("tstr".into())
        }
        "multiselect" => {
            if let Some(opts) = &field.options
                && !opts.is_empty()
            {
                let quoted: Result<Vec<String>, _> =
                    opts.iter().map(|o| escape_cddl_string(o)).collect();
                return Ok(format!("[* ({})]", quoted?.join(" / ")));
            }
            Ok("[* tstr]".into())
        }
        "file" => {
            let min = field.min_items.unwrap_or(0);
            let max = field.max_files.or(field.max_items).unwrap_or(10);
            if max <= 1 {
                Ok("ApplicationAttachment".into())
            } else {
                Ok(format!("[{min}*{max} ApplicationAttachment]"))
            }
        }
        "repeatable_group" => {
            let min = field.min_items.unwrap_or(0);
            let max = field.max_items.unwrap_or(20);
            let subs = field
                .subfields
                .as_deref()
                .or(field.item_fields.as_deref())
                .unwrap_or(&[]);
            let mut sub_parts = Vec::with_capacity(subs.len());
            for sf in subs {
                let opt = if sf.required { "" } else { "? " };
                sub_parts.push(format!("{opt}{}: {}", sf.id, cddl_type_for_subfield(sf)?));
            }
            Ok(format!("[{min}*{max} {{ {} }}]", sub_parts.join(", ")))
        }
        _ => Ok("FieldValue".into()),
    }
}

/// Normalizes CDDL text identically to `canonicalizeCddlText` in `protocol/application-payload.ts`.
pub fn canonicalize_cddl_text(cddl: &str) -> String {
    let normalized = cddl.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = Vec::new();
    for line in normalized.split('\n') {
        let stripped = match line.find(';') {
            Some(idx) => &line[..idx],
            None => line,
        };
        let trimmed_end = stripped.trim_end();
        if !trimmed_end.trim().is_empty() {
            lines.push(trimmed_end);
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Deterministically compiles a `SpotFormV2` JSON descriptor into RFC 8610 CDDL + SHA-256 digest.
pub fn compile_spot_form_to_cddl(
    form_json: &str,
) -> Result<CompiledProcedureCddl, ApplicationPayloadError> {
    let form: SpotFormLike = serde_json::from_str(form_json)?;
    compile_spot_form_like(&form)
}

fn compile_spot_form_like(
    form: &SpotFormLike,
) -> Result<CompiledProcedureCddl, ApplicationPayloadError> {
    let (procedure_id, schema_version) = procedure_id_and_version(form);
    let schema_uri =
        format!("https://send.sorane.dev/schemas/procedures/{procedure_id}/v{schema_version}");

    let mut lines: Vec<String> = vec![
        format!("; Auto-generated deterministic CDDL schema for procedure: {procedure_id}"),
        format!("; Schema URI: {schema_uri}"),
        String::new(),
        "ProcedureFields = {".into(),
    ];

    let mut restricted_ids: Vec<String> = Vec::new();
    let mut roles: BTreeSet<String> = BTreeSet::new();
    for field in &form.fields {
        if field.sensitivity.as_deref() == Some("restricted") {
            restricted_ids.push(escape_cddl_string(&field.id)?);
            if let Some(allowed) = &field.allowed_roles {
                for role in allowed {
                    roles.insert(role.clone());
                }
            } else {
                roles.insert("restricted_officer".into());
            }
            continue;
        }
        let opt = if field.required { "" } else { "? " };
        lines.push(format!(
            "  {opt}{}: {},",
            field.id,
            cddl_type_for_field(field)?
        ));
    }
    lines.push("}".into());

    if !restricted_ids.is_empty() {
        let role_list: Vec<&str> = roles.iter().map(String::as_str).collect();
        lines.push(String::new());
        lines.push(format!(
            "; Role-restricted fields MUST be placed inside restricted_blocks ({})",
            role_list.join(", ")
        ));
        lines.push(format!(
            "RestrictedFieldIds = {}",
            restricted_ids.join(" / ")
        ));
    }

    lines.push(String::new());
    lines.push(r#"full-date = #6.1004(tstr .regexp "^[0-9]{4}-[0-9]{2}-[0-9]{2}$")"#.into());

    let mut cddl = lines.join("\n");
    cddl.push('\n');
    let canonical = canonicalize_cddl_text(&cddl);
    let cddl_sha256 = sha256_bytes(canonical.as_bytes());
    let cddl_sha256_hex = hex::encode(cddl_sha256);

    Ok(CompiledProcedureCddl {
        schema_uri,
        schema_version,
        cddl,
        cddl_sha256,
        cddl_sha256_hex,
    })
}

fn json_to_dcbor_strict(val: &serde_json::Value) -> Result<Value, ApplicationPayloadError> {
    match val {
        serde_json::Value::Null => Ok(Value::Null),
        serde_json::Value::Bool(b) => Ok(Value::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Value::Integer(u.into()))
            } else if let Some(i) = n.as_i64() {
                Ok(Value::Integer(i.into()))
            } else {
                Err(ApplicationPayloadError::FloatDisallowed)
            }
        }
        serde_json::Value::String(s) => Ok(Value::Text(s.clone())),
        serde_json::Value::Array(arr) => {
            let items: Result<Vec<Value>, _> = arr.iter().map(json_to_dcbor_strict).collect();
            Ok(Value::Array(items?))
        }
        serde_json::Value::Object(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map {
                entries.push((Value::Text(k.clone()), json_to_dcbor_strict(v)?));
            }
            Ok(Value::Map(entries))
        }
    }
}

fn parse_int_string(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

/// Builds a canonical `ApplicationPayloadV1` dCBOR pin matching `applicationPayloadFromSpotFormV2`.
pub fn build_application_payload_pin_from_spot_form(
    form_json: &str,
    answers_json: &str,
    entry_id: &str,
    now_sec: u64,
) -> Result<(SpotApplicationPayloadPin, Vec<u8>), ApplicationPayloadError> {
    let form: SpotFormLike = serde_json::from_str(form_json)?;
    let answers: serde_json::Map<String, serde_json::Value> = serde_json::from_str(answers_json)?;
    let compiled = compile_spot_form_like(&form)?;
    let (procedure_id, _) = procedure_id_and_version(&form);

    let field_by_id: HashMap<&str, &FieldDef> =
        form.fields.iter().map(|f| (f.id.as_str(), f)).collect();

    let mut fields_entries: Vec<(Value, Value)> = Vec::new();
    for (key, raw) in &answers {
        if raw.is_null() {
            continue;
        }
        if is_my_number_key(key) {
            // Strictly never store plaintext My Number in dCBOR fields.
            continue;
        }
        let def = field_by_id.get(key.as_str()).copied();
        if def.and_then(|d| d.sensitivity.as_deref()) == Some("restricted") {
            continue;
        }
        let field_type = def.map(|d| d.field_type.as_str()).unwrap_or("");
        let cbor_val = if field_type == "date" {
            match raw {
                serde_json::Value::String(s) if is_iso_full_date(s) => {
                    Value::Tag(FULL_DATE_TAG, Box::new(Value::Text(s.clone())))
                }
                _ => json_to_dcbor_strict(raw)?,
            }
        } else if field_type == "number" {
            match raw {
                serde_json::Value::String(s) => {
                    if let Some(i) = parse_int_string(s) {
                        Value::Integer(i.into())
                    } else {
                        return Err(ApplicationPayloadError::FloatDisallowed);
                    }
                }
                _ => json_to_dcbor_strict(raw)?,
            }
        } else if field_type == "repeatable_group" {
            match raw {
                serde_json::Value::Array(items) => {
                    let sub_defs: HashMap<&str, &SubfieldDef> = def
                        .and_then(|d| d.subfields.as_deref().or(d.item_fields.as_deref()))
                        .unwrap_or(&[])
                        .iter()
                        .map(|sf| (sf.id.as_str(), sf))
                        .collect();
                    let mut out_items = Vec::with_capacity(items.len());
                    for item in items {
                        if let serde_json::Value::Object(obj) = item {
                            let mut row_entries = Vec::new();
                            for (sk, sv) in obj {
                                if sv.is_null() || is_my_number_key(sk) {
                                    continue;
                                }
                                let s_type = sub_defs
                                    .get(sk.as_str())
                                    .map(|s| s.field_type.as_str())
                                    .unwrap_or("");
                                let s_val = if s_type == "date" {
                                    match sv {
                                        serde_json::Value::String(s) if is_iso_full_date(s) => {
                                            Value::Tag(
                                                FULL_DATE_TAG,
                                                Box::new(Value::Text(s.clone())),
                                            )
                                        }
                                        _ => json_to_dcbor_strict(sv)?,
                                    }
                                } else {
                                    json_to_dcbor_strict(sv)?
                                };
                                row_entries.push((Value::Text(sk.clone()), s_val));
                            }
                            out_items.push(Value::Map(row_entries));
                        } else {
                            out_items.push(json_to_dcbor_strict(item)?);
                        }
                    }
                    Value::Array(out_items)
                }
                _ => json_to_dcbor_strict(raw)?,
            }
        } else {
            json_to_dcbor_strict(raw)?
        };
        fields_entries.push((Value::Text(key.clone()), cbor_val));
    }

    let mut payload_entries: Vec<(Value, Value)> = vec![
        (
            Value::Text("schema".into()),
            Value::Text(APPLICATION_PAYLOAD_SCHEMA.into()),
        ),
        (
            Value::Text("schema_uri".into()),
            Value::Text(compiled.schema_uri.clone()),
        ),
        (
            Value::Text("schema_version".into()),
            Value::Text(compiled.schema_version.clone()),
        ),
        (
            Value::Text("cddl_sha256".into()),
            Value::Bytes(compiled.cddl_sha256.to_vec()),
        ),
        (
            Value::Text("procedure_id".into()),
            Value::Text(procedure_id),
        ),
        (
            Value::Text("submitted_at".into()),
            Value::Integer(now_sec.into()),
        ),
        (Value::Text("fields".into()), Value::Map(fields_entries)),
    ];
    if !entry_id.is_empty() {
        payload_entries.push((
            Value::Text("submission_id".into()),
            Value::Text(entry_id.into()),
        ));
    }
    if let Some(did) = non_empty_str(&form.receiver_did) {
        payload_entries.push((Value::Text("organizer_did".into()), Value::Text(did.into())));
    }

    let cbor_bytes = encode_deterministic_cbor(&Value::Map(payload_entries))?;
    let payload_sha256 = hex::encode(sha256_bytes(&cbor_bytes));
    let cbor_b64u = if cbor_bytes.len() <= MAX_INLINE_CBOR_BYTES {
        Some(Base64UrlUnpadded::encode_string(&cbor_bytes))
    } else {
        None
    };

    let pin = SpotApplicationPayloadPin {
        schema: APPLICATION_PAYLOAD_SCHEMA.into(),
        schema_uri: compiled.schema_uri,
        schema_version: compiled.schema_version,
        cddl_sha256: compiled.cddl_sha256_hex,
        payload_sha256,
        cbor_b64u,
    };
    Ok((pin, cbor_bytes))
}

fn find_map_entry<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| match k {
        Value::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn expect_text<'a>(
    entries: &'a [(Value, Value)],
    key: &str,
) -> Result<&'a str, ApplicationPayloadError> {
    match find_map_entry(entries, key) {
        Some(Value::Text(s)) => Ok(s.as_str()),
        _ => Err(ApplicationPayloadError::Invalid(format!(
            "missing or non-text field `{key}` in ApplicationPayloadV1"
        ))),
    }
}

/// Strictly verifies a `SpotApplicationPayloadPin` JSON against the compiled `SpotFormV2` CDDL digest
/// and canonical RFC 8949 Section 4.2 dCBOR bytes.
pub fn verify_application_payload_pin(
    form_json: &str,
    pin_json: &str,
) -> Result<VerifiedApplicationPayloadSummary, ApplicationPayloadError> {
    let compiled = compile_spot_form_to_cddl(form_json)?;
    let pin: SpotApplicationPayloadPin = serde_json::from_str(pin_json)?;

    if pin.schema != APPLICATION_PAYLOAD_SCHEMA {
        return Err(ApplicationPayloadError::Mismatch(format!(
            "schema mismatch: expected {APPLICATION_PAYLOAD_SCHEMA}, got {}",
            pin.schema
        )));
    }
    if pin.schema_uri != compiled.schema_uri {
        return Err(ApplicationPayloadError::Mismatch(
            "schema_uri does not match compiled form CDDL".into(),
        ));
    }
    if pin.schema_version != compiled.schema_version {
        return Err(ApplicationPayloadError::Mismatch(
            "schema_version does not match compiled form CDDL".into(),
        ));
    }
    if pin.cddl_sha256 != compiled.cddl_sha256_hex {
        return Err(ApplicationPayloadError::Mismatch(
            "cddl_sha256 does not match compiled form CDDL digest".into(),
        ));
    }

    let b64u = pin.cbor_b64u.as_deref().ok_or_else(|| {
        ApplicationPayloadError::Invalid("pin omits inline cbor_b64u bytes".into())
    })?;
    if b64u.is_empty()
        || !b64u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApplicationPayloadError::Invalid(
            "invalid cbor_b64u encoding".into(),
        ));
    }
    let cbor_bytes = Base64UrlUnpadded::decode_vec(b64u)
        .map_err(|_| ApplicationPayloadError::Invalid("failed to decode cbor_b64u".into()))?;
    let actual_payload_sha = hex::encode(sha256_bytes(&cbor_bytes));
    if actual_payload_sha != pin.payload_sha256 {
        return Err(ApplicationPayloadError::Mismatch(
            "payload_sha256 mismatch".into(),
        ));
    }

    let decoded = decode_deterministic_cbor(&cbor_bytes)?;
    let entries = match decoded {
        Value::Map(m) => m,
        _ => {
            return Err(ApplicationPayloadError::Invalid(
                "ApplicationPayloadV1 must be a CBOR map".into(),
            ));
        }
    };

    if expect_text(&entries, "schema")? != APPLICATION_PAYLOAD_SCHEMA {
        return Err(ApplicationPayloadError::Mismatch(
            "inner CBOR schema mismatch".into(),
        ));
    }
    if expect_text(&entries, "schema_uri")? != compiled.schema_uri {
        return Err(ApplicationPayloadError::Mismatch(
            "inner CBOR schema_uri mismatch".into(),
        ));
    }
    if expect_text(&entries, "schema_version")? != compiled.schema_version {
        return Err(ApplicationPayloadError::Mismatch(
            "inner CBOR schema_version mismatch".into(),
        ));
    }
    match find_map_entry(&entries, "cddl_sha256") {
        Some(Value::Bytes(bytes)) if bytes.as_slice() == compiled.cddl_sha256.as_slice() => {}
        _ => {
            return Err(ApplicationPayloadError::Mismatch(
                "inner CBOR cddl_sha256 mismatch".into(),
            ));
        }
    }
    let procedure_id = expect_text(&entries, "procedure_id")?.to_string();
    let field_keys: Vec<String> = match find_map_entry(&entries, "fields") {
        Some(Value::Map(f_entries)) => f_entries
            .iter()
            .filter_map(|(k, _)| match k {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => {
            return Err(ApplicationPayloadError::Invalid(
                "missing or non-map `fields` in ApplicationPayloadV1".into(),
            ));
        }
    };

    Ok(VerifiedApplicationPayloadSummary {
        schema: APPLICATION_PAYLOAD_SCHEMA.into(),
        schema_uri: compiled.schema_uri,
        schema_version: compiled.schema_version,
        cddl_sha256: compiled.cddl_sha256_hex,
        payload_sha256: actual_payload_sha,
        procedure_id,
        field_count: field_keys.len(),
        field_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SAMPLE_FORM_JSON: &str = r#"{
  "id": "spot-interop-1",
  "rosterId": "roster_interop_01",
  "receiverDid": "did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEiLCJ5IjoiQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkIifQ",
  "procedure": {
    "id": "interop-sample-v1",
    "version": "1.0.0"
  },
  "fields": [
    { "id": "full_name", "type": "text", "required": true, "sensitivity": "general" },
    { "id": "birth_date", "type": "date", "required": true, "sensitivity": "general" },
    { "id": "child_count", "type": "number", "required": true, "sensitivity": "general" },
    { "id": "has_consent", "type": "boolean", "required": true, "sensitivity": "general" },
    { "id": "bank_kind", "type": "select", "required": true, "options": ["domestic", "yucho"], "sensitivity": "general" },
    { "id": "tags", "type": "multiselect", "required": false, "options": ["urgent", "mail"], "sensitivity": "general" },
    { "id": "my_number_secret", "type": "text", "required": false, "sensitivity": "restricted", "allowed_roles": ["my_number_officer"] }
  ]
}"#;

    pub(crate) const SAMPLE_ANSWERS_JSON: &str = r#"{
  "full_name": "Sorane Taro",
  "birth_date": "1990-04-01",
  "child_count": 2,
  "has_consent": true,
  "bank_kind": "domestic",
  "tags": ["mail"],
  "individual_number": "123456789012",
  "my_number_secret": "should-never-enter-public-fields"
}"#;

    #[test]
    fn compiles_cddl_builds_dcbor_pin_strips_my_number_and_verifies() {
        let compiled = compile_spot_form_to_cddl(SAMPLE_FORM_JSON).unwrap();
        assert_eq!(
            compiled.schema_uri,
            "https://send.sorane.dev/schemas/procedures/interop-sample-v1/v1.0.0"
        );
        assert!(compiled.cddl.contains("birth_date: full-date,"));
        assert!(
            compiled
                .cddl
                .contains("RestrictedFieldIds = \"my_number_secret\"")
        );
        assert!(compiled.cddl.contains("my_number_officer"));

        let (pin, cbor_bytes) = build_application_payload_pin_from_spot_form(
            SAMPLE_FORM_JSON,
            SAMPLE_ANSWERS_JSON,
            "ent_interop_01",
            1_780_000_000,
        )
        .unwrap();
        assert_eq!(pin.schema, APPLICATION_PAYLOAD_SCHEMA);
        assert_eq!(pin.cddl_sha256, compiled.cddl_sha256_hex);
        // Shared cross-language parity vector (also asserted verbatim in test/mobile-dcbor-interop.test.mjs).
        assert_eq!(
            compiled.cddl_sha256_hex,
            "ecaba74ac0b1b2dbfffc197c67659f0aca238057e158eb6e6d32427fb4378499"
        );
        assert_eq!(
            pin.payload_sha256,
            "b6cc175ab7f64de0d4616e11b1eec297298eee777672c4dd74314d7d15899edf"
        );

        // Ensure decoded dCBOR tags birth_date as #6.1004 and excludes My Number & restricted fields.
        let decoded = decode_deterministic_cbor(&cbor_bytes).unwrap();
        let top = match decoded {
            Value::Map(m) => m,
            _ => panic!("expected map"),
        };
        let fields = match find_map_entry(&top, "fields").unwrap() {
            Value::Map(m) => m,
            _ => panic!("expected fields map"),
        };
        assert_eq!(
            find_map_entry(fields, "birth_date"),
            Some(&Value::Tag(
                1004,
                Box::new(Value::Text("1990-04-01".into()))
            ))
        );
        assert_eq!(
            find_map_entry(fields, "child_count"),
            Some(&Value::Integer(2.into()))
        );
        assert!(find_map_entry(fields, "individual_number").is_none());
        assert!(find_map_entry(fields, "my_number_secret").is_none());

        let pin_json = serde_json::to_string(&pin).unwrap();
        let summary = verify_application_payload_pin(SAMPLE_FORM_JSON, &pin_json).unwrap();
        assert_eq!(summary.procedure_id, "interop-sample-v1");
        assert_eq!(summary.field_count, 6);

        // Tampering payload_sha256 or cbor_b64u fails closed.
        let mut tampered_pin = pin.clone();
        tampered_pin.payload_sha256 = "0".repeat(64);
        assert!(
            verify_application_payload_pin(
                SAMPLE_FORM_JSON,
                &serde_json::to_string(&tampered_pin).unwrap()
            )
            .is_err()
        );

        let mut tampered_cddl_pin = pin;
        tampered_cddl_pin.cddl_sha256 = "f".repeat(64);
        assert!(
            verify_application_payload_pin(
                SAMPLE_FORM_JSON,
                &serde_json::to_string(&tampered_cddl_pin).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_floats_fail_closed() {
        let err = build_application_payload_pin_from_spot_form(
            SAMPLE_FORM_JSON,
            r#"{"full_name":"Taro","birth_date":"1990-04-01","child_count":1.5,"has_consent":true,"bank_kind":"domestic"}"#,
            "ent_float",
            1_780_000_000,
        );
        assert!(matches!(err, Err(ApplicationPayloadError::FloatDisallowed)));
    }
}
