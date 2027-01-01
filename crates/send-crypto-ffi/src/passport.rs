// SPDX-License-Identifier: MIT OR Apache-2.0
//! ICAO TD3 passport reads over a platform-owned NFC connection.

use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use passauf::{
    helpers::{get_tlv_tag, get_tlv_value_bytes, parse_tlv},
    icao9303::{calculate_check_digit, do_bac_authentication},
    iso7816::{
        ApduCommand, apdu_read_binary, apdu_read_binary_at_offset, apdu_select_file_by_ef,
        apdu_select_file_by_name,
    },
    pace::{do_pace_authentication, oids::Mapping, password::Password, select_pace_info},
    secure_messaging::{SecureMessaging, SmAlgorithm},
    smartcard_abstractions::{CallbackSmartcard, Smartcard},
    types::{DATA_GROUPS, DataGroupEnum, ParsedDataGroup, pace_infos},
};
use serde::Serialize;

const LDS_AID: [u8; 7] = [0xa0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];
const SW_OK: u16 = 0x9000;
const SW_FILE_NOT_FOUND: u16 = 0x6a82;
const MAX_CARD_ACCESS: usize = 4096;
const DG1_LENGTH: usize = 93;
const MAX_SOD: usize = 32 * 1024;
const MAX_DG: usize = 512 * 1024;
const MAX_EVIDENCE: usize = 2 * 1024 * 1024;
const MIKAKI_MAX_SOD: usize = 8192;
const MIKAKI_MAX_DG11: usize = 4096;
const MIKAKI_PASSPORT_INTAKE_MAX_BYTES: usize = 32 * 1024;

#[uniffi::export(callback_interface)]
pub trait PassportTransport: Send + Sync {
    fn transceive(&self, command: Vec<u8>) -> Option<Vec<u8>>;
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PassportReadError {
    #[error("Invalid MRZ or DG1")]
    InvalidData,
    #[error("The document advertises no supported PACE suite")]
    UnsupportedPace,
    #[error("Passport access failed")]
    AccessFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PassportDg1 {
    pub name: String,
    pub birth_date: String,
    pub expiry_date: String,
    pub sex: Option<String>,
    pub nationality: Option<String>,
}

#[derive(uniffi::Record)]
pub struct PassportEvidence {
    pub attributes: PassportDg1,
    /// Original ICAO files in a versioned local CBOR container.
    pub cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MikakiPassportLinkOnlyPayload {
    pub attributes: PassportDg1,
    /// Canonical `POST /identity/passport/intake` JSON body with `mode: "link_only"` and zero DG2 bytes.
    pub request_json: String,
    pub checked_data_groups: Vec<u8>,
}

#[derive(Serialize)]
struct MikakiPassportEvidenceJson {
    dg1: String,
    sod: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dg11: Option<String>,
}

#[derive(Serialize)]
struct MikakiPassportIntakeRequestJson<'a> {
    evidence: MikakiPassportEvidenceJson,
    mode: &'a str,
}

#[derive(PartialEq, Eq)]
struct MrzKey {
    number: String,
    birth: String,
    expiry: String,
}

impl MrzKey {
    fn parse(line: &str) -> Result<Self, PassportReadError> {
        let line = line.trim();
        if line.len() != 44 || !line.bytes().all(valid_mrz_char) {
            return Err(PassportReadError::InvalidData);
        }
        let number = &line[..9];
        let birth = &line[13..19];
        let expiry = &line[21..27];
        let bytes = line.as_bytes();
        let check =
            |data: &str, digit: u8| calculate_check_digit(&data.to_owned()) == char::from(digit);
        if number.trim_end_matches('<').is_empty()
            || !valid_date(birth)
            || !valid_date(expiry)
            || !check(number, bytes[9])
            || !check(birth, bytes[19])
            || !check(expiry, bytes[27])
            || !check(
                &[&line[..10], &line[13..20], &line[21..43]].concat(),
                bytes[43],
            )
        {
            return Err(PassportReadError::InvalidData);
        }

        Ok(Self {
            number: number.trim_end_matches('<').into(),
            birth: birth.into(),
            expiry: expiry.into(),
        })
    }
}

fn valid_mrz_char(value: u8) -> bool {
    value.is_ascii_uppercase() || value.is_ascii_digit() || value == b'<'
}

fn valid_date(value: &str) -> bool {
    value.as_bytes().iter().all(u8::is_ascii_digit)
        && ("01"..="12").contains(&&value[2..4])
        && ("01"..="31").contains(&&value[4..6])
}

#[uniffi::export]
pub fn read_passport_dg1(
    mrz_line2: String,
    transport: Box<dyn PassportTransport>,
    max_transceive_length: u32,
) -> Result<PassportDg1, PassportReadError> {
    Ok(read_passport(mrz_line2, transport, max_transceive_length, false)?.attributes)
}

#[uniffi::export]
pub fn read_passport_evidence(
    mrz_line2: String,
    transport: Box<dyn PassportTransport>,
    max_transceive_length: u32,
) -> Result<PassportEvidence, PassportReadError> {
    read_passport(mrz_line2, transport, max_transceive_length, true)
}

/// Reads only `EF.DG1`, `EF.SOD`, and optional `EF.DG11` for Mikaki's `link_only` intake contract.
/// Never selects or reads `EF.DG2` portraits or any other data group.
#[uniffi::export]
pub fn read_passport_mikaki_link_only(
    mrz_line2: String,
    transport: Box<dyn PassportTransport>,
    max_transceive_length: u32,
) -> Result<MikakiPassportLinkOnlyPayload, PassportReadError> {
    let key = MrzKey::parse(&mrz_line2)?;
    let mut card = Box::new(CallbackSmartcard::new(|command: &[u8]| {
        if command.len() > max_transceive_length as usize {
            return None;
        }
        transport.transceive(command.to_vec())
    }));
    read_document_mikaki_link_only(&mut card, &key)
}

/// Extracts `EF.DG1`, `EF.SOD`, and optional `EF.DG11` from a local CBOR passport copy for Mikaki's
/// `link_only` intake contract. Strictly strips `EF.DG2` and all other data groups.
#[uniffi::export]
pub fn extract_mikaki_passport_link_only_from_cbor(
    cbor: Vec<u8>,
) -> Result<MikakiPassportLinkOnlyPayload, PassportReadError> {
    if cbor.len() > MAX_EVIDENCE {
        return Err(PassportReadError::InvalidData);
    }
    let invalid = PassportReadError::InvalidData;
    let mut input = cbor.as_slice();
    let parsed: Value = ciborium::de::from_reader_with_recursion_limit(&mut input, 12)
        .map_err(|_| PassportReadError::InvalidData)?;
    let fields = parsed.as_map().ok_or(PassportReadError::InvalidData)?;
    let get = |key: &str| {
        fields
            .iter()
            .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))
    };
    if !input.is_empty() || get("version").and_then(Value::as_integer).map(i128::from) != Some(1) {
        return Err(invalid);
    }
    let sod = get("sod")
        .and_then(Value::as_bytes)
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MIKAKI_MAX_SOD)
        .ok_or(PassportReadError::InvalidData)?;
    let groups_map = get("data_groups")
        .and_then(Value::as_map)
        .ok_or(PassportReadError::InvalidData)?;
    let mut seen_groups = std::collections::BTreeSet::new();
    let mut dg1: Option<&[u8]> = None;
    let mut dg11: Option<&[u8]> = None;
    for (k, v) in groups_map {
        let num_i128 = k
            .as_integer()
            .map(i128::from)
            .ok_or(PassportReadError::InvalidData)?;
        let number = u8::try_from(num_i128).map_err(|_| PassportReadError::InvalidData)?;
        if !(1..=16).contains(&number) || !seen_groups.insert(number) {
            return Err(PassportReadError::InvalidData);
        }
        let raw = v.as_bytes().ok_or(PassportReadError::InvalidData)?;
        match number {
            1 => dg1 = Some(raw.as_slice()),
            11 => dg11 = Some(raw.as_slice()),
            // Strictly ignore DG2 portraits and all other data groups.
            _ => {}
        }
    }
    let dg1 = dg1.ok_or(PassportReadError::InvalidData)?;
    let (_, line2) = dg1_mrz(dg1)?.split_at(44);
    let attributes = parse_dg1(dg1, &MrzKey::parse(line2)?)?;
    let (request_json, checked_data_groups) = encode_mikaki_passport_link_only(dg1, sod, dg11)?;
    Ok(MikakiPassportLinkOnlyPayload {
        attributes,
        request_json,
        checked_data_groups,
    })
}

fn read_passport(
    mrz_line2: String,
    transport: Box<dyn PassportTransport>,
    max_transceive_length: u32,
    collect_evidence: bool,
) -> Result<PassportEvidence, PassportReadError> {
    let key = MrzKey::parse(&mrz_line2)?;
    let mut card = Box::new(CallbackSmartcard::new(|command: &[u8]| {
        if command.len() > max_transceive_length as usize {
            return None;
        }
        transport.transceive(command.to_vec())
    }));
    read_document(&mut card, &key, collect_evidence)
}

fn open_passport_and_read_dg1(
    card: &mut Box<impl Smartcard>,
    key: &MrzKey,
) -> Result<(SecureMessaging, Vec<u8>, PassportDg1), PassportReadError> {
    let mut select_app = apdu_select_file_by_name(LDS_AID.to_vec());
    let mut select_mf = ApduCommand {
        cla: 0,
        ins: 0xa4,
        p1: 0,
        p2: 0x0c,
        data: vec![0x3f, 0x00],
        max_resp_len: 0,
    };
    // Some chips already expose MF and reject explicit selection.
    match select_mf
        .exchange(card, false)
        .map_err(|_| PassportReadError::AccessFailed)?
        .1
    {
        SW_OK | 0x6700 | SW_FILE_NOT_FOUND | 0x6a86 | 0x6d00 => {}
        _ => return Err(PassportReadError::AccessFailed),
    }

    let card_access = &DATA_GROUPS[DataGroupEnum::EFCardAccess as usize];
    let (_, status) = apdu_select_file_by_ef(card_access.file_id)
        .exchange(card, false)
        .map_err(|_| PassportReadError::AccessFailed)?;
    let mut session = match status {
        // BAC is for legacy documents only. A refused or failed PACE never reaches this branch.
        SW_FILE_NOT_FOUND => {
            select_app
                .exchange(card, true)
                .map_err(|_| PassportReadError::AccessFailed)?;
            do_bac_authentication(card, &key.number, &key.birth, &key.expiry)
                .map_err(|_| PassportReadError::AccessFailed)?
                .ok_or(PassportReadError::AccessFailed)?
        }
        SW_OK => {
            let bytes = read_selected_file(card, None, 0x31, MAX_CARD_ACCESS)?;
            let Some(ParsedDataGroup::EFCardAccess(parsed)) =
                (card_access.parser)(&bytes, card_access, false)
            else {
                return Err(PassportReadError::InvalidData);
            };
            let mut suites = pace_infos(&parsed.security_infos);
            // CAM requires DG14 for its chip authentication check. This reader only reads DG1.
            suites.retain(|suite| {
                suite.version == 2 && suite.algorithm.mapping != Mapping::ChipAuthentication
            });
            suites.sort_by_key(|suite| {
                std::cmp::Reverse(match suite.algorithm.cipher {
                    SmAlgorithm::Aes256 => 256,
                    SmAlgorithm::Aes192 => 192,
                    SmAlgorithm::Aes128 => 128,
                    SmAlgorithm::Tdes => 0,
                })
            });
            let suite =
                select_pace_info(&suites).map_err(|_| PassportReadError::UnsupportedPace)?;
            let password = Password::Mrz {
                document_number: key.number.clone(),
                date_of_birth: key.birth.clone(),
                date_of_expiry: key.expiry.clone(),
            };
            let (mut session, _) = do_pace_authentication(card, &suite, &password)
                .map_err(|_| PassportReadError::AccessFailed)?;
            select_app
                .secure_exchange(card, true, Some(&mut session))
                .map_err(|_| PassportReadError::AccessFailed)?;
            session
        }
        _ => return Err(PassportReadError::AccessFailed),
    };

    apdu_select_file_by_ef(0x0101)
        .secure_exchange(card, true, Some(&mut session))
        .map_err(|_| PassportReadError::AccessFailed)?;
    let dg1 = read_selected_file(card, Some(&mut session), 0x61, DG1_LENGTH)?;
    let attributes = parse_dg1(&dg1, key)?;
    Ok((session, dg1, attributes))
}

fn read_document(
    card: &mut Box<impl Smartcard>,
    key: &MrzKey,
    collect_evidence: bool,
) -> Result<PassportEvidence, PassportReadError> {
    let (mut session, dg1, attributes) = open_passport_and_read_dg1(card, key)?;
    let cbor = if collect_evidence {
        read_evidence(card, &mut session, dg1)?
    } else {
        Vec::new()
    };
    Ok(PassportEvidence { attributes, cbor })
}

fn parse_sod_hashes(
    sod: &[u8],
) -> Result<
    (
        passauf::icao9303::DocumentHashAlgorithm,
        std::collections::BTreeMap<u8, Vec<u8>>,
    ),
    PassportReadError,
> {
    let sod_info = &DATA_GROUPS[DataGroupEnum::EFSod as usize];
    let mut sod_buf = sod.to_vec();
    let parsed = (sod_info.parser)(&sod_buf, sod_info, false);
    sod_buf.fill(0);
    let Some(ParsedDataGroup::EFSOD(security)) = parsed else {
        return Err(PassportReadError::InvalidData);
    };
    let mut groups = std::collections::BTreeMap::new();
    for hash in security.data_group_hashes {
        let number =
            u8::try_from(hash.data_group_number).map_err(|_| PassportReadError::InvalidData)?;
        if !(1..=16).contains(&number) || groups.insert(number, hash.hash).is_some() {
            return Err(PassportReadError::InvalidData);
        }
    }
    Ok((security.hash_algorithm, groups))
}

fn encode_mikaki_passport_link_only(
    dg1: &[u8],
    sod: &[u8],
    dg11: Option<&[u8]>,
) -> Result<(String, Vec<u8>), PassportReadError> {
    if dg1.len() != DG1_LENGTH || sod.is_empty() || sod.len() > MIKAKI_MAX_SOD {
        return Err(PassportReadError::InvalidData);
    }
    if let Some(raw_dg11) = dg11
        && (raw_dg11.is_empty() || raw_dg11.len() > MIKAKI_MAX_DG11)
    {
        return Err(PassportReadError::InvalidData);
    }
    let (hash_alg, groups) = parse_sod_hashes(sod)?;
    if groups.get(&1).map(Vec::as_slice) != Some(&hash_alg.hash(dg1)) {
        return Err(PassportReadError::InvalidData);
    }
    let checked_data_groups = if let Some(raw_dg11) = dg11 {
        if groups.get(&11).map(Vec::as_slice) != Some(&hash_alg.hash(raw_dg11)) {
            return Err(PassportReadError::InvalidData);
        }
        vec![1, 11]
    } else {
        vec![1]
    };
    let payload = MikakiPassportIntakeRequestJson {
        evidence: MikakiPassportEvidenceJson {
            dg1: Base64UrlUnpadded::encode_string(dg1),
            sod: Base64UrlUnpadded::encode_string(sod),
            dg11: dg11.map(Base64UrlUnpadded::encode_string),
        },
        mode: "link_only",
    };
    let json = serde_json::to_string(&payload).map_err(|_| PassportReadError::InvalidData)?;
    if json.len() > MIKAKI_PASSPORT_INTAKE_MAX_BYTES {
        return Err(PassportReadError::InvalidData);
    }
    Ok((json, checked_data_groups))
}

fn read_optional_secure_file(
    card: &mut Box<impl Smartcard>,
    session: &mut SecureMessaging,
    fid: u16,
    tag: u8,
    limit: usize,
) -> Result<Option<Vec<u8>>, PassportReadError> {
    let (_, status) = apdu_select_file_by_ef(fid)
        .secure_exchange(card, false, Some(session))
        .map_err(|_| PassportReadError::AccessFailed)?;
    match status {
        SW_FILE_NOT_FOUND => Ok(None),
        SW_OK => read_selected_file(card, Some(session), tag, limit).map(Some),
        _ => Err(PassportReadError::AccessFailed),
    }
}

fn read_document_mikaki_link_only(
    card: &mut Box<impl Smartcard>,
    key: &MrzKey,
) -> Result<MikakiPassportLinkOnlyPayload, PassportReadError> {
    let (mut session, mut dg1, attributes) = open_passport_and_read_dg1(card, key)?;
    let sod_info = &DATA_GROUPS[DataGroupEnum::EFSod as usize];
    let mut sod = read_secure_file(
        card,
        &mut session,
        sod_info.file_id,
        sod_info.tag,
        MIKAKI_MAX_SOD,
    )?;
    let parsed_hashes = parse_sod_hashes(&sod);
    let has_dg11 = match parsed_hashes {
        Ok((hash_alg, groups)) => {
            if groups.get(&1).map(Vec::as_slice) != Some(&hash_alg.hash(&dg1)) {
                dg1.fill(0);
                sod.fill(0);
                return Err(PassportReadError::InvalidData);
            }
            groups.contains_key(&11)
        }
        Err(err) => {
            dg1.fill(0);
            sod.fill(0);
            return Err(err);
        }
    };
    let mut dg11 = if has_dg11 {
        let dg11_info = &DATA_GROUPS[DataGroupEnum::EFDg11 as usize];
        match read_optional_secure_file(
            card,
            &mut session,
            dg11_info.file_id,
            dg11_info.tag,
            MIKAKI_MAX_DG11,
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                dg1.fill(0);
                sod.fill(0);
                return Err(err);
            }
        }
    } else {
        None
    };
    let result = encode_mikaki_passport_link_only(&dg1, &sod, dg11.as_deref());
    dg1.fill(0);
    sod.fill(0);
    if let Some(buf) = &mut dg11 {
        buf.fill(0);
    }
    let (request_json, checked_data_groups) = result?;
    Ok(MikakiPassportLinkOnlyPayload {
        attributes,
        request_json,
        checked_data_groups,
    })
}

fn read_evidence(
    card: &mut Box<impl Smartcard>,
    session: &mut SecureMessaging,
    dg1: Vec<u8>,
) -> Result<Vec<u8>, PassportReadError> {
    let sod_info = &DATA_GROUPS[DataGroupEnum::EFSod as usize];
    let sod = read_secure_file(card, session, sod_info.file_id, sod_info.tag, MAX_SOD)?;
    encode_evidence(dg1, sod, |info| {
        read_secure_file(card, session, info.file_id, info.tag, MAX_DG)
    })
}

fn encode_evidence(
    dg1: Vec<u8>,
    sod: Vec<u8>,
    mut read_group: impl FnMut(&passauf::types::DataGroup) -> Result<Vec<u8>, PassportReadError>,
) -> Result<Vec<u8>, PassportReadError> {
    let sod_info = &DATA_GROUPS[DataGroupEnum::EFSod as usize];
    let Some(ParsedDataGroup::EFSOD(security)) = (sod_info.parser)(&sod, sod_info, false) else {
        return Err(PassportReadError::InvalidData);
    };
    let mut groups = std::collections::BTreeMap::new();
    for hash in security.data_group_hashes {
        let number =
            u8::try_from(hash.data_group_number).map_err(|_| PassportReadError::InvalidData)?;
        if !(1..=16).contains(&number) || groups.insert(number, hash.hash).is_some() {
            return Err(PassportReadError::InvalidData);
        }
    }
    if groups.remove(&1).as_deref() != Some(&security.hash_algorithm.hash(&dg1))
        || !groups.contains_key(&2)
    {
        return Err(PassportReadError::InvalidData);
    }
    let mut entries = vec![(Value::from(1), Value::Bytes(dg1))];
    let mut total = DG1_LENGTH + sod.len();
    for (number, expected) in groups {
        // DG3 and DG4 have separate biometric access requirements.
        if matches!(number, 3 | 4) {
            continue;
        }
        let info = &DATA_GROUPS[DataGroupEnum::EFDg1 as usize + usize::from(number - 1)];
        let raw = read_group(info)?;
        if security.hash_algorithm.hash(&raw) != expected {
            return Err(PassportReadError::InvalidData);
        }
        total += raw.len();
        if total > MAX_EVIDENCE - 512 {
            return Err(PassportReadError::InvalidData);
        }
        entries.push((Value::from(number), Value::Bytes(raw)));
    }
    let evidence = Value::Map(vec![
        (Value::from("version"), Value::from(1)),
        (Value::from("sod"), Value::Bytes(sod)),
        (Value::from("data_groups"), Value::Map(entries)),
    ]);
    let mut cbor = Vec::new();
    ciborium::into_writer(&evidence, &mut cbor).map_err(|_| PassportReadError::InvalidData)?;
    Ok(cbor)
}

fn read_secure_file(
    card: &mut Box<impl Smartcard>,
    session: &mut SecureMessaging,
    fid: u16,
    tag: u8,
    limit: usize,
) -> Result<Vec<u8>, PassportReadError> {
    apdu_select_file_by_ef(fid)
        .secure_exchange(card, true, Some(session))
        .map_err(|_| PassportReadError::AccessFailed)?;
    read_selected_file(card, Some(session), tag, limit)
}

// Parse a local passport copy and check that its data groups match the EF.SOD hashes.
// The returned attributes are unverified. This function does not establish issuer authenticity.
#[uniffi::export]
pub fn inspect_passport_evidence(cbor: Vec<u8>) -> Result<PassportDg1, PassportReadError> {
    if cbor.len() > MAX_EVIDENCE {
        return Err(PassportReadError::InvalidData);
    }
    let invalid = PassportReadError::InvalidData;
    let mut input = cbor.as_slice();
    let parsed: Value = ciborium::de::from_reader_with_recursion_limit(&mut input, 12)
        .map_err(|_| PassportReadError::InvalidData)?;
    let fields = parsed.as_map().ok_or(PassportReadError::InvalidData)?;
    let get = |key: &str| {
        fields
            .iter()
            .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))
    };
    if !input.is_empty() || get("version").and_then(Value::as_integer).map(i128::from) != Some(1) {
        return Err(invalid);
    }
    let sod = get("sod")
        .and_then(Value::as_bytes)
        .filter(|bytes| bytes.len() <= MAX_SOD)
        .ok_or(PassportReadError::InvalidData)?;
    let sod_info = &DATA_GROUPS[DataGroupEnum::EFSod as usize];
    let Some(ParsedDataGroup::EFSOD(security)) = (sod_info.parser)(sod, sod_info, false) else {
        return Err(PassportReadError::InvalidData);
    };
    let mut expected_hashes = std::collections::BTreeMap::new();
    for hash in security.data_group_hashes {
        let number =
            u8::try_from(hash.data_group_number).map_err(|_| PassportReadError::InvalidData)?;
        if !(1..=16).contains(&number) || expected_hashes.insert(number, hash.hash).is_some() {
            return Err(PassportReadError::InvalidData);
        }
    }
    let groups_map = get("data_groups")
        .and_then(Value::as_map)
        .ok_or(PassportReadError::InvalidData)?;
    let mut seen_groups = std::collections::BTreeSet::new();
    let mut dg1: Option<&[u8]> = None;
    for (k, v) in groups_map {
        let num_i128 = k
            .as_integer()
            .map(i128::from)
            .ok_or(PassportReadError::InvalidData)?;
        let number = u8::try_from(num_i128).map_err(|_| PassportReadError::InvalidData)?;
        if !(1..=16).contains(&number) || !seen_groups.insert(number) {
            return Err(PassportReadError::InvalidData);
        }
        let raw = v.as_bytes().ok_or(PassportReadError::InvalidData)?;
        let expected = expected_hashes
            .get(&number)
            .ok_or(PassportReadError::InvalidData)?;
        if security.hash_algorithm.hash(raw) != *expected {
            return Err(PassportReadError::InvalidData);
        }
        if number == 1 {
            dg1 = Some(raw.as_slice());
        }
    }
    let dg1 = dg1.ok_or(PassportReadError::InvalidData)?;
    let (_, line2) = dg1_mrz(dg1)?.split_at(44);
    parse_dg1(dg1, &MrzKey::parse(line2)?)
}

fn read_selected_file(
    card: &mut Box<impl Smartcard>,
    mut session: Option<&mut SecureMessaging>,
    tag: u8,
    limit: usize,
) -> Result<Vec<u8>, PassportReadError> {
    let mut bytes = Vec::new();
    let mut length = None;
    while length != Some(bytes.len()) {
        // First read enough for a BER header, then avoid reads past EOF.
        let offset = bytes.len();
        let mut count = length.map_or(2, |size| size - offset).min(125);
        let mut command = if offset >= 0x8000 {
            apdu_read_binary_at_offset(offset, (count + 2) as u16)
        } else {
            count = count.min(0x8000 - offset);
            apdu_read_binary(offset as u16, count as u16)
        };
        let (chunk, _) = command
            .secure_exchange(card, true, session.as_deref_mut())
            .map_err(|_| PassportReadError::AccessFailed)?;
        let chunk = if offset >= 0x8000 {
            let object = parse_tlv(&chunk)
                .filter(|object| get_tlv_tag(object) == 0x53)
                .ok_or(PassportReadError::InvalidData)?;
            get_tlv_value_bytes(&object)
        } else {
            chunk
        };
        if chunk.is_empty() || chunk.len() > count {
            return Err(PassportReadError::InvalidData);
        }
        bytes.extend_from_slice(&chunk);
        if bytes.first() != Some(&tag) {
            return Err(PassportReadError::InvalidData);
        }
        if length.is_none() {
            length = file_length(&bytes)?;
        }
        if length.is_some_and(|size| size < bytes.len() || size > limit) {
            return Err(PassportReadError::InvalidData);
        }
    }
    Ok(bytes)
}

fn file_length(bytes: &[u8]) -> Result<Option<usize>, PassportReadError> {
    Ok(match bytes {
        [_, length @ 0..=0x7f, ..] => Some(2 + usize::from(*length)),
        [_, 0x81, length, ..] => Some(3 + usize::from(*length)),
        [_, 0x82, high, low, ..] => Some(4 + usize::from(u16::from_be_bytes([*high, *low]))),
        [_, 0x83, high, mid, low, ..] => {
            Some(5 + usize::from(*high) * 65536 + usize::from(*mid) * 256 + usize::from(*low))
        }
        [_, 0x81..=0x83, ..] | [_] => None,
        _ => return Err(PassportReadError::InvalidData),
    })
}

fn dg1_mrz(dg1: &[u8]) -> Result<&str, PassportReadError> {
    dg1.strip_prefix(&[0x61, 91, 0x5f, 0x1f, 88])
        .filter(|data| data.len() == 88 && data.iter().copied().all(valid_mrz_char))
        .and_then(|data| std::str::from_utf8(data).ok())
        .ok_or(PassportReadError::InvalidData)
}

fn parse_dg1(dg1: &[u8], key: &MrzKey) -> Result<PassportDg1, PassportReadError> {
    let (line1, line2) = dg1_mrz(dg1)?.split_at(44);
    if !line1.starts_with('P') || MrzKey::parse(line2)? != *key {
        return Err(PassportReadError::InvalidData);
    }
    let name = line1[5..]
        .split('<')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if name.is_empty() {
        return Err(PassportReadError::InvalidData);
    }
    let nationality = line2[10..13].trim_matches('<');
    Ok(PassportDg1 {
        name,
        birth_date: key.birth.clone(),
        expiry_date: key.expiry.clone(),
        sex: match &line2[20..21] {
            "M" | "F" => Some(line2[20..21].into()),
            _ => None,
        },
        nationality: (!nationality.is_empty()).then(|| nationality.into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use passauf::{
        icao9303::{calculate_initial_ssc_bac, tdes_dec, tdes_enc},
        secure_messaging::{kdf, padding_method_2_pad, retail_mac},
    };
    use std::{collections::VecDeque, sync::Mutex};

    const MRZ: &str = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
    const MF: &[u8] = &[0x00, 0xa4, 0, 0x0c, 2, 0x3f, 0x00];
    const CARD_ACCESS: &[u8] = &[0x00, 0xa4, 2, 0x0c, 2, 0x01, 0x1c];
    const PACE_INFO: &[u8] = &[
        0x30, 18, 6, 10, 4, 0, 0x7f, 0, 7, 2, 2, 4, 2, 2, 2, 1, 2, 2, 1, 13,
    ];

    fn dg1(line2: &str) -> Vec<u8> {
        let line1 = format!("{:<44}", "P<UTOERIKSSON<<ANNA<MARIA").replace(' ', "<");
        [
            &[0x61, 91, 0x5f, 0x1f, 88],
            line1.as_bytes(),
            line2.as_bytes(),
        ]
        .concat()
    }

    fn response(data: &[u8], status: u16) -> Vec<u8> {
        [data, &status.to_be_bytes()].concat()
    }

    struct ScriptedCard(Mutex<VecDeque<(Vec<u8>, Vec<u8>)>>);

    impl PassportTransport for ScriptedCard {
        fn transceive(&self, command: Vec<u8>) -> Option<Vec<u8>> {
            let (expected, response) = self.0.lock().unwrap().pop_front().expect("unexpected APDU");
            assert_eq!(command, expected);
            Some(response)
        }
    }

    impl Drop for ScriptedCard {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert!(self.0.get_mut().unwrap().is_empty(), "unconsumed APDUs");
            }
        }
    }

    #[test]
    fn failed_pace_never_attempts_bac_and_prefers_aes256() {
        let mut strong = PACE_INFO.to_vec();
        strong[13] = 4; // ECDH-GM AES-256.
        let entries = [PACE_INFO, &strong].concat();
        let mse = [
            0, 0x22, 0xc1, 0xa4, 18, 0x80, 10, 4, 0, 0x7f, 0, 7, 2, 2, 4, 2, 4, 0x83, 1, 1, 0x84,
            1, 13,
        ];
        let card = ScriptedCard(Mutex::new(VecDeque::from([
            (MF.to_vec(), response(&[], SW_OK)),
            (CARD_ACCESS.to_vec(), response(&[], SW_OK)),
            (vec![0, 0xb0, 0, 0, 2], response(&[0x31, 40], SW_OK)),
            (vec![0, 0xb0, 0, 2, 40], response(&entries, SW_OK)),
            (mse.to_vec(), response(&[], 0x6300)),
        ])));
        assert!(matches!(
            read_passport_dg1(MRZ.into(), Box::new(card), 261),
            Err(PassportReadError::AccessFailed)
        ));
    }

    #[test]
    fn refused_card_access_is_not_a_legacy_document() {
        let card = ScriptedCard(Mutex::new(VecDeque::from([
            (MF.to_vec(), response(&[], 0x6d00)),
            (CARD_ACCESS.to_vec(), response(&[], 0x6982)),
        ])));
        assert!(matches!(
            read_passport_dg1(MRZ.into(), Box::new(card), 261),
            Err(PassportReadError::AccessFailed)
        ));
    }

    #[test]
    fn checks_the_printed_and_authenticated_chip_mrz() {
        let invalid = format!("{}0", &MRZ[..43]);
        let invalid = invalid.replace("740812", "740810");
        let card = ScriptedCard(Mutex::default());
        assert!(matches!(
            read_passport_dg1(invalid, Box::new(card), 261),
            Err(PassportReadError::InvalidData)
        ));
        let key = MrzKey::parse(MRZ).unwrap();
        let mut wrong_key = MrzKey::parse(MRZ).unwrap();
        wrong_key.birth = "740813".into();
        assert!(matches!(
            parse_dg1(&dg1(MRZ), &wrong_key),
            Err(PassportReadError::InvalidData)
        ));
        assert_eq!(
            parse_dg1(&dg1(MRZ), &key).unwrap().nationality.as_deref(),
            Some("UTO")
        );
    }

    #[test]
    fn passport_evidence_preserves_the_original_files_and_checks_group_hashes() {
        use passauf::{helpers::encode_ber, icao9303::DocumentHashAlgorithm::Sha256};

        let dg1 = dg1(MRZ);
        let dg2 = vec![0x75, 1, 0];
        let dg14 = vec![0x6e, 1, 0];
        let mut hashes = Vec::new();
        for (number, body) in [(1, dg1.as_slice()), (2, &dg2), (3, &[][..]), (14, &dg14)] {
            hashes.extend(encode_ber(
                &[0x30],
                &[
                    encode_ber(&[2], &[number]),
                    encode_ber(&[4], &Sha256.hash(body)),
                ]
                .concat(),
            ));
        }
        let security = encode_ber(
            &[0x30],
            &[
                vec![2, 1, 0],
                encode_ber(
                    &[0x30],
                    &encode_ber(&[6], &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1]),
                ),
                encode_ber(&[0x30], &hashes),
            ]
            .concat(),
        );
        let content = encode_ber(
            &[0x30],
            &[
                encode_ber(&[6], &[0x67, 0x81, 8, 1, 1, 1]),
                encode_ber(&[0xa0], &encode_ber(&[4], &security)),
            ]
            .concat(),
        );
        let signed = encode_ber(&[0x30], &[vec![2, 1, 3, 0x31, 0], content].concat());
        let sod = encode_ber(
            &[0x77],
            &encode_ber(
                &[0x30],
                &[
                    encode_ber(&[6], &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]),
                    encode_ber(&[0xa0], &signed),
                ]
                .concat(),
            ),
        );
        let evidence = encode_evidence(dg1.clone(), sod.clone(), |info| {
            Ok(match info.dg_num {
                2 => dg2.clone(),
                14 => dg14.clone(),
                _ => panic!("unexpected data group"),
            })
        })
        .unwrap();
        let values: Value = ciborium::from_reader(evidence.as_slice()).unwrap();
        let fields = values.as_map().unwrap();
        assert_eq!(fields[1].1.as_bytes(), Some(&sod));
        let groups = fields[2].1.as_map().unwrap();
        assert_eq!(
            groups
                .iter()
                .map(|(_, v)| v.as_bytes().unwrap())
                .collect::<Vec<_>>(),
            [&dg1, &dg2, &dg14]
        );
        assert_eq!(
            inspect_passport_evidence(evidence.clone()).unwrap().name,
            "ERIKSSON ANNA MARIA"
        );
        // Tampering with DG1 after evidence creation must fail EF.SOD hash verification.
        let mut tampered_dg1 = dg1.clone();
        tampered_dg1[10] = b'X';
        let tampered_evidence = Value::Map(vec![
            (Value::from("version"), Value::from(1)),
            (Value::from("sod"), Value::Bytes(sod.clone())),
            (
                Value::from("data_groups"),
                Value::Map(vec![
                    (Value::from(1), Value::Bytes(tampered_dg1)),
                    (Value::from(2), Value::Bytes(dg2.clone())),
                    (Value::from(14), Value::Bytes(dg14.clone())),
                ]),
            ),
        ]);
        let mut tampered_cbor = Vec::new();
        ciborium::into_writer(&tampered_evidence, &mut tampered_cbor).unwrap();
        assert!(matches!(
            inspect_passport_evidence(tampered_cbor),
            Err(PassportReadError::InvalidData)
        ));
        assert!(matches!(
            encode_evidence(dg1, sod, |_| Ok(vec![0x75, 1, 1])),
            Err(PassportReadError::InvalidData)
        ));
    }

    #[test]
    fn legacy_bac_reads_only_authenticated_dg1() {
        // ICAO 9303-11 Appendix D document keys and challenge for the sample MRZ.
        const BAC_MRZ: &str = "L898902C<3UTO6908061F9406236ZE184226B<<<<<14";
        const K_ENC: [u8; 16] = [
            0xab, 0x94, 0xfd, 0xec, 0xf2, 0x67, 0x4f, 0xdf, 0xb9, 0xb3, 0x91, 0xf8, 0x5d, 0x7f,
            0x76, 0xf2,
        ];
        const K_MAC: [u8; 16] = [
            0x79, 0x62, 0xd9, 0xec, 0xe0, 0x3d, 0x1a, 0xcd, 0x4c, 0x76, 0x08, 0x9d, 0xce, 0x13,
            0x15, 0x43,
        ];
        const RND_IC: [u8; 8] = [0x46, 0x08, 0xf9, 0x19, 0x88, 0x70, 0x22, 0x12];
        for corrupt_mac in [false, true] {
            let mut exchanges = 0;
            let mut session = None;
            let mut command_session = None;
            let mut card = Box::new(CallbackSmartcard::new(|command: &[u8]| {
                let answer = match exchanges {
                    0 => {
                        assert_eq!(command, MF);
                        response(&[], SW_OK)
                    }
                    1 => {
                        assert_eq!(command, CARD_ACCESS);
                        response(&[], SW_FILE_NOT_FOUND)
                    }
                    2 => {
                        assert_eq!(command, [&[0, 0xa4, 4, 0x0c, 7][..], &LDS_AID].concat());
                        response(&[], SW_OK)
                    }
                    3 => {
                        assert_eq!(command, [0, 0x84, 0, 0, 8]);
                        response(&RND_IC, SW_OK)
                    }
                    4 => {
                        assert_eq!(&command[..5], &[0, 0x82, 0, 0, 40]);
                        let data = tdes_dec(&K_ENC, &command[5..37]);
                        assert_eq!(&data[8..16], &RND_IC);
                        assert_eq!(
                            &command[37..45],
                            retail_mac(&K_MAC, &padding_method_2_pad(&command[5..37], 8))
                        );
                        let k_ic = [9; 16];
                        let rnd_ifd = &data[..8];
                        let seed: Vec<_> =
                            data[16..].iter().zip(k_ic).map(|(a, b)| a ^ b).collect();
                        let new_session = || {
                            SecureMessaging::new_bac(
                                kdf(SmAlgorithm::Tdes, &seed, 1),
                                kdf(SmAlgorithm::Tdes, &seed, 2),
                                calculate_initial_ssc_bac(&RND_IC, rnd_ifd),
                            )
                        };
                        session = Some(new_session());
                        command_session = Some(new_session());
                        let encrypted = tdes_enc(&K_ENC, &[&RND_IC[..], rnd_ifd, &k_ic].concat());
                        let mac = retail_mac(&K_MAC, &padding_method_2_pad(&encrypted, 8));
                        response(&[encrypted, mac].concat(), SW_OK)
                    }
                    5..=7 => {
                        let (expected, data) = match exchanges {
                            5 => (apdu_select_file_by_ef(0x0101), vec![]),
                            6 => (apdu_read_binary(0, 2), dg1(BAC_MRZ)[..2].to_vec()),
                            _ => (apdu_read_binary(2, 91), dg1(BAC_MRZ)[2..].to_vec()),
                        };
                        let command_session = command_session.as_mut().unwrap();
                        assert_eq!(command, expected.secure_serialize(command_session));
                        command_session.bump_ssc();
                        let sm = session.as_mut().unwrap();
                        sm.bump_ssc();
                        sm.bump_ssc();
                        let mut body = Vec::new();
                        if !data.is_empty() {
                            let encrypted = sm.encrypt(&sm.pad(&data));
                            body.extend_from_slice(&[0x87, encrypted.len() as u8 + 1, 1]);
                            body.extend(encrypted);
                        }
                        body.extend_from_slice(&[0x99, 2, 0x90, 0]);
                        let mut mac = sm.mac(&sm.pad(&[sm.ssc(), &body].concat()));
                        if corrupt_mac && exchanges == 7 {
                            mac[0] ^= 1;
                        }
                        body.extend_from_slice(&[0x8e, 8]);
                        body.extend(mac);
                        response(&body, SW_OK)
                    }
                    _ => panic!("unexpected APDU"),
                };
                exchanges += 1;
                Some(answer)
            }));
            let result = read_document(&mut card, &MrzKey::parse(BAC_MRZ).unwrap(), false)
                .map(|read| read.attributes);
            drop(card);
            assert_eq!(exchanges, 8);
            if corrupt_mac {
                assert!(matches!(result, Err(PassportReadError::AccessFailed)));
            } else {
                let dg1 = result.unwrap();
                assert_eq!(dg1.name, "ERIKSSON ANNA MARIA");
                assert_eq!(dg1.birth_date, "690806");
                assert_eq!(dg1.expiry_date, "940623");
            }
        }
    }

    fn build_sod_for_groups(entries: &[(u8, &[u8])]) -> Vec<u8> {
        use passauf::{helpers::encode_ber, icao9303::DocumentHashAlgorithm::Sha256};
        let mut hashes = Vec::new();
        for (number, body) in entries {
            hashes.extend(encode_ber(
                &[0x30],
                &[
                    encode_ber(&[2], &[*number]),
                    encode_ber(&[4], &Sha256.hash(body)),
                ]
                .concat(),
            ));
        }
        let security = encode_ber(
            &[0x30],
            &[
                vec![2, 1, 0],
                encode_ber(
                    &[0x30],
                    &encode_ber(&[6], &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1]),
                ),
                encode_ber(&[0x30], &hashes),
            ]
            .concat(),
        );
        let content = encode_ber(
            &[0x30],
            &[
                encode_ber(&[6], &[0x67, 0x81, 8, 1, 1, 1]),
                encode_ber(&[0xa0], &encode_ber(&[4], &security)),
            ]
            .concat(),
        );
        let signed = encode_ber(&[0x30], &[vec![2, 1, 3, 0x31, 0], content].concat());
        encode_ber(
            &[0x77],
            &encode_ber(
                &[0x30],
                &[
                    encode_ber(&[6], &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]),
                    encode_ber(&[0xa0], &signed),
                ]
                .concat(),
            ),
        )
    }

    #[test]
    fn mikaki_link_only_reads_only_dg1_sod_and_optional_dg11_never_dg2() {
        const BAC_MRZ: &str = "L898902C<3UTO6908061F9406236ZE184226B<<<<<14";
        const K_ENC: [u8; 16] = [
            0xab, 0x94, 0xfd, 0xec, 0xf2, 0x67, 0x4f, 0xdf, 0xb9, 0xb3, 0x91, 0xf8, 0x5d, 0x7f,
            0x76, 0xf2,
        ];
        const K_MAC: [u8; 16] = [
            0x79, 0x62, 0xd9, 0xec, 0xe0, 0x3d, 0x1a, 0xcd, 0x4c, 0x76, 0x08, 0x9d, 0xce, 0x13,
            0x15, 0x43,
        ];
        const RND_IC: [u8; 8] = [0x46, 0x08, 0xf9, 0x19, 0x88, 0x70, 0x22, 0x12];
        let dg1 = dg1(BAC_MRZ);
        let dg2 = vec![0x75, 1, 0];
        let dg11 = vec![0x6b, 3, 0x5c, 1, 0x01];
        let sod_with_dg11 = build_sod_for_groups(&[(1, &dg1), (2, &dg2), (11, &dg11)]);

        for dg11_present in [true, false] {
            let mut exchanges = 0;
            let mut session = None;
            let mut command_session = None;
            let dg1_clone = dg1.clone();
            let sod_clone = sod_with_dg11.clone();
            let dg11_clone = dg11.clone();
            let mut card = Box::new(CallbackSmartcard::new(|command: &[u8]| {
                let wrap = |session: &mut SecureMessaging, data: &[u8], status: u16| {
                    session.bump_ssc();
                    session.bump_ssc();
                    let mut body = Vec::new();
                    if !data.is_empty() {
                        let encrypted = session.encrypt(&session.pad(data));
                        let len = encrypted.len() + 1;
                        if len < 128 {
                            body.extend_from_slice(&[0x87, len as u8, 1]);
                        } else {
                            body.extend_from_slice(&[0x87, 0x81, len as u8, 1]);
                        }
                        body.extend(encrypted);
                    }
                    body.extend_from_slice(&[0x99, 2, (status >> 8) as u8, status as u8]);
                    let mac = session.mac(&session.pad(&[session.ssc(), &body].concat()));
                    body.extend_from_slice(&[0x8e, 8]);
                    body.extend(mac);
                    response(&body, status)
                };
                let answer = match exchanges {
                    0 => {
                        assert_eq!(command, MF);
                        response(&[], SW_OK)
                    }
                    1 => {
                        assert_eq!(command, CARD_ACCESS);
                        response(&[], SW_FILE_NOT_FOUND)
                    }
                    2 => {
                        assert_eq!(command, [&[0, 0xa4, 4, 0x0c, 7][..], &LDS_AID].concat());
                        response(&[], SW_OK)
                    }
                    3 => {
                        assert_eq!(command, [0, 0x84, 0, 0, 8]);
                        response(&RND_IC, SW_OK)
                    }
                    4 => {
                        let data = tdes_dec(&K_ENC, &command[5..37]);
                        let k_ic = [9; 16];
                        let rnd_ifd = &data[..8];
                        let seed: Vec<_> =
                            data[16..].iter().zip(k_ic).map(|(a, b)| a ^ b).collect();
                        let new_session = || {
                            SecureMessaging::new_bac(
                                kdf(SmAlgorithm::Tdes, &seed, 1),
                                kdf(SmAlgorithm::Tdes, &seed, 2),
                                calculate_initial_ssc_bac(&RND_IC, rnd_ifd),
                            )
                        };
                        session = Some(new_session());
                        command_session = Some(new_session());
                        let encrypted = tdes_enc(&K_ENC, &[&RND_IC[..], rnd_ifd, &k_ic].concat());
                        let mac = retail_mac(&K_MAC, &padding_method_2_pad(&encrypted, 8));
                        response(&[encrypted, mac].concat(), SW_OK)
                    }
                    5 => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_select_file_by_ef(0x0101).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &[], SW_OK)
                    }
                    6 => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_read_binary(0, 2).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &dg1_clone[..2], SW_OK)
                    }
                    7 => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_read_binary(2, 91).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &dg1_clone[2..], SW_OK)
                    }
                    8 => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_select_file_by_ef(0x011d).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &[], SW_OK)
                    }
                    9 => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_read_binary(0, 2).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &sod_clone[..2], SW_OK)
                    }
                    10 => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_read_binary(2, 2).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &sod_clone[2..4], SW_OK)
                    }
                    11 => {
                        let cs = command_session.as_mut().unwrap();
                        let end = (4 + 125).min(sod_clone.len());
                        assert_eq!(
                            command,
                            apdu_read_binary(4, (end - 4) as u16).secure_serialize(cs)
                        );
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &sod_clone[4..end], SW_OK)
                    }
                    12 => {
                        let cs = command_session.as_mut().unwrap();
                        let start = 4 + 125;
                        assert!(sod_clone.len() > start);
                        assert_eq!(
                            command,
                            apdu_read_binary(start as u16, (sod_clone.len() - start) as u16)
                                .secure_serialize(cs)
                        );
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &sod_clone[start..], SW_OK)
                    }
                    13 => {
                        let cs = command_session.as_mut().unwrap();
                        // Must select DG11 (0x010b), never DG2 (0x0102) or DG14 (0x010e).
                        assert_eq!(command, apdu_select_file_by_ef(0x010b).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(
                            session.as_mut().unwrap(),
                            &[],
                            if dg11_present {
                                SW_OK
                            } else {
                                SW_FILE_NOT_FOUND
                            },
                        )
                    }
                    14 if dg11_present => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(command, apdu_read_binary(0, 2).secure_serialize(cs));
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &dg11_clone[..2], SW_OK)
                    }
                    15 if dg11_present => {
                        let cs = command_session.as_mut().unwrap();
                        assert_eq!(
                            command,
                            apdu_read_binary(2, (dg11_clone.len() - 2) as u16).secure_serialize(cs)
                        );
                        cs.bump_ssc();
                        wrap(session.as_mut().unwrap(), &dg11_clone[2..], SW_OK)
                    }
                    _ => panic!("unexpected APDU (must not read DG2/DG14)"),
                };
                exchanges += 1;
                Some(answer)
            }));
            let payload =
                read_document_mikaki_link_only(&mut card, &MrzKey::parse(BAC_MRZ).unwrap())
                    .unwrap();
            drop(card);
            assert_eq!(exchanges, if dg11_present { 16 } else { 14 });
            let parsed: serde_json::Value = serde_json::from_str(&payload.request_json).unwrap();
            assert_eq!(parsed["mode"], "link_only");
            assert!(parsed.get("holder_jwk").is_none());
            assert!(parsed["evidence"].get("dg2").is_none());
            if dg11_present {
                assert_eq!(payload.checked_data_groups, vec![1, 11]);
                assert_eq!(
                    parsed["evidence"]["dg11"],
                    Base64UrlUnpadded::encode_string(&dg11)
                );
            } else {
                assert_eq!(payload.checked_data_groups, vec![1]);
                assert!(parsed["evidence"].get("dg11").is_none());
            }
        }
        // Hash mismatch for DG11 must fail closed.
        let bad_dg11 = vec![0x6b, 3, 0x5c, 1, 0x02];
        assert!(matches!(
            encode_mikaki_passport_link_only(&dg1, &sod_with_dg11, Some(&bad_dg11)),
            Err(PassportReadError::InvalidData)
        ));
    }

    #[test]
    fn mikaki_link_only_from_cbor_strips_dg2_and_validates_bounds() {
        let dg1 = dg1(MRZ);
        let dg2 = vec![0x75, 4, 1, 2, 3, 4];
        let dg11 = vec![0x6b, 3, 0x5c, 1, 0x01];
        let sod = build_sod_for_groups(&[(1, &dg1), (2, &dg2), (11, &dg11)]);
        let evidence = Value::Map(vec![
            (Value::from("version"), Value::from(1)),
            (Value::from("sod"), Value::Bytes(sod.clone())),
            (
                Value::from("data_groups"),
                Value::Map(vec![
                    (Value::from(1), Value::Bytes(dg1.clone())),
                    (Value::from(2), Value::Bytes(dg2)),
                    (Value::from(11), Value::Bytes(dg11.clone())),
                ]),
            ),
        ]);
        let mut cbor = Vec::new();
        ciborium::into_writer(&evidence, &mut cbor).unwrap();
        let payload = extract_mikaki_passport_link_only_from_cbor(cbor).unwrap();
        assert_eq!(payload.checked_data_groups, vec![1, 11]);
        assert_eq!(payload.attributes.name, "ERIKSSON ANNA MARIA");
        let parsed: serde_json::Value = serde_json::from_str(&payload.request_json).unwrap();
        assert_eq!(parsed["mode"], "link_only");
        assert_eq!(
            parsed["evidence"]["dg1"],
            Base64UrlUnpadded::encode_string(&dg1)
        );
        assert_eq!(
            parsed["evidence"]["sod"],
            Base64UrlUnpadded::encode_string(&sod)
        );
        assert_eq!(
            parsed["evidence"]["dg11"],
            Base64UrlUnpadded::encode_string(&dg11)
        );
        assert!(parsed["evidence"].get("dg2").is_none());

        // Bounds enforcement: oversized SOD (> 8192) and DG11 (> 4096) rejected.
        let big_sod = vec![0x77; MIKAKI_MAX_SOD + 1];
        assert!(matches!(
            encode_mikaki_passport_link_only(&dg1, &big_sod, None),
            Err(PassportReadError::InvalidData)
        ));
        let big_dg11 = vec![0x6b; MIKAKI_MAX_DG11 + 1];
        assert!(matches!(
            encode_mikaki_passport_link_only(&dg1, &sod, Some(&big_dg11)),
            Err(PassportReadError::InvalidData)
        ));
    }
}
