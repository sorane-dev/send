// SPDX-License-Identifier: MIT OR Apache-2.0
#![doc = include_str!("../README.md")]

mod address;
mod date;
mod name;

/// Revision of the built-in GJS full-edition character clusters.
pub const VARIANT_DATA_REVISION: &str = "dict20261129d/full";

/// Attributes as supplied by the caller. The original values remain borrowed.
#[derive(Clone, Copy, Default)]
pub struct IdentityRecord<'a> {
    pub name: Option<&'a str>,
    /// Supply only when the source explicitly identifies this as a former name.
    pub former_name: Option<&'a str>,
    pub kana: Option<&'a str>,
    pub birth_date: Option<&'a str>,
    pub address: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum FieldMatch {
    /// The two supplied attributes agree at the supported precision.
    Exact,
    Review(ReviewReason),
    Different,
    Unavailable(UnavailableReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewReason {
    VariantCharacter,
    SubstituteCharacter,
    FormerName,
    LongVowel,
    PartialDate,
    AddressSpelling,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableReason {
    Missing,
    UnsupportedValue,
    IncomparableScripts,
    InsufficientText,
}

/// Comparisons of individual attributes. These results contain no input values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Comparison {
    pub name: FieldMatch,
    pub kana: FieldMatch,
    pub birth_date: FieldMatch,
    pub address: FieldMatch,
}

/// A candidate's position in the supplied roster and the attributes that support review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterCandidate {
    pub row_index: usize,
    pub comparison: Comparison,
}

/// A required attribute of the search subject could not be interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CandidateSearchError {
    #[error("subject name unavailable ({0:?})")]
    Name(UnavailableReason),
    #[error("subject birth date unavailable ({0:?})")]
    BirthDate(UnavailableReason),
}

impl RosterCandidate {
    /// Whether current name and complete birth date agree, with no supplied
    /// supporting attribute that conflicts or needs review.
    pub fn has_exact_core(&self) -> bool {
        let comparison = self.comparison;
        let supports_exact = |field| {
            matches!(
                field,
                FieldMatch::Exact | FieldMatch::Unavailable(UnavailableReason::Missing)
            )
        };
        comparison.name == FieldMatch::Exact
            && comparison.birth_date == FieldMatch::Exact
            && supports_exact(comparison.kana)
            && supports_exact(comparison.address)
    }
}

/// Compare two records field by field. The caller retains source and verification context.
pub fn compare(left: IdentityRecord<'_>, right: IdentityRecord<'_>) -> Comparison {
    let name = name::Names::parse(left).compare(&name::Names::parse(right));
    let birth_date = date::compare_dates(left.birth_date, right.birth_date);
    compare_fields(left, right, name, birth_date)
}

/// Return every roster row with comparable and compatible names and birth dates.
///
/// Rows remain in input order. Duplicate names and dates each produce a separate
/// candidate. Address and kana differences remain visible for review.
pub fn find_candidates(
    subject: IdentityRecord<'_>,
    roster: &[IdentityRecord<'_>],
) -> Result<Vec<RosterCandidate>, CandidateSearchError> {
    let subject_names = name::Names::parse(subject);
    subject_names
        .check_searchable()
        .map_err(CandidateSearchError::Name)?;
    let subject_birth = date::parse(subject.birth_date).map_err(CandidateSearchError::BirthDate)?;
    let compatible = |field| matches!(field, FieldMatch::Exact | FieldMatch::Review(_));
    Ok(roster
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(row_index, row)| {
            let row_birth = date::parse(row.birth_date).ok()?;
            let birth_date = date::compare_ranges(subject_birth, row_birth);
            if !compatible(birth_date) {
                return None;
            }
            let name = subject_names.compare(&name::Names::parse(row));
            compatible(name).then(|| RosterCandidate {
                row_index,
                comparison: compare_fields(subject, row, name, birth_date),
            })
        })
        .collect())
}

fn compare_fields(
    left: IdentityRecord<'_>,
    right: IdentityRecord<'_>,
    name: FieldMatch,
    birth_date: FieldMatch,
) -> Comparison {
    Comparison {
        name,
        birth_date,
        kana: compare_prepared(
            name::kana(left.kana),
            name::kana(right.kana),
            name::compare_kana,
        ),
        address: compare_prepared(
            address::parse(left.address),
            address::parse(right.address),
            address::compare_addresses,
        ),
    }
}

fn compare_prepared<T>(
    left: Result<T, UnavailableReason>,
    right: Result<T, UnavailableReason>,
    compare: impl FnOnce(T, T) -> FieldMatch,
) -> FieldMatch {
    use UnavailableReason::{InsufficientText, Missing, UnsupportedValue};

    match (left, right) {
        (Ok(left), Ok(right)) => compare(left, right),
        (Err(UnsupportedValue), _) | (_, Err(UnsupportedValue)) => {
            FieldMatch::Unavailable(UnsupportedValue)
        }
        (Err(InsufficientText), _) | (_, Err(InsufficientText)) => {
            FieldMatch::Unavailable(InsufficientText)
        }
        (Err(Missing), Err(reason)) | (Err(reason), _) | (_, Err(reason)) => {
            FieldMatch::Unavailable(reason)
        }
    }
}

fn nonempty(input: Option<&str>) -> Result<&str, UnavailableReason> {
    use UnavailableReason::{Missing, UnsupportedValue};

    let input = input.ok_or(Missing)?;
    if input.len() > 4096 || input.chars().any(unsupported_character) {
        return Err(UnsupportedValue);
    }
    let input = input.trim();
    if input.is_empty() {
        return Err(Missing);
    }
    Ok(input)
}

fn unsupported_character(c: char) -> bool {
    (c.is_control() && c != '\u{001a}')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{e0100}'..='\u{e01ef}')
}

fn ascii_width(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(u32::from(c) - 0xfee0).unwrap_or(c),
        _ => c,
    }
}

fn substitute(c: char) -> bool {
    matches!(c, '\u{001a}' | '\u{fffd}' | '〓' | '●' | '■' | '?')
}
