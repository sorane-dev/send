// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    FieldMatch, ReviewReason, UnavailableReason, ascii_width, name::normalize_text, nonempty,
    substitute,
};

pub(crate) struct Address {
    place: String,
    parcel: Option<[u32; 3]>,
}

pub(crate) fn parse(input: Option<&str>) -> Result<Address, UnavailableReason> {
    let input = nonempty(input)?;
    let width_folded: String = input.chars().map(ascii_width).collect();
    let text = normalize_text(&width_folded)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !text.chars().any(char::is_alphabetic) {
        return Err(UnavailableReason::InsufficientText);
    }
    if let Some((place, parcel)) = labelled_parcel(&text).or_else(|| dashed_parcel(&text))
        && place.chars().any(char::is_alphabetic)
    {
        return Ok(Address {
            place: place.trim_end().into(),
            parcel: Some(parcel),
        });
    }
    Ok(Address {
        place: text,
        parcel: None,
    })
}

pub(crate) fn compare_addresses(left: Address, right: Address) -> FieldMatch {
    use FieldMatch::{Different, Exact, Review, Unavailable};
    use ReviewReason::{AddressSpelling, SubstituteCharacter};

    if left.parcel != right.parcel || left.place.chars().count() != right.place.chars().count() {
        return Different;
    }
    let mut evidence = false;
    let mut reason = None;
    for (a, b) in left.place.chars().zip(right.place.chars()) {
        if substitute(a) || substitute(b) {
            if !(a.is_alphabetic() || substitute(a)) || !(b.is_alphabetic() || substitute(b)) {
                return Different;
            }
            reason = Some(SubstituteCharacter);
        } else if a == b {
            evidence |= a.is_alphabetic();
        } else if "ヶケヵが".contains(a) && "ヶケヵが".contains(b) {
            reason.get_or_insert(AddressSpelling);
        } else {
            return Different;
        }
    }
    if evidence {
        reason.map_or(Exact, Review)
    } else {
        Unavailable(UnavailableReason::InsufficientText)
    }
}

fn labelled_parcel(text: &str) -> Option<(&str, [u32; 3])> {
    let (start, house) = number_at_end(text.strip_suffix('号')?, true)?;
    let start = start
        .strip_suffix("番地")
        .or_else(|| start.strip_suffix('番'))?;
    let (start, block) = number_at_end(start, true)?;
    let (place, chome) = number_at_end(start.strip_suffix("丁目")?, true)?;
    Some((place, [chome, block, house]))
}

fn dashed_parcel(text: &str) -> Option<(&str, [u32; 3])> {
    const DASH: [char; 5] = ['-', '‐', '−', '–', '―'];
    let (start, house) = number_at_end(text, false)?;
    let (start, block) = number_at_end(start.strip_suffix(DASH)?, false)?;
    let (place, chome) = number_at_end(start.strip_suffix(DASH)?, false)?;
    (!place.ends_with(DASH)).then_some((place, [chome, block, house]))
}

fn number_at_end(text: &str, allow_kanji: bool) -> Option<(&str, u32)> {
    let last = text.chars().next_back()?;
    if last.is_ascii_digit() {
        let place = text.trim_end_matches(|c: char| c.is_ascii_digit());
        return Some((place, text[place.len()..].parse().ok()?));
    }
    if !allow_kanji {
        return None;
    }
    let place = text.trim_end_matches(|c| "一二三四五六七八九十百千".contains(c));
    Some((place, kanji_number(&text[place.len()..])?))
}

fn kanji_number(number: &str) -> Option<u32> {
    if number.is_empty() {
        return None;
    }
    let mut total = 0;
    let mut pending = None;
    let mut limit = 10_000;
    for c in number.chars() {
        let unit = match c {
            '千' => 1000,
            '百' => 100,
            '十' => 10,
            _ => {
                if pending.is_some() {
                    return None;
                }
                pending =
                    Some("一二三四五六七八九".chars().position(|digit| digit == c)? as u32 + 1);
                continue;
            }
        };
        if unit >= limit {
            return None;
        }
        total += pending.take().unwrap_or(1) * unit;
        limit = unit;
    }
    Some(total + pending.unwrap_or(0))
}
