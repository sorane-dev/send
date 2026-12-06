// SPDX-License-Identifier: MIT OR Apache-2.0

use unicode_normalization::UnicodeNormalization;

use crate::{
    FieldMatch, IdentityRecord, ReviewReason, UnavailableReason, ascii_width, compare_prepared,
    nonempty, substitute,
};

pub(crate) struct Names {
    current: Result<Name, UnavailableReason>,
    former: Result<Name, UnavailableReason>,
}

impl Names {
    pub(crate) fn parse(record: IdentityRecord<'_>) -> Self {
        Self {
            current: parse_name(record.name),
            former: parse_name(record.former_name),
        }
    }

    pub(crate) fn check_searchable(&self) -> Result<(), UnavailableReason> {
        match (&self.current, &self.former) {
            (Ok(_), _) | (_, Ok(_)) => Ok(()),
            (Err(UnavailableReason::Missing), Err(reason)) | (Err(reason), _) => Err(*reason),
        }
    }

    pub(crate) fn compare(&self, other: &Self) -> FieldMatch {
        let current = compare_prepared(
            self.current.as_ref().map_err(|e| *e),
            other.current.as_ref().map_err(|e| *e),
            compare_name,
        );
        if matches!(current, FieldMatch::Exact | FieldMatch::Review(_)) {
            return current;
        }
        // A former name supports review only when the entire supplied spelling agrees.
        let agrees = |left: &Result<Name, _>, right: &Result<Name, _>| matches!((left, right), (Ok(left), Ok(right)) if compare_name(left, right) == FieldMatch::Exact);
        if agrees(&self.former, &other.current)
            || agrees(&self.current, &other.former)
            || agrees(&self.former, &other.former)
        {
            return FieldMatch::Review(ReviewReason::FormerName);
        }
        current
    }
}

struct Name {
    text: Vec<char>,
    boundary: Option<usize>,
    script: Script,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    Japanese,
    Other,
    Mixed,
}

fn parse_name(input: Option<&str>) -> Result<Name, UnavailableReason> {
    let input = nonempty(input)?;
    let folded: String = input.chars().map(ascii_width).collect();
    let folded = normalize_text(&folded);
    if folded.chars().any(|c| !name_character(c)) {
        return Err(UnavailableReason::UnsupportedValue);
    }
    if !folded.chars().any(char::is_alphabetic) {
        return Err(UnavailableReason::InsufficientText);
    }
    let contains_japanese = folded.chars().any(japanese);
    let contains_other = folded.chars().any(|c| c.is_alphabetic() && !japanese(c));
    let script = match (contains_japanese, contains_other) {
        (true, true) => Script::Mixed,
        (true, false) => Script::Japanese,
        _ => Script::Other,
    };
    let mut parts = folded.split_whitespace();
    let boundary = match (parts.next(), parts.next(), parts.next()) {
        (Some(family), Some(_), None) if script == Script::Japanese => Some(family.chars().count()),
        _ => None,
    };
    let text = if script == Script::Japanese {
        folded.chars().filter(|c| !c.is_whitespace()).collect()
    } else {
        folded
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .map(|c| c.to_ascii_uppercase())
            .collect()
    };
    Ok(Name {
        text,
        boundary,
        script,
    })
}

pub(crate) fn normalize_text(input: &str) -> String {
    // Unicode NFC can map CJK compatibility ideographs to other character
    // codes. Keep those spellings available to the variant comparison.
    let mut output = String::new();
    let mut start = 0;
    for (index, c) in input
        .char_indices()
        .filter(|(_, c)| compatibility_ideograph(*c))
    {
        output.extend(input[start..index].nfc());
        output.push(c);
        start = index + c.len_utf8();
    }
    output.extend(input[start..].nfc());
    output
}

fn name_character(c: char) -> bool {
    c.is_alphabetic()
        || c.is_whitespace()
        || substitute(c)
        || matches!(c, '-' | '\'' | '’' | '・' | '·' | '.')
}

fn compatibility_ideograph(c: char) -> bool {
    matches!(c, '\u{f900}'..='\u{faff}' | '\u{2f800}'..='\u{2fa1f}')
}

fn han(c: char) -> bool {
    compatibility_ideograph(c)
        || matches!(c, '々' | '〆' | '〇' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}'
            | '\u{20000}'..='\u{2ee5f}' | '\u{30000}'..='\u{33479}')
}

fn japanese(c: char) -> bool {
    han(c) || matches!(c, 'ぁ'..='ゖ' | 'ゝ'..='ゞ' | 'ァ'..='ヺ' | 'ー'..='ヾ' | 'ｦ'..='ﾝ')
}

fn compare_name(left: &Name, right: &Name) -> FieldMatch {
    use FieldMatch::{Different, Exact, Review, Unavailable};
    use ReviewReason::{SubstituteCharacter, VariantCharacter};

    if matches!(
        (left.script, right.script),
        (Script::Japanese, Script::Other) | (Script::Other, Script::Japanese)
    ) {
        return Unavailable(UnavailableReason::IncomparableScripts);
    }
    if left.text.len() != right.text.len()
        || matches!((left.boundary, right.boundary), (Some(a), Some(b)) if a != b)
    {
        return Different;
    }

    let mut evidence = false;
    let mut reason = None;
    for (&a, &b) in left.text.iter().zip(&right.text) {
        if substitute(a) || substitute(b) {
            if !(a.is_alphabetic() || substitute(a)) || !(b.is_alphabetic() || substitute(b)) {
                return Different;
            }
            reason = Some(SubstituteCharacter);
        } else if a == b {
            evidence |= a.is_alphabetic();
        } else if han(a) && han(b) && cluster(a).is_some_and(|id| Some(id) == cluster(b)) {
            evidence = true;
            reason.get_or_insert(VariantCharacter);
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

fn cluster(c: char) -> Option<u32> {
    const TABLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/variant-clusters.bin"));
    let (members, _) = TABLE.as_chunks::<8>();
    let index = members
        .binary_search_by_key(&u32::from(c), |&[a, b, c, d, _, _, _, _]| {
            u32::from_le_bytes([a, b, c, d])
        })
        .ok()?;
    let [_, _, _, _, a, b, c, d] = members[index];
    Some(u32::from_le_bytes([a, b, c, d]))
}

pub(crate) fn kana(input: Option<&str>) -> Result<Vec<char>, UnavailableReason> {
    let input = nonempty(input)?;
    if input.chars().any(|c| {
        !(c.is_whitespace()
            || matches!(c, 'ぁ'..='ゖ' | '゙'..='ゞ' | 'ァ'..='ヺ' | '・'..='ヾ' | '･'..='ﾟ'))
    }) {
        return Err(UnavailableReason::UnsupportedValue);
    }
    let letters: Vec<_> = input
        .nfkc()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            'ぁ'..='ゖ' | 'ゝ'..='ゞ' => char::from_u32(u32::from(c) + 0x60).unwrap_or(c),
            _ => c,
        })
        .collect();
    if letters
        .iter()
        .any(|c| !matches!(c, 'ァ'..='ヺ' | '・'..='ヾ'))
    {
        return Err(UnavailableReason::UnsupportedValue);
    }
    if !letters.iter().any(|c| matches!(c, 'ァ'..='ヺ')) {
        return Err(UnavailableReason::InsufficientText);
    }
    Ok(letters)
}

pub(crate) fn compare_kana(left: Vec<char>, right: Vec<char>) -> FieldMatch {
    if left == right {
        FieldMatch::Exact
    } else if left.len() == right.len() && long_vowels(&left).eq(long_vowels(&right)) {
        FieldMatch::Review(ReviewReason::LongVowel)
    } else {
        FieldMatch::Different
    }
}

fn long_vowels(letters: &[char]) -> impl Iterator<Item = char> + '_ {
    let mut prior = None;
    letters.iter().map(move |&letter| {
        let vowel = prior.and_then(vowel);
        let normalized = match (letter, vowel) {
            ('ー', Some(vowel)) => vowel,
            ('ウ', Some('オ')) => 'オ',
            ('イ', Some('エ')) => 'エ',
            _ => letter,
        };
        prior = Some(normalized);
        normalized
    })
}

fn vowel(c: char) -> Option<char> {
    [
        ('ア', "ァアカガサザタダナハバパマャヤラヮワヷ"),
        ('イ', "ィイキギシジチヂニヒビピミリヰヸ"),
        ('ウ', "ゥウクグスズツヅヌフブプムュユルヴ"),
        ('エ', "ェエケゲセゼテデネヘベペメレヱヹ"),
        ('オ', "ォオコゴソゾトドノホボポモョヨロヲヺ"),
    ]
    .into_iter()
    .find_map(|(vowel, row)| row.contains(c).then_some(vowel))
}
