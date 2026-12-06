// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{FieldMatch, ReviewReason, UnavailableReason, ascii_width, compare_prepared, nonempty};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Day(u16, u8, u8);

#[derive(Clone, Copy)]
pub(crate) struct DateRange {
    start: Day,
    end: Day,
    complete: bool,
}

struct Era {
    name: &'static str,
    initial: char,
    first_year: u16,
    start: Day,
    end: Day,
}

// The Gregorian calendar took effect on Meiji 6, January 1.
const ERAS: &[Era] = &[
    Era {
        name: "明治",
        initial: 'M',
        first_year: 1868,
        start: Day(1873, 1, 1),
        end: Day(1912, 7, 29),
    },
    Era {
        name: "大正",
        initial: 'T',
        first_year: 1912,
        start: Day(1912, 7, 30),
        end: Day(1926, 12, 24),
    },
    Era {
        name: "昭和",
        initial: 'S',
        first_year: 1926,
        start: Day(1926, 12, 25),
        end: Day(1989, 1, 7),
    },
    Era {
        name: "平成",
        initial: 'H',
        first_year: 1989,
        start: Day(1989, 1, 8),
        end: Day(2019, 4, 30),
    },
    Era {
        name: "令和",
        initial: 'R',
        first_year: 2019,
        start: Day(2019, 5, 1),
        end: Day(9999, 12, 31),
    },
];

pub(crate) fn parse(input: Option<&str>) -> Result<DateRange, UnavailableReason> {
    let value: String = nonempty(input)?.chars().map(ascii_width).collect();
    parse_range(&value).ok_or(UnavailableReason::UnsupportedValue)
}

pub(crate) fn compare_dates(left: Option<&str>, right: Option<&str>) -> FieldMatch {
    compare_prepared(parse(left), parse(right), compare_ranges)
}

pub(crate) fn compare_ranges(left: DateRange, right: DateRange) -> FieldMatch {
    if left.end < right.start || right.end < left.start {
        FieldMatch::Different
    } else if left.complete && right.complete {
        FieldMatch::Exact
    } else {
        FieldMatch::Review(ReviewReason::PartialDate)
    }
}

fn parse_range(value: &str) -> Option<DateRange> {
    let era = ERAS.iter().find_map(|era| {
        let rest = value
            .strip_prefix(era.name)
            .or_else(|| value.strip_prefix([era.initial, era.initial.to_ascii_lowercase()]))?;
        Some((era, rest.trim_start()))
    });
    let (year, month, day) = parts(era.map_or(value, |(_, rest)| rest))?;
    let year = if let Some((era, _)) = era {
        let count: u16 = if year == "元" { 1 } else { decimal(year, 2)? };
        era.first_year.checked_add(count.checked_sub(1)?)?
    } else {
        if year.len() != 4 {
            return None;
        }
        decimal(year, 4)?
    };
    if !(1..=9999).contains(&year)
        || month.is_some_and(|m| !(1..=12).contains(&m))
        || day.is_some_and(|d| d == 0 || d > days_in_month(year, month.unwrap_or(1)))
    {
        return None;
    }
    let last_month = month.unwrap_or(12);
    let mut start = Day(year, month.unwrap_or(1), day.unwrap_or(1));
    let mut end = Day(
        year,
        last_month,
        day.unwrap_or_else(|| days_in_month(year, last_month)),
    );
    if let Some((era, _)) = era {
        start = start.max(era.start);
        end = end.min(era.end);
    }
    (start <= end).then_some(DateRange {
        start,
        end,
        complete: day.is_some(),
    })
}

fn parts(value: &str) -> Option<(&str, Option<u8>, Option<u8>)> {
    if let Some((year, rest)) = value.split_once('年') {
        if rest.is_empty() {
            return Some((year, None, None));
        }
        let (month, rest) = rest.split_once('月')?;
        let month = Some(decimal(month, 2)?);
        let day = if rest.is_empty() {
            None
        } else {
            Some(decimal(rest.strip_suffix('日')?, 2)?)
        };
        return Some((year, month, day));
    }
    let separator = value
        .chars()
        .find(|c| matches!(c, '-' | '/' | '.'))
        .unwrap_or('-');
    let mut fields = value.split(separator);
    let year = fields.next()?;
    let parse_part =
        |part: Option<&str>| part.map_or(Some(None), |text| decimal(text, 2).map(Some));
    let month = parse_part(fields.next())?;
    let day = parse_part(fields.next())?;
    fields.next().is_none().then_some((year, month, day))
}

fn decimal<T: std::str::FromStr>(text: &str, max_digits: usize) -> Option<T> {
    if text.is_empty() || text.len() > max_digits || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
