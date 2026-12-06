// SPDX-License-Identifier: MIT OR Apache-2.0

use send_identity_match::{
    CandidateSearchError, FieldMatch::*, IdentityRecord, ReviewReason::*, UnavailableReason::*,
    VARIANT_DATA_REVISION, compare, find_candidates,
};

fn person<'a>(name: &'a str, birth_date: &'a str) -> IdentityRecord<'a> {
    IdentityRecord {
        name: Some(name),
        birth_date: Some(birth_date),
        ..Default::default()
    }
}

#[test]
fn japanese_name_variants_and_substitutions_require_review() {
    assert_eq!(VARIANT_DATA_REVISION, "dict20261129d/full");
    for (left, right, expected) in [
        ("高橋　花子", "高橋花子", Exact),
        ("髙橋花子", "高橋花子", Review(VariantCharacter)),
        ("山﨑 太郎", "山崎太郎", Review(VariantCharacter)),
        ("杮本花子", "柿本花子", Different),
        ("髙●花子", "高橋花子", Review(SubstituteCharacter)),
        ("高橋花子", "●●●●", Unavailable(InsufficientText)),
        ("山田太郎", "佐藤太郎", Different),
        ("高橋 花子", "高 橋花子", Different),
        (
            "高橋花子",
            "TAKAHASHI HANAKO",
            Unavailable(IncomparableScripts),
        ),
        ("ＡＮＮ Ｏ’ＮＥＩＬ", "ann o’neil", Exact),
        ("Ann A", "Anna", Different),
        (
            "山田\u{e0100}花子",
            "山田花子",
            Unavailable(UnsupportedValue),
        ),
        (
            "山田\u{202e}花子",
            "山田花子",
            Unavailable(UnsupportedValue),
        ),
    ] {
        let left_record = person(left, "1985-04-15");
        let right_record = person(right, "1985-04-15");
        assert_eq!(
            compare(left_record, right_record).name,
            expected,
            "{left} / {right}"
        );
        assert_eq!(
            compare(right_record, left_record).name,
            expected,
            "{right} / {left}"
        );
    }
}

#[test]
fn full_edition_mj_variants_are_available_as_review_evidence() {
    // These mappings are absent from the GJS basic edition.
    for (a, b) in [("仧谷花子", "長谷花子"), ("山田𠀙子", "山田麗子")] {
        assert_eq!(
            compare(person(a, "1985-04-15"), person(b, "1985-04-15")).name,
            Review(VariantCharacter)
        );
    }
}

#[test]
fn only_explicit_whole_former_name_matches_support_review() {
    let current = IdentityRecord {
        former_name: Some("山田 花子"),
        ..person("田中 花子", "1985-04-15")
    };
    assert_eq!(
        compare(current, person("山田花子", "1985-04-15")).name,
        Review(FormerName)
    );
    assert_eq!(
        compare(current, person("山田春子", "1985-04-15")).name,
        Different
    );
    assert_eq!(
        compare(current, person("田中花子", "1985-04-15")).name,
        Exact
    );
}

#[test]
fn kana_handles_width_and_combining_marks_and_preserves_voicing() {
    for (left, right, expected) in [
        ("すずき たろう", "ｽｽﾞｷ ﾀﾛｳ", Exact),
        ("す\u{3099}き", "ズキ", Exact),
        ("オオノ", "オーノ", Review(LongVowel)),
        ("タロウ", "タロー", Review(LongVowel)),
        ("オオノ", "オオモ", Different),
        ("サトウ", "ザトウ", Different),
        ("ジョウ", "ジヨウ", Different),
        ("田中", "タナカ", Unavailable(UnsupportedValue)),
        ("", "タナカ", Unavailable(Missing)),
    ] {
        let record = |kana| IdentityRecord {
            kana: Some(kana),
            ..Default::default()
        };
        assert_eq!(
            compare(record(left), record(right)).kana,
            expected,
            "{left} / {right}"
        );
    }
}

#[test]
fn dates_use_explicit_years_and_check_calendar_boundaries() {
    for (left, right, expected) in [
        ("1985-04-15", "昭和60年4月15日", Exact),
        ("1985-04-15", "Ｓ６０．４．１５", Exact),
        ("1985-04-15", "昭和60年4月", Review(PartialDate)),
        ("1985", "昭和60年4月", Review(PartialDate)),
        ("1985-04", "1985-05", Different),
        ("2019-05-01", "令和元年5月1日", Exact),
        ("2019-05", "平成31年", Different),
        ("1989-01-07", "平成元年1月", Different),
        ("1989-01-08", "平成元年1月", Review(PartialDate)),
        (
            "昭和64年1月8日",
            "1989-01-08",
            Unavailable(UnsupportedValue),
        ),
        (
            "令和元年4月30日",
            "2019-04-30",
            Unavailable(UnsupportedValue),
        ),
        ("明治6年1月1日", "1873-01-01", Exact),
        ("明治5年", "1872-12-01", Unavailable(UnsupportedValue)),
        ("2000/02/29", "2000年2月29日", Exact),
        ("1900-02-29", "1900-02-28", Unavailable(UnsupportedValue)),
        ("1985-04-00", "1985-04-15", Unavailable(UnsupportedValue)),
        ("85-04-15", "1985-04-15", Unavailable(UnsupportedValue)),
        ("850415", "1985-04-15", Unavailable(UnsupportedValue)),
        ("1985-04-", "1985-04-15", Unavailable(UnsupportedValue)),
    ] {
        let record = |birth_date| person("高橋花子", birth_date);
        assert_eq!(
            compare(record(left), record(right)).birth_date,
            expected,
            "{left} / {right}"
        );
        assert_eq!(
            compare(record(right), record(left)).birth_date,
            expected,
            "{right} / {left}"
        );
    }
}

#[test]
fn address_differences_cannot_be_hidden_by_a_place_placeholder() {
    for (left, right, expected) in [
        ("霞が関二丁目十二番二十号", "霞が関 ２‐１２−２０", Exact),
        ("霞が関二丁目1番地2号", "霞が関2-1-2", Exact),
        ("霞が関2-1-2", "霞ヶ関2-1-2", Review(AddressSpelling)),
        ("●が関2-1-2", "霞が関2-1-2", Review(SubstituteCharacter)),
        ("●が関2-1-3", "霞が関2-1-2", Different),
        ("●●●2-1-2", "霞が関2-1-2", Unavailable(InsufficientText)),
        ("霞が関2-1-2 A棟101", "霞が関2-1-2 A棟102", Different),
        ("霞が関2-1-2 A棟101", "霞が関2-1-2", Different),
        ("霞が関二十十丁目1番2号", "霞が関30-1-2", Different),
        ("霞が関2ー1ー2", "霞が関2-1-2", Different),
    ] {
        let record = |address| IdentityRecord {
            address: Some(address),
            ..Default::default()
        };
        assert_eq!(
            compare(record(left), record(right)).address,
            expected,
            "{left} / {right}"
        );
    }
}

#[test]
fn roster_lookup_returns_all_collisions_and_keeps_supporting_differences() {
    let subject = IdentityRecord {
        kana: Some("タカハシ ハナコ"),
        address: Some("霞が関2-1-2"),
        ..person("高橋花子", "1985-04-15")
    };
    let roster = [
        person("高橋花子", "1985-04-15"),
        person("高橋花子", "1985-04-15"),
        person("髙橋 花子", "昭和60年4月15日"),
        person("高橋花子", "1985-04"),
        IdentityRecord {
            address: Some("霞が関2-1-3"),
            ..subject
        },
        IdentityRecord {
            kana: Some("タカハシ ハナ"),
            ..subject
        },
        person("高橋花子", "1985-04-16"),
        person("高橋花子", "85-04-15"),
        person("佐藤花子", "1985-04-15"),
    ];
    let candidates = find_candidates(subject, &roster).unwrap();
    assert_eq!(
        candidates
            .iter()
            .map(|row| row.row_index)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3, 4, 5]
    );
    assert!(candidates[..2].iter().all(|row| row.has_exact_core()));
    assert!(candidates[2..].iter().all(|row| !row.has_exact_core()));
    assert_eq!(candidates[4].comparison.address, Different);
    assert_eq!(candidates[5].comparison.kana, Different);
    assert_eq!(
        find_candidates(person("高橋花子", ""), &roster),
        Err(CandidateSearchError::BirthDate(Missing))
    );
    assert_eq!(
        find_candidates(person("高●", "85-04-15"), &roster),
        Err(CandidateSearchError::BirthDate(UnsupportedValue))
    );
    assert_eq!(
        find_candidates(person("●●●", "1985-04-15"), &roster),
        Err(CandidateSearchError::Name(InsufficientText))
    );
    assert!(
        find_candidates(person("高橋花子", "2000-01-01"), &roster)
            .unwrap()
            .is_empty()
    );
}
