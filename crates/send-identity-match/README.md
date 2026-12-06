# Identity attribute comparison

`send-identity-match` compares attributes from two sources and finds the roster rows
that warrant review. The API takes borrowed strings and returns field results and
row positions. It runs offline and uses Unicode normalization.

```rust
use send_identity_match::{FieldMatch, IdentityRecord, ReviewReason, compare, find_candidates};

let document = IdentityRecord {
    name: Some("髙橋 花子"),
    birth_date: Some("昭和60年4月15日"),
    ..Default::default()
};
let roster = [IdentityRecord {
    name: Some("高橋花子"),
    birth_date: Some("1985-04-15"),
    ..Default::default()
}];

let fields = compare(document, roster[0]);
assert_eq!(fields.name, FieldMatch::Review(ReviewReason::VariantCharacter));
assert_eq!(fields.birth_date, FieldMatch::Exact);
let candidates = find_candidates(document, &roster).unwrap();
assert_eq!(candidates[0].row_index, 0);
assert!(!candidates[0].has_exact_core());
```

| Attribute | Supported comparison |
| --- | --- |
| Current and former name | Japanese name spacing, ASCII width and case, and canonical Unicode composition with CJK compatibility ideographs preserved. Different characters from the same GJS cluster and one-character placeholders require review. Pass an explicitly recorded former name in its own field. Script changes such as kanji to romanized names require other evidence or manual review. |
| Kana | Hiragana, katakana, width and combining marks. Long-vowel spelling differences require review. |
| Birth date | Four-digit Gregorian years, Japanese era years including 元年, and complete or year-based partial dates. Inputs can use numeric separators or 年・月・日. Era ranges account for transition days. Partial overlap requires review. Two-digit Gregorian years, MRZ dates and historical Japanese dates before the Gregorian transition are outside the accepted formats. |
| Address | Space and ASCII width normalization, simple Japanese parcel endings such as 二丁目１番２号 and 2-1-2, and selected place-name spellings or placeholders flagged for review. Parcel values and any text such as building or room names remain significant. |

`find_candidates` requires compatible current or former names and birth dates.
Each compatible row is returned in roster order, including duplicate rows.
Address and kana differences stay visible in each result. An unavailable
name or date on the search subject produces an error. A caller with an invitation or roster ID can still
compare the linked row directly with `compare`. Attribute agreement always
requires the caller's verification and authorization policy before a roster
binding or credential issuance.

The Rust code is MIT OR Apache-2.0. The bundled [GJS full-edition cluster CSV][gjs-csv]
is `dict20261129d/full`. It includes 34,312 characters in 9,657 clusters and draws on
the [MJ Shrink Map][mj-map] by IPA, distributed by the Character Information
Technology Promotion Council. Its SHA-256 is
`573613f37c56fddca2edcb75cb40dfeb046572d736069e4ca17b3fcec3735ea7`.

The CSV and the sorted lookup table generated from it at build time are
[CC BY-SA 2.1 JP][cc-by-sa]. Include the [GJS notice and accompanying license
texts](data/gjs-dict20261129d-full/) when redistributing the embedded dictionary.
Cargo validates and transforms the CSV locally.

The comparison rules draw on soroe's public specifications for multi-field
record reconciliation (006) and partial birth dates (040). The era support
starts at the [Gregorian transition documented by the National Diet Library][ndl].

[gjs-csv]: https://moji.sorane.dev/datasets/variant-clusters/dict20261129d/full/clusters.csv
[mj-map]: https://moji.or.jp/mojikiban/map/
[cc-by-sa]: https://creativecommons.org/licenses/by-sa/2.1/jp/legalcode
[ndl]: https://www.ndl.go.jp/koyomi/chapter1/s2.html
