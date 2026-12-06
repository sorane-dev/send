// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, HashSet};
use std::{env, fs, path::PathBuf};

const CSV: &str = "data/gjs-dict20261129d-full/clusters.csv";

fn main() {
    println!("cargo:rerun-if-changed={CSV}");
    let csv = fs::read_to_string(CSV).expect("read pinned GJS cluster CSV");
    let mut rows = csv.lines();
    assert_eq!(
        rows.next(),
        Some("member_codepoint,cluster_id,representative_codepoint")
    );
    let mut members = BTreeMap::new();
    let mut representatives = BTreeMap::new();
    for row in rows {
        let mut columns = row.split(',');
        let member = codepoint(columns.next());
        let cluster = columns
            .next()
            .filter(|id| !id.is_empty())
            .expect("cluster ID");
        let representative = codepoint(columns.next());
        assert!(columns.next().is_none());
        assert!(members.insert(member, representative).is_none());
        let stored = representatives.entry(cluster).or_insert(representative);
        assert_eq!(*stored, representative);
    }
    assert_eq!(members.len(), 34_312);
    assert_eq!(representatives.len(), 9_657);
    let mut seen = HashSet::new();
    for representative in representatives.into_values() {
        assert!(seen.insert(representative));
        assert_eq!(members.get(&representative), Some(&representative));
    }

    let bytes: Vec<_> = members
        .into_iter()
        .flat_map(|(member, representative)| {
            member
                .to_le_bytes()
                .into_iter()
                .chain(representative.to_le_bytes())
        })
        .collect();
    let path = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output path"));
    fs::write(path.join("variant-clusters.bin"), bytes).expect("write GJS lookup table");
}

fn codepoint(column: Option<&str>) -> u32 {
    let hex = column
        .and_then(|value| value.strip_prefix("0x"))
        .expect("hex code point");
    let value = u32::from_str_radix(hex, 16).expect("valid hex code point");
    assert!(char::from_u32(value).is_some());
    value
}
