use super::*;

fn synthetic_table(entries: Vec<OuiInput>) -> OuiTable {
    let pack = build_pack(entries).expect("build synthetic OUI pack");
    OuiTable::parse(&pack).expect("parse synthetic OUI pack")
}

#[test]
fn mac_prefixes_use_the_wire_byte_order() {
    let mac = [0x8c, 0x1f, 0x64, 0xaf, 0xa0, 0x00];
    assert_eq!(mac_prefix(mac, 24), 0x8c1f64);
    assert_eq!(mac_prefix(mac, 28), 0x8c1f64a);
    assert_eq!(mac_prefix(mac, 36), 0x8c1f64afa);
}

#[test]
fn synthetic_lookup_prefers_the_longest_prefix() {
    let table = synthetic_table(vec![
        OuiInput {
            prefix: 0x8c1f64,
            prefix_bits: 24,
            vendor: "large block".into(),
        },
        OuiInput {
            prefix: 0x8c1f64a,
            prefix_bits: 28,
            vendor: "medium block".into(),
        },
        OuiInput {
            prefix: 0x8c1f64afa,
            prefix_bits: 36,
            vendor: "small block".into(),
        },
    ]);
    assert_eq!(
        table.lookup([0x8c, 0x1f, 0x64, 0xaf, 0xaf, 0xff]),
        Some("small block".into())
    );
    assert_eq!(
        table.lookup([0x8c, 0x1f, 0x64, 0xa0, 0x00, 0x00]),
        Some("medium block".into())
    );
    assert_eq!(
        table.lookup([0x8c, 0x1f, 0x64, 0x00, 0x00, 0x00]),
        Some("large block".into())
    );
}

#[test]
fn locally_administered_and_multicast_macs_have_no_vendor_guess() {
    assert!(mac_is_locally_administered("02:00:00:00:00:01"));
    assert!(mac_is_locally_administered("06-aa-bb-cc-dd-ee"));
    assert!(!mac_is_locally_administered("04:aa:bb:cc:dd:ee"));
    assert_eq!(lookup_mac("02:00:00:00:00:01"), OuiLookup::PrivateAddress);
    assert_eq!(lookup_mac("01:00:5e:00:00:01"), OuiLookup::NotUnicast);
}

#[test]
fn embedded_ieee_pack_resolves_all_supported_prefix_lengths() {
    let table = embedded_table().expect("embedded IEEE OUI table parses");
    assert!(table.len() > 50_000);
    assert_eq!(
        lookup_mac("e8:0a:b9:00:00:01"),
        OuiLookup::Vendor("Cisco Systems, Inc".into())
    );
    assert_eq!(
        lookup_mac("c8:5c:e2:70:00:00"),
        OuiLookup::Vendor("SYNERGY SYSTEMS AND SOLUTIONS".into())
    );
    assert_eq!(
        lookup_mac("8c:1f:64:af:a0:00"),
        OuiLookup::Vendor("DATA ELECTRONIC DEVICES, INC".into())
    );
    assert_eq!(
        lookup_mac("00:50:c2:f7:10:00"),
        OuiLookup::Vendor("RF Code".into())
    );
}

#[test]
fn malformed_inputs_do_not_lookup() {
    assert_eq!(lookup_mac(""), OuiLookup::Unknown);
    assert_eq!(lookup_mac("not-a-mac"), OuiLookup::Unknown);
    assert_eq!(lookup_mac("aa bb cc dd ee ff"), OuiLookup::Unknown);
    assert_eq!(parse_mac_bytes("ff:ff:ff:ff:ff:ff"), Some([0xff; 6]));
}

fn raw_record(prefix: u64, bits: u8, vendor_len: u16, vendor_offset: u32) -> [u8; ENTRY_BYTES] {
    let mut record = [0u8; ENTRY_BYTES];
    record[0..8].copy_from_slice(&prefix.to_le_bytes());
    record[8] = bits;
    record[10..12].copy_from_slice(&vendor_len.to_le_bytes());
    record[12..16].copy_from_slice(&vendor_offset.to_le_bytes());
    record
}

fn raw_table(records: &[[u8; ENTRY_BYTES]], strings: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for record in records {
        raw.extend_from_slice(record);
    }
    raw.extend_from_slice(strings);
    raw
}

#[test]
fn malformed_pack_and_raw_table_shapes_are_rejected_precisely() {
    assert!(OuiTable::parse(b"short").unwrap_err().contains("shorter"));
    let mut header_only = Vec::new();
    header_only.extend_from_slice(PACK_MAGIC);
    header_only.extend_from_slice(&1u32.to_le_bytes());
    header_only.extend_from_slice(&1u32.to_le_bytes());
    assert!(
        OuiTable::parse(&header_only)
            .unwrap_err()
            .contains("lengths")
    );

    assert!(
        OuiTable::parse_raw(Vec::new())
            .unwrap_err()
            .contains("shorter")
    );
    assert!(
        OuiTable::parse_raw(0u32.to_le_bytes().to_vec())
            .unwrap_err()
            .contains("entry count")
    );
    let no_strings = raw_table(&[raw_record(1, 24, 1, 0)], b"");
    assert!(
        OuiTable::parse_raw(no_strings)
            .unwrap_err()
            .contains("no vendor strings")
    );
    let bad_bits = raw_table(&[raw_record(1, 25, 1, 0)], b"x");
    assert!(
        OuiTable::parse_raw(bad_bits)
            .unwrap_err()
            .contains("invalid prefix length")
    );
    let outside = raw_table(&[raw_record(1 << 24, 24, 1, 0)], b"x");
    assert!(
        OuiTable::parse_raw(outside)
            .unwrap_err()
            .contains("outside its prefix")
    );
    let unsorted = raw_table(&[raw_record(2, 24, 1, 0), raw_record(1, 24, 1, 0)], b"xy");
    assert!(
        OuiTable::parse_raw(unsorted)
            .unwrap_err()
            .contains("not strictly sorted")
    );
    let out_of_range = raw_table(&[raw_record(1, 24, 5, 10)], b"x");
    assert!(
        OuiTable::parse_raw(out_of_range)
            .unwrap_err()
            .contains("out of range")
    );
}

#[test]
fn oui_entry_boundaries_lookup_misses_and_builder_validation_are_explicit() {
    let table = synthetic_table(vec![
        OuiInput {
            prefix: 0x001122,
            prefix_bits: 24,
            vendor: "first".into(),
        },
        OuiInput {
            prefix: 0xaabbcc,
            prefix_bits: 24,
            vendor: "shared vendor".into(),
        },
    ]);
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());
    assert_eq!(table.lookup([0, 0, 0, 0, 0, 0]), None);
    assert!(entry_at(&table.data, table.strings_offset, table.entry_count).is_err());
    assert_eq!(mac_prefix([1, 2, 3, 4, 5, 6], 40), 0);
    assert_eq!(
        vendor_label("02:00:00:00:00:01"),
        Some(PRIVATE_ADDRESS_LABEL.into())
    );
    assert_eq!(vendor_label("01:00:5e:00:00:01"), None);

    let duplicate = || OuiInput {
        prefix: 0x001122,
        prefix_bits: 24,
        vendor: "duplicate".into(),
    };
    assert!(
        build_pack(vec![duplicate(), duplicate()])
            .unwrap_err()
            .contains("duplicate")
    );
    for invalid in [
        OuiInput {
            prefix_bits: 25,
            ..duplicate()
        },
        OuiInput {
            prefix: 1 << 24,
            ..duplicate()
        },
        OuiInput {
            vendor: String::new(),
            ..duplicate()
        },
        OuiInput {
            vendor: "bad\nvendor".into(),
            ..duplicate()
        },
    ] {
        assert!(validate_input(&invalid).is_err());
    }

    assert!(inflate_exact(b"not-deflate", 1).is_err());
    assert!(read_u32_at(&[1, 2], 0).unwrap_err().contains("truncated"));
}

#[test]
fn oui_lookup_exact_walks_binary_search_branches() {
    let table = synthetic_table(vec![
        OuiInput {
            prefix: 0x100000,
            prefix_bits: 24,
            vendor: "low".into(),
        },
        OuiInput {
            prefix: 0x200000,
            prefix_bits: 24,
            vendor: "middle".into(),
        },
        OuiInput {
            prefix: 0x300000,
            prefix_bits: 24,
            vendor: "high".into(),
        },
    ]);
    assert_eq!(table.lookup_exact(0x100000, 24).as_deref(), Some("low"));
    assert_eq!(table.lookup_exact(0x300000, 24).as_deref(), Some("high"));
    assert_eq!(table.lookup_exact(0x280000, 24), None);
    assert_eq!(table.lookup_exact(0x200000, 28), None);
}
