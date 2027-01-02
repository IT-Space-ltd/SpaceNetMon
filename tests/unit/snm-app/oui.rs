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
