use super::*;

fn sample_input(id: &str) -> IconInput {
    IconInput {
            id: id.into(),
            source: "test-source".into(),
            upstream_file: "icons/test.svg".into(),
            license: "MIT".into(),
            svg: b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><path d=\"M1 1h2v2H1z\"/></svg>".to_vec(),
        }
}

#[test]
fn pack_round_trips_icons_lazily() {
    let pack_bytes = build_pack(vec![
        sample_input("glyph/one"),
        sample_input("brand/example"),
    ])
    .expect("pack builds");
    let pack = IconPack::parse(&pack_bytes).expect("pack parses");
    assert_eq!(pack.len(), 2);
    assert!(pack.contains("glyph/one"));
    let svg = pack
        .svg("brand/example")
        .expect("icon decodes")
        .expect("icon exists");
    assert!(std::str::from_utf8(&svg).unwrap().contains("<svg"));
    assert!(pack.svg("missing").expect("missing lookup").is_none());
}

#[test]
fn corrupted_pack_is_rejected() {
    let mut pack_bytes = build_pack(vec![sample_input("glyph/one")]).expect("pack builds");
    assert!(IconPack::parse(&pack_bytes).is_ok());
    pack_bytes[0] = b'X';
    assert!(IconPack::parse(&pack_bytes).is_err());

    let mut truncated = build_pack(vec![sample_input("glyph/one")]).expect("pack builds");
    truncated.truncate(truncated.len() - 3);
    assert!(IconPack::parse(&truncated).is_err());

    let mut corrupted_icon = build_pack(vec![sample_input("glyph/one")]).expect("pack builds");
    let (start, end) = {
        let original = IconPack::parse(&corrupted_icon).expect("pack parses");
        let entry = original.entry("glyph/one").expect("entry exists");
        let start = original.blob_base + entry.offset as usize;
        (start, start + entry.compressed_len as usize)
    };
    corrupted_icon[start..end].fill(0);
    let pack = IconPack::parse(&corrupted_icon).expect("metadata still parses");
    assert!(pack.svg("glyph/one").is_err());
}

#[test]
fn non_permitted_license_is_rejected() {
    let mut input = sample_input("glyph/bad-license");
    input.license = "GPL-3.0".into();
    assert!(build_pack(vec![input]).is_err());
}

#[test]
fn pack_accessors_entries_and_svg_error_paths_are_explicit() {
    let bytes = build_pack(vec![sample_input("glyph/one")]).expect("pack builds");
    let pack = IconPack::parse(&bytes).expect("pack parses");
    assert!(!pack.is_empty());
    assert_eq!(pack.entries().count(), 1);
    let entry = pack.entry("glyph/one").expect("entry metadata");
    assert_eq!(entry.source, "test-source");
    assert!(entry.raw_len > 0);

    assert!(IconPack::parse(b"short").unwrap_err().contains("shorter"));
    let mut invalid = bytes.clone();
    invalid[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert!(
        IconPack::parse(&invalid)
            .unwrap_err()
            .contains("index length")
    );
    let mut truncated_index = bytes.clone();
    let compressed_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    truncated_index.truncate(HEADER_BYTES + compressed_len - 1);
    assert!(
        IconPack::parse(&truncated_index)
            .unwrap_err()
            .contains("truncated")
    );
}

#[test]
fn icon_input_validation_matrix_is_enforced_before_packing() {
    for mutate in [
        (|icon: &mut IconInput| icon.id = String::new()) as fn(&mut IconInput),
        (|icon: &mut IconInput| icon.id = "bad space".into()) as fn(&mut IconInput),
        (|icon: &mut IconInput| icon.source = " ".into()) as fn(&mut IconInput),
        (|icon: &mut IconInput| icon.upstream_file = String::new()) as fn(&mut IconInput),
        (|icon: &mut IconInput| icon.svg.clear()) as fn(&mut IconInput),
        (|icon: &mut IconInput| icon.svg = b"text".to_vec()) as fn(&mut IconInput),
    ] {
        let mut input = sample_input("glyph/validate");
        mutate(&mut input);
        assert!(validate_icon_input(&input).is_err());
    }
    let mut one = sample_input("glyph/duplicate");
    one.license = "Apache-2.0".into();
    assert!(validate_icon_input(&one).is_ok());
    let two = sample_input("glyph/duplicate");
    assert!(
        build_pack(vec![one, two])
            .unwrap_err()
            .contains("duplicate")
    );
}

#[test]
fn icon_index_scalar_read_write_helpers_reject_truncation_and_overflow() {
    assert!(inflate_exact(b"bad", 1).is_err());
    let bytes = [1, 2, 3, 4];
    let mut cursor = 0;
    assert_eq!(read_u32(&bytes, &mut cursor).unwrap(), 0x04030201);
    assert_eq!(cursor, 4);
    assert!(read_u32(&bytes, &mut cursor).is_err());

    let mut cursor = 0;
    assert_eq!(read_len(&[7], &mut cursor, 1).unwrap(), 7);
    assert!(read_len(&[], &mut cursor, 1).is_err());
    let mut cursor = 0;
    assert_eq!(read_len(&[7, 0], &mut cursor, 2).unwrap(), 7);
    assert!(read_len(&[7], &mut cursor, 2).is_err());

    let mut cursor = 0;
    let text = [3, b'a', b'b', b'c'];
    assert_eq!(read_text(&text, &mut cursor, 1).unwrap(), "abc");
    let invalid_utf8 = [1, 0xff];
    let mut cursor = 0;
    assert!(
        read_text(&invalid_utf8, &mut cursor, 1)
            .unwrap_err()
            .contains("UTF-8")
    );
    let truncated_text = [4, b'a'];
    let mut cursor = 0;
    assert!(
        read_text(&truncated_text, &mut cursor, 1)
            .unwrap_err()
            .contains("text is truncated")
    );

    let mut output = Vec::new();
    write_text(&mut output, b"abc", 1).unwrap();
    assert_eq!(output, b"\x03abc");
    assert!(write_text(&mut Vec::new(), &vec![b'x'; 256], 1).is_err());
    let mut output = Vec::new();
    write_text(&mut output, b"abc", 2).unwrap();
    assert_eq!(&output[..2], &3u16.to_le_bytes());
}

#[test]
fn undecodable_index_and_scalar_cursor_overflow_are_fail_closed() {
    let mut invalid_index = build_pack(vec![sample_input("glyph/one")]).expect("pack builds");
    let compressed_len = u32::from_le_bytes(invalid_index[8..12].try_into().unwrap()) as usize;
    invalid_index[HEADER_BYTES..HEADER_BYTES + compressed_len].fill(0);
    assert!(
        IconPack::parse(&invalid_index)
            .unwrap_err()
            .contains("index cannot be decoded")
    );

    let bytes = [0u8; 4];
    let mut cursor = usize::MAX - 1;
    assert!(
        read_u32(&bytes, &mut cursor)
            .unwrap_err()
            .contains("cursor overflow")
    );
}
