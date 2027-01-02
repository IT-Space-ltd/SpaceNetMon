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
