use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use std::collections::BTreeMap;
use std::io::Read;
use std::io::Write;

pub const PACK_MAGIC: &[u8; 8] = b"SNMICPK1";
pub const PACK_SOFT_BUDGET_BYTES: usize = 5 * 1024 * 1024;
const HEADER_BYTES: usize = 16;
const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ICON_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IconInput {
    pub id: String,
    pub source: String,
    pub upstream_file: String,
    pub license: String,
    pub svg: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackedIconEntry {
    pub id: String,
    pub source: String,
    pub upstream_file: String,
    pub license: String,
    pub offset: u32,
    pub compressed_len: u32,
    pub raw_len: u32,
}

#[derive(Debug)]
pub struct IconPack<'a> {
    data: &'a [u8],
    blob_base: usize,
    entries: BTreeMap<String, PackedIconEntry>,
}

impl<'a> IconPack<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < HEADER_BYTES {
            return Err("icon pack is shorter than its header".into());
        }
        if &data[..8] != PACK_MAGIC {
            return Err("icon pack magic mismatch".into());
        }
        let index_compressed_len = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        let index_raw_len = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
        if index_compressed_len == 0 || index_raw_len == 0 || index_raw_len > MAX_INDEX_BYTES {
            return Err("icon pack index length is invalid".into());
        }
        let blob_base = HEADER_BYTES
            .checked_add(index_compressed_len)
            .ok_or_else(|| "icon pack index length overflows".to_string())?;
        if blob_base > data.len() {
            return Err("icon pack index is truncated".into());
        }
        let index_compressed = &data[HEADER_BYTES..blob_base];
        let index = inflate_exact(index_compressed, index_raw_len)
            .map_err(|err| format!("icon pack index cannot be decoded: {err}"))?;
        let mut cursor = 0usize;
        let count = read_u32(&index, &mut cursor)? as usize;
        if count > 20_000 {
            return Err("icon pack entry count is unreasonable".into());
        }
        let mut entries = BTreeMap::new();
        let blob_len = data.len() - blob_base;
        for _ in 0..count {
            let id = read_text(&index, &mut cursor, 2)?;
            let source = read_text(&index, &mut cursor, 1)?;
            let upstream_file = read_text(&index, &mut cursor, 2)?;
            let license = read_text(&index, &mut cursor, 1)?;
            let offset = read_u32(&index, &mut cursor)?;
            let compressed_len = read_u32(&index, &mut cursor)?;
            let raw_len = read_u32(&index, &mut cursor)?;
            if id.is_empty()
                || source.is_empty()
                || upstream_file.is_empty()
                || license.is_empty()
                || compressed_len == 0
                || raw_len == 0
                || raw_len as usize > MAX_ICON_BYTES
            {
                return Err(format!("icon pack entry {id:?} has invalid metadata"));
            }
            let end = (offset as usize)
                .checked_add(compressed_len as usize)
                .ok_or_else(|| format!("icon pack entry {id:?} overflows"))?;
            if end > blob_len {
                return Err(format!("icon pack entry {id:?} is truncated"));
            }
            let entry = PackedIconEntry {
                id: id.clone(),
                source,
                upstream_file,
                license,
                offset,
                compressed_len,
                raw_len,
            };
            if entries.insert(id.clone(), entry).is_some() {
                return Err(format!("icon pack entry {id:?} is duplicated"));
            }
        }
        if cursor != index.len() {
            return Err("icon pack index has trailing bytes".into());
        }
        Ok(Self {
            data,
            blob_base,
            entries,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    pub fn entries(&self) -> impl Iterator<Item = &PackedIconEntry> {
        self.entries.values()
    }

    pub fn entry(&self, id: &str) -> Option<&PackedIconEntry> {
        self.entries.get(id)
    }

    pub fn svg(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(entry) = self.entries.get(id) else {
            return Ok(None);
        };
        let start = self.blob_base + entry.offset as usize;
        let end = start + entry.compressed_len as usize;
        let bytes = inflate_exact(&self.data[start..end], entry.raw_len as usize)
            .map_err(|err| format!("icon {id:?} cannot be decoded: {err}"))?;
        if !bytes.starts_with(b"<svg") && !bytes.starts_with(b"<?xml") {
            return Err(format!("icon {id:?} is not SVG data"));
        }
        Ok(Some(bytes))
    }
}

pub fn build_pack(mut icons: Vec<IconInput>) -> Result<Vec<u8>, String> {
    icons.sort_by(|a, b| a.id.cmp(&b.id));
    let mut seen = std::collections::HashSet::new();
    for icon in &icons {
        validate_icon_input(icon)?;
        if !seen.insert(icon.id.clone()) {
            return Err(format!("duplicate icon id {:?}", icon.id));
        }
    }

    let mut blobs = Vec::new();
    let mut records = Vec::new();
    for icon in icons {
        let compressed = deflate(&icon.svg)?;
        let offset = u32::try_from(blobs.len()).map_err(|_| "icon pack data exceeds 4 GiB")?;
        blobs.extend_from_slice(&compressed);
        records.push(PackedIconEntry {
            id: icon.id,
            source: icon.source,
            upstream_file: icon.upstream_file,
            license: icon.license,
            offset,
            compressed_len: u32::try_from(compressed.len())
                .map_err(|_| "compressed icon exceeds 4 GiB")?,
            raw_len: u32::try_from(icon.svg.len()).map_err(|_| "icon exceeds 4 GiB")?,
        });
    }

    let mut index = Vec::new();
    index.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for entry in &records {
        write_text(&mut index, entry.id.as_bytes(), 2)?;
        write_text(&mut index, entry.source.as_bytes(), 1)?;
        write_text(&mut index, entry.upstream_file.as_bytes(), 2)?;
        write_text(&mut index, entry.license.as_bytes(), 1)?;
        index.extend_from_slice(&entry.offset.to_le_bytes());
        index.extend_from_slice(&entry.compressed_len.to_le_bytes());
        index.extend_from_slice(&entry.raw_len.to_le_bytes());
    }
    let compressed_index = deflate(&index)?;
    let mut output = Vec::with_capacity(HEADER_BYTES + compressed_index.len() + blobs.len());
    output.extend_from_slice(PACK_MAGIC);
    output.extend_from_slice(&(compressed_index.len() as u32).to_le_bytes());
    output.extend_from_slice(&(index.len() as u32).to_le_bytes());
    output.extend_from_slice(&compressed_index);
    output.extend_from_slice(&blobs);
    IconPack::parse(&output)
        .map_err(|err| format!("generated icon pack does not validate: {err}"))?;
    Ok(output)
}

fn validate_icon_input(icon: &IconInput) -> Result<(), String> {
    if icon.id.trim().is_empty()
        || icon.id.len() > 160
        || !icon
            .id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.'))
    {
        return Err(format!("invalid icon id {:?}", icon.id));
    }
    if icon.source.trim().is_empty() || icon.upstream_file.trim().is_empty() {
        return Err(format!("icon {:?} lacks source metadata", icon.id));
    }
    if !matches!(
        icon.license.as_str(),
        "CC0-1.0"
            | "Unlicense"
            | "MIT"
            | "ISC"
            | "BSD-3-Clause"
            | "Apache-2.0"
            | "CC-BY-2.5"
            | "CC-BY-3.0"
            | "CC-BY-4.0"
    ) {
        return Err(format!(
            "icon {:?} uses non-permitted or unverified license {:?}",
            icon.id, icon.license
        ));
    }
    if icon.svg.is_empty() || icon.svg.len() > MAX_ICON_BYTES {
        return Err(format!("icon {:?} has invalid SVG length", icon.id));
    }
    if !icon.svg.starts_with(b"<svg") && !icon.svg.starts_with(b"<?xml") {
        return Err(format!("icon {:?} is not SVG data", icon.id));
    }
    Ok(())
}

fn deflate(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(bytes)
        .map_err(|err| format!("deflate write failed: {err}"))?;
    encoder
        .finish()
        .map_err(|err| format!("deflate finish failed: {err}"))
}

fn inflate_exact(bytes: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(expected_len);
    let decoder = DeflateDecoder::new(bytes);
    decoder
        .take((expected_len as u64).saturating_add(1))
        .read_to_end(&mut output)
        .map_err(|err| err.to_string())?;
    if output.len() != expected_len {
        return Err(format!(
            "decoded length {} does not match expected {expected_len}",
            output.len()
        ));
    }
    Ok(output)
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, String> {
    let end = cursor
        .checked_add(4)
        .ok_or_else(|| "index cursor overflow".to_string())?;
    if end > bytes.len() {
        return Err("icon pack index is truncated".into());
    }
    let value = u32::from_le_bytes(bytes[*cursor..end].try_into().unwrap());
    *cursor = end;
    Ok(value)
}

fn read_len(bytes: &[u8], cursor: &mut usize, width: usize) -> Result<usize, String> {
    if width == 1 {
        if *cursor >= bytes.len() {
            return Err("icon pack index is truncated".into());
        }
        let value = bytes[*cursor] as usize;
        *cursor += 1;
        return Ok(value);
    }
    if cursor.checked_add(2).is_none_or(|end| end > bytes.len()) {
        return Err("icon pack index is truncated".into());
    }
    let value = u16::from_le_bytes(bytes[*cursor..*cursor + 2].try_into().unwrap()) as usize;
    *cursor += 2;
    Ok(value)
}

fn read_text(bytes: &[u8], cursor: &mut usize, width: usize) -> Result<String, String> {
    let len = read_len(bytes, cursor, width)?;
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| "index text length overflow".to_string())?;
    if end > bytes.len() {
        return Err("icon pack index text is truncated".into());
    }
    let text = std::str::from_utf8(&bytes[*cursor..end])
        .map_err(|_| "icon pack index contains invalid UTF-8".to_string())?
        .to_string();
    *cursor = end;
    Ok(text)
}

fn write_text(output: &mut Vec<u8>, text: &[u8], width: usize) -> Result<(), String> {
    if width == 1 {
        if text.len() > u8::MAX as usize {
            return Err("icon metadata string is too long".into());
        }
        output.push(text.len() as u8);
    } else {
        if text.len() > u16::MAX as usize {
            return Err("icon metadata string is too long".into());
        }
        output.extend_from_slice(&(text.len() as u16).to_le_bytes());
    }
    output.extend_from_slice(text);
    Ok(())
}

#[cfg(test)]
mod tests {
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
}
