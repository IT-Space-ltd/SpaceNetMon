use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use std::io::{Read, Write};
use std::sync::OnceLock;

pub const PACK_MAGIC: &[u8; 8] = b"SNMOUI01";
pub const PRIVATE_ADDRESS_LABEL: &str = "Private address";
const FILE_HEADER_BYTES: usize = 16;
const RAW_HEADER_BYTES: usize = 4;
const ENTRY_BYTES: usize = 16;
const MAX_ENTRIES: usize = 200_000;
const MAX_RAW_BYTES: usize = 16 * 1024 * 1024;
const MAX_VENDOR_BYTES: usize = 512;
const EMBEDDED_PACK: &[u8] = include_bytes!("../assets/oui/oui.pack");

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OuiInput {
    pub prefix: u64,
    pub prefix_bits: u8,
    pub vendor: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OuiLookup {
    Vendor(String),
    PrivateAddress,
    NotUnicast,
    Unknown,
    Unavailable,
}

#[derive(Debug)]
pub struct OuiTable {
    data: Vec<u8>,
    entry_count: usize,
    strings_offset: usize,
}

impl OuiTable {
    pub fn parse(pack: &[u8]) -> Result<Self, String> {
        if pack.len() < FILE_HEADER_BYTES {
            return Err("OUI pack is shorter than its header".into());
        }
        if &pack[..8] != PACK_MAGIC {
            return Err("OUI pack magic mismatch".into());
        }
        let compressed_len = read_u32_at(pack, 8)? as usize;
        let raw_len = read_u32_at(pack, 12)? as usize;
        if compressed_len == 0
            || raw_len == 0
            || raw_len > MAX_RAW_BYTES
            || FILE_HEADER_BYTES
                .checked_add(compressed_len)
                .ok_or_else(|| "OUI pack compressed length overflows".to_string())?
                != pack.len()
        {
            return Err("OUI pack lengths are invalid".into());
        }
        let data = inflate_exact(&pack[FILE_HEADER_BYTES..], raw_len)
            .map_err(|err| format!("OUI table cannot be decoded: {err}"))?;
        Self::parse_raw(data)
    }

    fn parse_raw(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < RAW_HEADER_BYTES {
            return Err("OUI table is shorter than its header".into());
        }
        let entry_count = read_u32_at(&data, 0)? as usize;
        if entry_count == 0 || entry_count > MAX_ENTRIES {
            return Err("OUI table entry count is invalid".into());
        }
        let entries_len = entry_count
            .checked_mul(ENTRY_BYTES)
            .ok_or_else(|| "OUI table entries overflow".to_string())?;
        let strings_offset = RAW_HEADER_BYTES
            .checked_add(entries_len)
            .ok_or_else(|| "OUI table string offset overflows".to_string())?;
        if strings_offset >= data.len() {
            return Err("OUI table has no vendor strings".into());
        }

        let mut previous = None;
        for index in 0..entry_count {
            let entry = entry_at(&data, strings_offset, index)?;
            if !matches!(entry.prefix_bits, 24 | 28 | 36) {
                return Err(format!("OUI entry {index} has an invalid prefix length"));
            }
            if entry.prefix_bits < 64 && entry.prefix >> entry.prefix_bits != 0 {
                return Err(format!("OUI entry {index} has bits outside its prefix"));
            }
            let key = (entry.prefix, entry.prefix_bits);
            if let Some(old_key) = previous {
                if key <= old_key {
                    return Err("OUI table entries are not strictly sorted".into());
                }
            }
            previous = Some(key);
            let end = usize::try_from(entry.vendor_offset)
                .ok()
                .and_then(|start: usize| start.checked_add(entry.vendor_len as usize))
                .ok_or_else(|| format!("OUI entry {index} vendor offset overflows"))?;
            if end > data.len() - strings_offset || entry.vendor_len == 0 {
                return Err(format!("OUI entry {index} vendor string is out of range"));
            }
        }
        Ok(Self {
            data,
            entry_count,
            strings_offset,
        })
    }

    pub fn len(&self) -> usize {
        self.entry_count
    }

    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    pub fn lookup(&self, mac: [u8; 6]) -> Option<String> {
        for bits in [36u8, 28, 24] {
            let prefix = mac_prefix(mac, bits);
            if let Some(vendor) = self.lookup_exact(prefix, bits) {
                return Some(vendor);
            }
        }
        None
    }

    fn lookup_exact(&self, prefix: u64, prefix_bits: u8) -> Option<String> {
        let mut low = 0usize;
        let mut high = self.entry_count;
        while low < high {
            let middle = low + (high - low) / 2;
            let entry = entry_at(&self.data, self.strings_offset, middle).ok()?;
            match (entry.prefix, entry.prefix_bits).cmp(&(prefix, prefix_bits)) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => {
                    let start = self.strings_offset + entry.vendor_offset as usize;
                    let end = start + entry.vendor_len as usize;
                    return std::str::from_utf8(&self.data[start..end])
                        .ok()
                        .map(str::to_string);
                }
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug)]
struct RawEntry {
    prefix: u64,
    prefix_bits: u8,
    vendor_len: u16,
    vendor_offset: u32,
}

fn entry_at(data: &[u8], strings_offset: usize, index: usize) -> Result<RawEntry, String> {
    let start = RAW_HEADER_BYTES
        .checked_add(
            index
                .checked_mul(ENTRY_BYTES)
                .ok_or_else(|| "OUI entry index overflows".to_string())?,
        )
        .ok_or_else(|| "OUI entry offset overflows".to_string())?;
    let end = start
        .checked_add(ENTRY_BYTES)
        .ok_or_else(|| "OUI entry end overflows".to_string())?;
    if end > strings_offset {
        return Err("OUI entry is truncated".into());
    }
    let record = &data[start..end];
    Ok(RawEntry {
        prefix: u64::from_le_bytes(record[0..8].try_into().expect("fixed prefix length")),
        prefix_bits: record[8],
        vendor_len: u16::from_le_bytes(record[10..12].try_into().expect("fixed vendor length")),
        vendor_offset: u32::from_le_bytes(
            record[12..16]
                .try_into()
                .expect("fixed vendor offset length"),
        ),
    })
}

pub fn lookup_mac(mac: &str) -> OuiLookup {
    let Some(bytes) = parse_mac_bytes(mac) else {
        return OuiLookup::Unknown;
    };
    if bytes[0] & 1 != 0 {
        return OuiLookup::NotUnicast;
    }
    if bytes[0] & 2 != 0 {
        return OuiLookup::PrivateAddress;
    }
    let Some(table) = embedded_table() else {
        return OuiLookup::Unavailable;
    };
    table
        .lookup(bytes)
        .map_or(OuiLookup::Unknown, OuiLookup::Vendor)
}

/// Returns the local display label for a unicast MAC vendor. Locally
/// administered/randomised addresses deliberately have no vendor guess.
pub fn vendor_label(mac: &str) -> Option<String> {
    match lookup_mac(mac) {
        OuiLookup::Vendor(vendor) => Some(vendor),
        OuiLookup::PrivateAddress => Some(PRIVATE_ADDRESS_LABEL.into()),
        _ => None,
    }
}

pub fn mac_is_locally_administered(mac: &str) -> bool {
    parse_mac_bytes(mac).is_some_and(|bytes| bytes[0] & 2 != 0)
}

pub fn embedded_table() -> Option<&'static OuiTable> {
    static TABLE: OnceLock<Option<OuiTable>> = OnceLock::new();
    TABLE
        .get_or_init(|| OuiTable::parse(EMBEDDED_PACK).ok())
        .as_ref()
}

pub fn parse_mac_bytes(input: &str) -> Option<[u8; 6]> {
    let trimmed = input.trim();
    if trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let hex = trimmed
        .chars()
        .filter(|character| *character != ':' && *character != '-')
        .collect::<String>();
    if hex.len() != 12 || !hex.chars().all(|character| character.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 6];
    for index in 0..6 {
        bytes[index] = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

pub fn mac_prefix(mac: [u8; 6], bits: u8) -> u64 {
    let value = u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]);
    match bits {
        24 => value >> 24,
        28 => value >> 20,
        36 => value >> 12,
        _ => 0,
    }
}

pub fn build_pack(mut entries: Vec<OuiInput>) -> Result<Vec<u8>, String> {
    entries.sort_by_key(|entry| (entry.prefix, entry.prefix_bits));
    let mut previous = None;
    let mut strings = Vec::new();
    let mut string_offsets = std::collections::HashMap::<&str, u32>::new();
    let mut records = Vec::with_capacity(entries.len() * ENTRY_BYTES + RAW_HEADER_BYTES);
    records.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    let mut string_records = Vec::with_capacity(entries.len());
    for entry in &entries {
        validate_input(entry)?;
        let key = (entry.prefix, entry.prefix_bits);
        if previous == Some(key) {
            return Err(format!(
                "duplicate OUI prefix {:X}/{}",
                entry.prefix, entry.prefix_bits
            ));
        }
        previous = Some(key);
        let offset = if let Some(offset) = string_offsets.get(entry.vendor.as_str()) {
            *offset
        } else {
            let offset =
                u32::try_from(strings.len()).map_err(|_| "OUI string table exceeds 4 GiB")?;
            strings.extend_from_slice(entry.vendor.as_bytes());
            string_offsets.insert(entry.vendor.as_str(), offset);
            offset
        };
        string_records.push((entry, offset));
    }
    for (entry, offset) in string_records {
        records.extend_from_slice(&entry.prefix.to_le_bytes());
        records.push(entry.prefix_bits);
        records.push(0);
        records.extend_from_slice(&(entry.vendor.len() as u16).to_le_bytes());
        records.extend_from_slice(&offset.to_le_bytes());
    }
    records.extend_from_slice(&strings);
    let compressed = deflate(&records)?;
    let mut output = Vec::with_capacity(FILE_HEADER_BYTES + compressed.len());
    output.extend_from_slice(PACK_MAGIC);
    output.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    output.extend_from_slice(&(records.len() as u32).to_le_bytes());
    output.extend_from_slice(&compressed);
    OuiTable::parse(&output)
        .map_err(|err| format!("generated OUI pack does not validate: {err}"))?;
    Ok(output)
}

fn validate_input(entry: &OuiInput) -> Result<(), String> {
    if !matches!(entry.prefix_bits, 24 | 28 | 36) {
        return Err(format!("invalid OUI prefix length {}", entry.prefix_bits));
    }
    if entry.prefix >> entry.prefix_bits != 0 {
        return Err(format!(
            "OUI prefix {:X} exceeds {} bits",
            entry.prefix, entry.prefix_bits
        ));
    }
    if entry.vendor.is_empty()
        || entry.vendor.len() > MAX_VENDOR_BYTES
        || entry.vendor.chars().any(char::is_control)
    {
        return Err(format!("invalid OUI vendor for prefix {:X}", entry.prefix));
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

fn read_u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| "u32 offset overflow".to_string())?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| "truncated u32".to_string())?;
    Ok(u32::from_le_bytes(
        slice.try_into().expect("fixed u32 length"),
    ))
}

#[cfg(test)]
mod tests {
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
}
