use snm_core::cache::LruCache;
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

pub const METADATA_QUEUE_LIMIT: usize = 256;
pub const METADATA_CACHE_ENTRIES: usize = 2048;
pub const PLIST_READ_CAP_BYTES: usize = 1024 * 1024;
pub const DESKTOP_ENTRY_READ_CAP_BYTES: usize = 64 * 1024;
pub const WINDOWS_VERSION_RESOURCE_CAP_BYTES: usize = 1024 * 1024;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppMetadataOrigin {
    MacosPlist,
    WindowsVersionInfo,
    LinuxDesktop,
}

impl AppMetadataOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MacosPlist => "macos_plist",
            Self::WindowsVersionInfo => "windows_version_info",
            Self::LinuxDesktop => "linux_desktop",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppMetadata {
    pub display_name: String,
    pub publisher: String,
    pub version: String,
    pub description: String,
    pub copyright: String,
    pub category_hint: String,
    pub origin: AppMetadataOrigin,
}

/// Remove control and bidirectional override/format characters, collapse all
/// whitespace, and cap by Unicode scalar count. Metadata is hostile input:
/// callers display the result as plain text and never markup or a verdict.
pub fn sanitize_metadata_text(value: &str, max_chars: usize) -> String {
    let without_controls = value
        .chars()
        .filter(|ch| ch.is_whitespace() || !is_disallowed_metadata_char(*ch))
        .collect::<String>();
    let collapsed = without_controls
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    collapsed.chars().take(max_chars).collect()
}

fn is_disallowed_metadata_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn finalize_metadata(
    display_name: &str,
    publisher: &str,
    version: &str,
    description: &str,
    copyright: &str,
    category_hint: &str,
    origin: AppMetadataOrigin,
) -> Option<AppMetadata> {
    let metadata = AppMetadata {
        display_name: sanitize_metadata_text(display_name, 80),
        publisher: sanitize_metadata_text(publisher, 80),
        version: sanitize_metadata_text(version, 80),
        description: sanitize_metadata_text(description, 240),
        copyright: sanitize_metadata_text(copyright, 120),
        category_hint: map_category_hint(category_hint),
        origin,
    };
    if metadata.display_name.is_empty()
        && metadata.publisher.is_empty()
        && metadata.version.is_empty()
        && metadata.description.is_empty()
        && metadata.copyright.is_empty()
    {
        None
    } else {
        Some(metadata)
    }
}

/// Map platform-specific category hints into the catalog's existing controlled
/// vocabulary. Unknown or ambiguous hints deliberately become `other`; the raw
/// application-provided value is never exposed as a category.
pub fn map_category_hint(raw_hint: &str) -> String {
    let normalized = raw_hint.trim().to_lowercase().replace(['_', ' '], "-");
    if normalized.is_empty() {
        return "other".to_string();
    }
    for token in normalized
        .split([';', ','])
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        let mapped = if token.contains("developer-tools")
            || token.contains("development")
            || token == "ide"
            || token.contains("xcode")
        {
            "development"
        } else if token.contains("password") {
            "password-manager"
        } else if token.contains("backup") {
            "backup"
        } else if token.contains("email") || token == "mail" {
            "email"
        } else if token.contains("social-networking")
            || token.contains("chat")
            || token == "im"
            || token.contains("instantmessaging")
        {
            "communication"
        } else if token.contains("productivity")
            || token.contains("education")
            || token.contains("reference")
        {
            "productivity"
        } else if token.contains("business") || token == "office" || token.contains("office") {
            "office"
        } else if token.contains("graphics-design")
            || token == "graphics"
            || token.contains("photography")
        {
            "creative"
        } else if token.contains("audiovideo")
            || token == "audio"
            || token == "video"
            || token.contains("music")
        {
            "audio-video"
        } else if token.contains("entertainment") || token.contains("game") {
            "gaming"
        } else if token.contains("web-browser") || token.contains("browser") {
            "web-browser"
        } else if token.contains("network") || token.contains("internet") {
            "networking"
        } else if token.contains("security") {
            "security"
        } else if token.contains("filemanager") || token.contains("file-management") {
            "file-management"
        } else if token.contains("filetransfer") || token.contains("file-transfer") {
            "file-transfer"
        } else if token.contains("system")
            || token.contains("settings")
            || token == "utility"
            || token.ends_with("utilities")
        {
            "system-management"
        } else {
            continue;
        };
        return mapped.to_string();
    }
    "other".to_string()
}

/// Read metadata for one absolute executable path. This function performs no
/// network access and spawns no process. Platform readers stay inside the
/// executable itself, its enclosing `.app` bundle, or the local desktop-entry
/// index explicitly required for Linux.
pub fn read_app_metadata(exe_path: &str) -> Option<AppMetadata> {
    if exe_path.trim().is_empty() || !Path::new(exe_path).is_absolute() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        read_macos_app_metadata(exe_path)
    }
    #[cfg(target_os = "windows")]
    {
        read_windows_app_metadata(exe_path)
    }
    #[cfg(target_os = "linux")]
    {
        read_linux_app_metadata(exe_path)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = exe_path;
        None
    }
}

#[cfg(any(target_os = "macos", test))]
fn read_file_capped(path: &Path, cap: usize) -> Option<Vec<u8>> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > cap as u64 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    (bytes.len() <= cap).then_some(bytes)
}

#[cfg(any(target_os = "macos", test))]
fn canonical_inside(path: &Path, root: &Path) -> Option<std::path::PathBuf> {
    let canonical = std::fs::canonicalize(path).ok()?;
    canonical.starts_with(root).then_some(canonical)
}

#[cfg(any(target_os = "macos", test))]
fn read_macos_app_metadata(exe_path: &str) -> Option<AppMetadata> {
    let bundle = crate::identify::outermost_app_bundle(exe_path)?;
    let bundle_path = Path::new(&bundle);
    if !bundle_path.is_absolute() {
        return None;
    }
    let canonical_bundle = std::fs::canonicalize(bundle_path).ok()?;
    let canonical_exe = std::fs::canonicalize(Path::new(exe_path)).ok()?;
    if !canonical_exe.starts_with(&canonical_bundle) {
        return None;
    }
    let plist = bundle_path.join("Contents").join("Info.plist");
    let confined_plist = canonical_inside(&plist, &canonical_bundle)?;
    let bytes = read_file_capped(&confined_plist, PLIST_READ_CAP_BYTES)?;
    metadata_from_macos_plist_bytes(&bytes)
}

#[cfg(any(target_os = "macos", test))]
fn metadata_from_macos_plist_bytes(bytes: &[u8]) -> Option<AppMetadata> {
    let value = |key: &str| {
        if bytes.starts_with(b"bplist00") {
            binary_plist_string_value(bytes, key)
        } else {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| crate::identify::plist_string_value(text, key))
        }
    };
    let display_name = value("CFBundleDisplayName")
        .filter(|name| !name.trim().is_empty())
        .or_else(|| value("CFBundleName"))
        .unwrap_or_default();
    finalize_metadata(
        &display_name,
        "",
        &value("CFBundleShortVersionString").unwrap_or_default(),
        "",
        &value("NSHumanReadableCopyright").unwrap_or_default(),
        &value("LSApplicationCategoryType").unwrap_or_default(),
        AppMetadataOrigin::MacosPlist,
    )
}

#[cfg(target_os = "linux")]
fn read_linux_app_metadata(exe_path: &str) -> Option<AppMetadata> {
    // Reuse the shared desktop-file scan used by icon matching, without the
    // icon pipeline's desktop-theme helper commands. Scanning itself is file
    // I/O only and is confined to this worker/report thread.
    let entry = crate::icons::desktop_entry_metadata_for_executable(exe_path)?;
    linux_metadata_from_desktop_entry(&entry)
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_metadata_from_desktop_entry(
    entry: &crate::icons::LinuxDesktopEntryMetadata,
) -> Option<AppMetadata> {
    let description = if entry.comment.trim().is_empty() {
        entry.generic_name.as_str()
    } else {
        entry.comment.as_str()
    };
    finalize_metadata(
        &entry.name,
        "",
        "",
        description,
        "",
        &entry.categories,
        AppMetadataOrigin::LinuxDesktop,
    )
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg(any(target_os = "windows", test))]
struct WindowsVersionResourceStrings {
    file_description: String,
    product_name: String,
    company_name: String,
    product_version: String,
    legal_copyright: String,
}

#[cfg(target_os = "windows")]
fn read_windows_app_metadata(exe_path: &str) -> Option<AppMetadata> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW};

    let wide = Path::new(exe_path)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut unused = 0_u32;
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut unused) };
    if size == 0 || size as usize > WINDOWS_VERSION_RESOURCE_CAP_BYTES {
        return None;
    }
    let mut bytes = vec![0_u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            wide.as_ptr(),
            0,
            size,
            bytes.as_mut_ptr().cast::<core::ffi::c_void>(),
        )
    };
    if ok == 0 {
        return None;
    }
    let strings = parse_windows_version_resource(&bytes)?;
    finalize_metadata(
        if strings.product_name.is_empty() {
            &strings.file_description
        } else {
            &strings.product_name
        },
        &strings.company_name,
        &strings.product_version,
        &strings.file_description,
        &strings.legal_copyright,
        "",
        AppMetadataOrigin::WindowsVersionInfo,
    )
}

#[derive(Clone, Debug)]
#[cfg(any(target_os = "windows", test))]
struct VersionNode {
    key: String,
    value: Option<String>,
    children: Vec<VersionNode>,
}

#[cfg(any(target_os = "windows", test))]
fn align_version_position(position: usize) -> usize {
    position.saturating_add(3) & !3_usize
}

#[cfg(any(target_os = "windows", test))]
fn read_u16_le(bytes: &[u8], position: usize) -> Option<u16> {
    let raw = bytes.get(position..position.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

#[cfg(any(target_os = "windows", test))]
fn utf16le_string(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    String::from_utf16(&units).ok()
}

#[cfg(any(target_os = "windows", test))]
fn version_key(bytes: &[u8], start: usize, end: usize) -> Option<(String, usize)> {
    let mut position = start;
    let mut units = Vec::new();
    while position.checked_add(1)? < end {
        let unit = read_u16_le(bytes, position)?;
        position = position.checked_add(2)?;
        if unit == 0 {
            let key = String::from_utf16(&units).ok()?;
            if key.chars().count() > 128 {
                return None;
            }
            return Some((key, position));
        }
        units.push(unit);
        if units.len() > 128 {
            return None;
        }
    }
    None
}

#[cfg(any(target_os = "windows", test))]
fn parse_version_node(
    bytes: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    node_count: &mut usize,
) -> Option<(VersionNode, usize)> {
    if depth > 8 || *node_count >= 256 || start.checked_add(6)? > end {
        return None;
    }
    *node_count += 1;
    let length = read_u16_le(bytes, start)? as usize;
    let value_length = read_u16_le(bytes, start.checked_add(2)?)? as usize;
    let value_type = read_u16_le(bytes, start.checked_add(4)?)?;
    if length < 6 {
        return None;
    }
    let node_end = start.checked_add(length)?;
    if node_end > end || node_end > bytes.len() {
        return None;
    }
    let (key, after_key) = version_key(bytes, start.checked_add(6)?, node_end)?;
    let value_start = align_version_position(after_key);
    if value_start > node_end {
        return None;
    }
    let byte_lengths: Vec<usize> = if value_type == 1 {
        vec![value_length.saturating_mul(2), value_length]
    } else {
        vec![value_length]
    };
    let value_bytes_len = *byte_lengths.iter().find(|length| {
        value_start
            .checked_add(**length)
            .is_some_and(|end| end <= node_end)
    })?;
    let value_end = value_start.checked_add(value_bytes_len)?;
    let value = if value_type == 1 && value_bytes_len != 0 {
        utf16le_string(bytes.get(value_start..value_end)?)
    } else {
        None
    };
    let mut children = Vec::new();
    let mut child_position = align_version_position(value_end);
    while child_position.checked_add(6)? <= node_end {
        if read_u16_le(bytes, child_position).unwrap_or(0) == 0 {
            break;
        }
        let before = child_position;
        let (child, next) =
            parse_version_node(bytes, child_position, node_end, depth + 1, node_count)?;
        children.push(child);
        child_position = next;
        if child_position <= before {
            return None;
        }
    }
    Some((
        VersionNode {
            key,
            value,
            children,
        },
        align_version_position(node_end),
    ))
}

#[cfg(any(target_os = "windows", test))]
fn choose_string_table(root: &VersionNode) -> Option<&VersionNode> {
    let string_file_info = root
        .children
        .iter()
        .find(|node| node.key.eq_ignore_ascii_case("StringFileInfo"))?;
    string_file_info
        .children
        .iter()
        .find(|table| table.key.eq_ignore_ascii_case("040904b0"))
        .or_else(|| string_file_info.children.first())
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_version_resource(bytes: &[u8]) -> Option<WindowsVersionResourceStrings> {
    if bytes.len() > WINDOWS_VERSION_RESOURCE_CAP_BYTES {
        return None;
    }
    let mut node_count = 0_usize;
    let (root, _) = parse_version_node(bytes, 0, bytes.len(), 0, &mut node_count)?;
    if !root.key.eq_ignore_ascii_case("VS_VERSION_INFO") {
        return None;
    }
    let table = choose_string_table(&root)?;
    let mut output = WindowsVersionResourceStrings::default();
    for entry in &table.children {
        let Some(value) = entry.value.as_ref() else {
            continue;
        };
        match entry.key.as_str() {
            "FileDescription" => output.file_description = value.clone(),
            "ProductName" => output.product_name = value.clone(),
            "CompanyName" => output.company_name = value.clone(),
            "ProductVersion" => output.product_version = value.clone(),
            "LegalCopyright" => output.legal_copyright = value.clone(),
            _ => {}
        }
    }
    Some(output)
}

#[derive(Clone, Debug)]
#[cfg(any(target_os = "macos", test))]
enum BinaryPlistValue {
    String(String),
    Dictionary(Vec<(String, BinaryPlistValue)>),
    Scalar,
}

#[cfg(any(target_os = "macos", test))]
struct BinaryPlistLimits {
    nodes: usize,
    string_bytes: usize,
}

#[cfg(any(target_os = "macos", test))]
struct BinaryPlist<'a> {
    bytes: &'a [u8],
    offsets: Vec<usize>,
    object_ref_size: usize,
    object_table_end: usize,
    top_object: usize,
}

#[cfg(any(target_os = "macos", test))]
impl<'a> BinaryPlist<'a> {
    fn parse_layout(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
            return None;
        }
        let trailer = bytes.len().checked_sub(32)?;
        let offset_int_size = *bytes.get(trailer + 6)? as usize;
        let object_ref_size = *bytes.get(trailer + 7)? as usize;
        if !(1..=8).contains(&offset_int_size) || !(1..=8).contains(&object_ref_size) {
            return None;
        }
        let num_objects = read_be_uint_at(bytes, trailer + 8, 8)? as usize;
        let top_object = read_be_uint_at(bytes, trailer + 16, 8)? as usize;
        let offset_table_offset = read_be_uint_at(bytes, trailer + 24, 8)? as usize;
        if num_objects == 0
            || num_objects > 4096
            || top_object >= num_objects
            || offset_table_offset >= trailer
        {
            return None;
        }
        let table_len = num_objects.checked_mul(offset_int_size)?;
        let table_end = offset_table_offset.checked_add(table_len)?;
        if table_end > trailer {
            return None;
        }
        let mut offsets = Vec::with_capacity(num_objects);
        for index in 0..num_objects {
            let position = offset_table_offset.checked_add(index.checked_mul(offset_int_size)?)?;
            let offset = read_be_uint_at(bytes, position, offset_int_size)? as usize;
            if offset >= offset_table_offset {
                return None;
            }
            offsets.push(offset);
        }
        Some(Self {
            bytes,
            offsets,
            object_ref_size,
            object_table_end: offset_table_offset,
            top_object,
        })
    }

    fn object(
        &self,
        index: usize,
        depth: usize,
        visiting: &mut Vec<usize>,
        limits: &mut BinaryPlistLimits,
    ) -> Option<BinaryPlistValue> {
        if depth > 16
            || index >= self.offsets.len()
            || visiting.contains(&index)
            || limits.nodes == 0
        {
            return None;
        }
        limits.nodes -= 1;
        visiting.push(index);
        let result = self.object_uncached(index, depth, visiting, limits);
        visiting.pop();
        result
    }

    fn object_uncached(
        &self,
        index: usize,
        depth: usize,
        visiting: &mut Vec<usize>,
        limits: &mut BinaryPlistLimits,
    ) -> Option<BinaryPlistValue> {
        let offset = *self.offsets.get(index)?;
        let marker = *self.bytes.get(offset)?;
        let kind = marker >> 4;
        let info = usize::from(marker & 0x0f);
        let position = offset.checked_add(1)?;
        match kind {
            0x0 | 0x1 | 0x2 | 0x3 | 0x8 => Some(BinaryPlistValue::Scalar),
            0x4 => {
                let (count, _) = self.variable_count(position, info)?;
                (count <= self.object_table_end).then_some(BinaryPlistValue::Scalar)
            }
            0x5 => {
                let (count, after_count) = self.variable_count(position, info)?;
                if count > 64 * 1024 || count > limits.string_bytes {
                    return None;
                }
                limits.string_bytes -= count;
                let end = after_count.checked_add(count)?;
                let raw = self
                    .bytes
                    .get(after_count..end.min(self.object_table_end))?;
                if raw.len() != count {
                    return None;
                }
                Some(BinaryPlistValue::String(
                    std::str::from_utf8(raw).ok()?.to_string(),
                ))
            }
            0x6 => {
                let (count, after_count) = self.variable_count(position, info)?;
                if count > 32 * 1024 {
                    return None;
                }
                let byte_count = count.checked_mul(2)?;
                if byte_count > limits.string_bytes {
                    return None;
                }
                limits.string_bytes -= byte_count;
                let end = after_count.checked_add(byte_count)?;
                let raw = self
                    .bytes
                    .get(after_count..end.min(self.object_table_end))?;
                if raw.len() != byte_count {
                    return None;
                }
                let units = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|chunk| u16::from_be_bytes(*chunk))
                    .collect::<Vec<_>>();
                Some(BinaryPlistValue::String(String::from_utf16(&units).ok()?))
            }
            0xa => {
                let (count, after_count) = self.variable_count(position, info)?;
                if count > 512 {
                    return None;
                }
                let refs = self.object_refs(after_count, count)?;
                for reference in refs {
                    self.object(reference, depth + 1, visiting, limits)?;
                }
                Some(BinaryPlistValue::Scalar)
            }
            0xd => {
                let (count, after_count) = self.variable_count(position, info)?;
                if count > 512 {
                    return None;
                }
                let refs_size = count.checked_mul(self.object_ref_size)?;
                let key_refs_end = after_count.checked_add(refs_size)?;
                let key_refs = self.object_refs(after_count, count)?;
                let value_refs = self.object_refs(key_refs_end, count)?;
                let mut entries = Vec::with_capacity(count);
                for (key_ref, value_ref) in key_refs.into_iter().zip(value_refs) {
                    let key = self.object(key_ref, depth + 1, visiting, limits)?;
                    let BinaryPlistValue::String(key) = key else {
                        continue;
                    };
                    let value = self.object(value_ref, depth + 1, visiting, limits)?;
                    entries.push((key, value));
                }
                Some(BinaryPlistValue::Dictionary(entries))
            }
            _ => {
                let _ = position;
                None
            }
        }
    }

    fn variable_count(&self, position: usize, info: usize) -> Option<(usize, usize)> {
        if info < 0x0f {
            return Some((info, position));
        }
        if info != 0x0f {
            return None;
        }
        let marker = *self.bytes.get(position)?;
        if marker >> 4 != 0x1 {
            return None;
        }
        let byte_count = 1_usize.checked_shl((marker & 0x0f) as u32)?;
        if byte_count == 0 || byte_count > 8 {
            return None;
        }
        let start = position.checked_add(1)?;
        let value = read_be_uint_at(self.bytes, start, byte_count)? as usize;
        Some((value, start.checked_add(byte_count)?))
    }

    fn object_refs(&self, position: usize, count: usize) -> Option<Vec<usize>> {
        let byte_len = count.checked_mul(self.object_ref_size)?;
        let end = position.checked_add(byte_len)?;
        if end > self.object_table_end {
            return None;
        }
        let mut output = Vec::with_capacity(count);
        for index in 0..count {
            let start = position.checked_add(index.checked_mul(self.object_ref_size)?)?;
            let reference = read_be_uint_at(self.bytes, start, self.object_ref_size)? as usize;
            if reference >= self.offsets.len() {
                return None;
            }
            output.push(reference);
        }
        Some(output)
    }
}

#[cfg(any(target_os = "macos", test))]
fn read_be_uint_at(bytes: &[u8], position: usize, len: usize) -> Option<u64> {
    if len == 0 || len > 8 {
        return None;
    }
    let raw = bytes.get(position..position.checked_add(len)?)?;
    let mut value = 0_u64;
    for byte in raw {
        value = value.checked_shl(8)? | u64::from(*byte);
    }
    Some(value)
}

#[cfg(any(target_os = "macos", test))]
fn binary_plist_string_value(bytes: &[u8], wanted_key: &str) -> Option<String> {
    let plist = BinaryPlist::parse_layout(bytes)?;
    let mut visiting = Vec::new();
    let mut limits = BinaryPlistLimits {
        nodes: 4_096,
        string_bytes: PLIST_READ_CAP_BYTES,
    };
    let root = plist.object(plist.top_object, 0, &mut visiting, &mut limits)?;
    let BinaryPlistValue::Dictionary(entries) = root else {
        return None;
    };
    entries.into_iter().find_map(|(key, value)| {
        if key != wanted_key {
            return None;
        }
        let BinaryPlistValue::String(value) = value else {
            return None;
        };
        Some(value)
    })
}

#[derive(Clone, Debug)]
struct MetadataCacheEntry {
    mtime_unix_nanos: i128,
    size: u64,
    inserted: Instant,
    result: Option<AppMetadata>,
}

pub struct MetadataReadCache {
    entries: LruCache<String, MetadataCacheEntry>,
}

impl MetadataReadCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: LruCache::new(capacity),
        }
    }

    pub fn cached_result(&mut self, path: &str) -> Option<Option<AppMetadata>> {
        // UI callers use this method because it performs no filesystem I/O.
        // Worker-side `get_or_read` is responsible for mtime/size validation.
        self.entries.get_cloned(path).map(|entry| entry.result)
    }

    pub fn get_or_read(
        &mut self,
        path: &str,
        read: impl FnOnce(&str) -> Option<AppMetadata>,
    ) -> Option<AppMetadata> {
        if path.trim().is_empty() || !Path::new(path).is_absolute() {
            return None;
        }
        let stamp = path_mtime_size(path);
        if let Some(stamp) = stamp
            && let Some(entry) = self.entries.get(path)
            && entry.mtime_unix_nanos == stamp.0
            && entry.size == stamp.1
            && (entry.result.is_some() || entry.inserted.elapsed() < NEGATIVE_CACHE_TTL)
        {
            return entry.result.clone();
        }
        let result = read(path);
        if let Some((mtime_unix_nanos, size)) = stamp {
            self.entries.insert(
                path.to_string(),
                MetadataCacheEntry {
                    mtime_unix_nanos,
                    size,
                    inserted: Instant::now(),
                    result: result.clone(),
                },
            );
        }
        result
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn path_mtime_size(path: &str) -> Option<(i128, u64)> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => {
            // Historical socket rows often reference executables that no
            // longer exist or cannot currently be stat'ed. That failure is
            // still cacheable and is naturally invalidated when a readable
            // file later appears at the same path and produces a real stamp.
            return Some((i128::MIN, 0));
        }
    };
    let modified = metadata.modified().ok()?;
    let nanos = match modified.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(err) => -(err.duration().as_nanos() as i128),
    };
    Some((nanos, metadata.len()))
}

fn global_metadata_cache() -> &'static Mutex<MetadataReadCache> {
    static CACHE: OnceLock<Mutex<MetadataReadCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(MetadataReadCache::new(METADATA_CACHE_ENTRIES)))
}

/// Read through the process-wide `(path, mtime, size)` cache. Negative results
/// expire so a later desktop installation or corrected bundle can be noticed.
pub fn read_app_metadata_cached(exe_path: &str) -> Option<AppMetadata> {
    if exe_path.trim().is_empty() || !Path::new(exe_path).is_absolute() {
        return None;
    }
    let stamp = path_mtime_size(exe_path);
    if let Some(stamp) = stamp {
        let mut cache = global_metadata_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.entries.get(exe_path)
            && entry.mtime_unix_nanos == stamp.0
            && entry.size == stamp.1
            && (entry.result.is_some() || entry.inserted.elapsed() < NEGATIVE_CACHE_TTL)
        {
            return entry.result.clone();
        }
    }
    // Never hold the cache mutex across plist/version-resource/desktop-entry
    // I/O. UI threads may simultaneously ask for the already-cached value;
    // they must observe only a short in-memory critical section. The single
    // metadata worker makes duplicate overlapping UI reads impossible, while
    // an overlapping report read is harmlessly idempotent local file input.
    let result = read_app_metadata(exe_path);
    if let Some((mtime_unix_nanos, size)) = stamp {
        global_metadata_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .insert(
                exe_path.to_string(),
                MetadataCacheEntry {
                    mtime_unix_nanos,
                    size,
                    inserted: Instant::now(),
                    result: result.clone(),
                },
            );
    }
    result
}

/// Return the currently cached worker/UI result without touching the file
/// system. Outer `None` means no result is ready yet; inner `None` is a cached
/// no-metadata result.
pub fn cached_metadata_for_path(exe_path: &str) -> Option<Option<AppMetadata>> {
    global_metadata_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cached_result(exe_path)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataReadResult {
    pub path: String,
    pub metadata: Option<AppMetadata>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataSubmitOutcome {
    Queued,
    Duplicate,
    Full,
    InvalidPath,
}

#[derive(Clone, Debug)]
struct MetadataQueuedRequest {
    path: String,
}

#[derive(Default)]
struct MetadataWorkerState {
    queue: VecDeque<MetadataQueuedRequest>,
    paths: HashSet<String>,
}

impl MetadataWorkerState {
    fn push(&mut self, path: &str) -> MetadataSubmitOutcome {
        if path.trim().is_empty() || !Path::new(path).is_absolute() {
            return MetadataSubmitOutcome::InvalidPath;
        }
        if self.paths.contains(path) {
            return MetadataSubmitOutcome::Duplicate;
        }
        if self.paths.len() >= METADATA_QUEUE_LIMIT {
            return MetadataSubmitOutcome::Full;
        }
        let path = path.to_string();
        self.paths.insert(path.clone());
        self.queue.push_back(MetadataQueuedRequest { path });
        MetadataSubmitOutcome::Queued
    }
}

type MetadataWorkerShared = std::sync::Arc<(Mutex<MetadataWorkerState>, Condvar)>;

#[derive(Clone)]
pub struct MetadataSubmitter {
    shared: MetadataWorkerShared,
}

impl MetadataSubmitter {
    pub fn submit(&self, path: &str) -> MetadataSubmitOutcome {
        let (lock, condvar) = &*self.shared;
        let outcome = lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path);
        if outcome == MetadataSubmitOutcome::Queued {
            condvar.notify_one();
        }
        outcome
    }
}

/// Start the single application-metadata reader worker. The worker owns all
/// file reads; callers only submit paths and consume bounded result messages.
pub fn start_metadata_worker(
    results: crossbeam_channel::Sender<MetadataReadResult>,
) -> Option<MetadataSubmitter> {
    let shared: MetadataWorkerShared =
        std::sync::Arc::new((Mutex::new(MetadataWorkerState::default()), Condvar::new()));
    let worker_shared = std::sync::Arc::clone(&shared);
    let spawned = std::thread::Builder::new()
        .name("snm-app-metadata".to_string())
        .spawn(move || {
            loop {
                let request = {
                    let (lock, condvar) = &*worker_shared;
                    let mut state = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    loop {
                        if let Some(request) = state.queue.pop_front() {
                            break request;
                        }
                        state = condvar
                            .wait(state)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
                };
                let metadata = read_app_metadata_cached(&request.path);
                {
                    let (lock, _) = &*worker_shared;
                    lock.lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .paths
                        .remove(&request.path);
                }
                if results
                    .send(MetadataReadResult {
                        path: request.path,
                        metadata,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
    spawned.ok().map(|_| MetadataSubmitter { shared })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> AppMetadata {
        AppMetadata {
            display_name: "Example".into(),
            publisher: "Publisher".into(),
            version: "1.0".into(),
            description: "Description".into(),
            copyright: "Copyright".into(),
            category_hint: "other".into(),
            origin: AppMetadataOrigin::LinuxDesktop,
        }
    }

    fn temp_root(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "snm-app-metadata-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn hostile_text_is_sanitized_collapsed_and_capped() {
        let hostile = format!(" A\u{202e}\u{0007}very\tlong\n{} ", "x".repeat(10_000));
        let cleaned = sanitize_metadata_text(&hostile, 80);
        assert_eq!(cleaned.chars().count(), 80);
        assert!(!cleaned.chars().any(|ch| ch.is_control()));
        assert!(!cleaned.contains('\u{202e}'));
        assert!(!cleaned.contains("  "));
        assert!(cleaned.starts_with("Avery long"));
        assert_eq!(sanitize_metadata_text("a\r\nb\tc", 80), "a b c");
    }

    #[test]
    fn category_hints_map_only_to_controlled_categories() {
        assert_eq!(
            map_category_hint("public.app-category.productivity"),
            "productivity"
        );
        assert_eq!(
            map_category_hint("public.app-category.developer-tools"),
            "development"
        );
        assert_eq!(map_category_hint("Network;Utility;"), "networking");
        assert_eq!(map_category_hint("totally-invented"), "other");
    }

    fn write_fake_bundle(root: &Path, plist: &[u8]) -> String {
        let contents = root.join("Example.app").join("Contents");
        let macos = contents.join("MacOS");
        std::fs::create_dir_all(&macos).expect("create fake bundle");
        let exe = macos.join("Example");
        std::fs::write(&exe, b"#!/bin/sh\n").expect("write fake executable");
        std::fs::write(contents.join("Info.plist"), plist).expect("write fake plist");
        exe.to_string_lossy().into_owned()
    }

    #[test]
    fn fake_xml_plist_reads_required_fields() {
        let root = temp_root("xml-plist");
        let exe = write_fake_bundle(
            &root,
            br#"<?xml version="1.0"?><plist><dict>
<key>CFBundleDisplayName</key><string>Example App</string>
<key>CFBundleShortVersionString</key><string>2.3</string>
<key>NSHumanReadableCopyright</key><string>Copyright Example</string>
<key>LSApplicationCategoryType</key><string>public.app-category.productivity</string>
</dict></plist>"#,
        );
        let metadata = read_macos_app_metadata(&exe).expect("xml metadata");
        assert_eq!(metadata.display_name, "Example App");
        assert_eq!(metadata.version, "2.3");
        assert_eq!(metadata.copyright, "Copyright Example");
        assert_eq!(metadata.category_hint, "productivity");
        assert_eq!(metadata.origin, AppMetadataOrigin::MacosPlist);
        assert!(metadata.publisher.is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    fn binary_plist_fixture(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut objects = Vec::<Vec<u8>>::new();
        let mut key_refs = Vec::new();
        let mut value_refs = Vec::new();
        let ascii = |value: &str| {
            assert!(value.len() < 256);
            let mut object = if value.len() < 15 {
                vec![0x50 | value.len() as u8]
            } else {
                vec![0x5f, 0x10, value.len() as u8]
            };
            object.extend_from_slice(value.as_bytes());
            object
        };
        for (key, value) in entries {
            key_refs.push((objects.len() + 1) as u8);
            objects.push(ascii(key));
            value_refs.push((objects.len() + 1) as u8);
            objects.push(ascii(value));
        }
        let mut dict = vec![0xd0 | entries.len() as u8];
        dict.extend_from_slice(&key_refs);
        dict.extend_from_slice(&value_refs);
        let all = std::iter::once(dict).chain(objects).collect::<Vec<_>>();
        let mut output = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for object in &all {
            offsets.push(output.len() as u8);
            output.extend_from_slice(object);
        }
        let offset_table = output.len() as u64;
        output.extend_from_slice(&offsets);
        output.extend_from_slice(&[0; 6]);
        output.push(1);
        output.push(1);
        output.extend_from_slice(&(all.len() as u64).to_be_bytes());
        output.extend_from_slice(&0_u64.to_be_bytes());
        output.extend_from_slice(&offset_table.to_be_bytes());
        output
    }

    #[test]
    fn fake_binary_plist_reads_required_fields_without_a_new_dependency() {
        let plist = binary_plist_fixture(&[
            ("CFBundleName", "Binary App"),
            ("CFBundleShortVersionString", "4.5"),
            ("NSHumanReadableCopyright", "Copyright Bin"),
            ("LSApplicationCategoryType", "public.app-category.utilities"),
        ]);
        let root = temp_root("binary-plist");
        let exe = write_fake_bundle(&root, &plist);
        let metadata = read_macos_app_metadata(&exe).expect("binary plist metadata");
        assert_eq!(metadata.display_name, "Binary App");
        assert_eq!(metadata.version, "4.5");
        assert_eq!(metadata.copyright, "Copyright Bin");
        assert_eq!(metadata.category_hint, "system-management");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn malformed_or_cyclic_binary_plists_are_rejected() {
        assert!(binary_plist_string_value(b"bplist00", "CFBundleName").is_none());
        assert!(binary_plist_string_value(&[0xff; 64], "CFBundleName").is_none());
        let mut cyclic = binary_plist_fixture(&[("CFBundleName", "Cycle")]);
        cyclic[10] = 0;
        assert!(binary_plist_string_value(&cyclic, "CFBundleName").is_none());
    }

    #[test]
    fn hostile_xml_plist_strings_are_cleaned_and_capped() {
        let hostile = format!("Bad\u{202e}\u{0007}{}", "x".repeat(10_000));
        let plist = format!(
            "<plist><dict><key>CFBundleName</key><string>{hostile}</string><key>NSHumanReadableCopyright</key><string>{hostile}</string></dict></plist>"
        );
        let root = temp_root("hostile-xml-plist");
        let exe = write_fake_bundle(&root, plist.as_bytes());
        let metadata = read_macos_app_metadata(&exe).expect("hostile xml metadata");
        assert_eq!(metadata.display_name.chars().count(), 80);
        assert_eq!(metadata.copyright.chars().count(), 120);
        assert!(!metadata.display_name.contains('\u{202e}'));
        assert!(!metadata.copyright.chars().any(|ch| ch.is_control()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn oversized_plist_is_refused_before_reading() {
        let root = temp_root("oversized-plist");
        let oversized = vec![b'x'; PLIST_READ_CAP_BYTES + 1];
        let exe = write_fake_bundle(&root, &oversized);
        assert!(read_macos_app_metadata(&exe).is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn plist_symlink_escaping_the_bundle_is_refused() {
        use std::os::unix::fs::symlink;
        let root = temp_root("plist-escape");
        let contents = root.join("Example.app").join("Contents");
        let macos = contents.join("MacOS");
        std::fs::create_dir_all(&macos).expect("create fake bundle");
        let exe = macos.join("Example");
        std::fs::write(&exe, b"x").expect("write exe");
        let outside = root.join("outside.plist");
        std::fs::write(
            &outside,
            b"<plist><dict><key>CFBundleName</key><string>Escape</string></dict></plist>",
        )
        .expect("write outside");
        symlink(&outside, contents.join("Info.plist")).expect("symlink plist");
        assert!(read_macos_app_metadata(exe.to_str().expect("utf8 path")).is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    fn utf16z(value: &str) -> Vec<u8> {
        value
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn pad4(bytes: &mut Vec<u8>) {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }

    fn version_block(
        key: &str,
        value_type: u16,
        value: &[u8],
        value_len: u16,
        children: Vec<u8>,
    ) -> Vec<u8> {
        let mut block = Vec::new();
        block.extend_from_slice(&0_u16.to_le_bytes());
        block.extend_from_slice(&value_len.to_le_bytes());
        block.extend_from_slice(&value_type.to_le_bytes());
        for unit in key.encode_utf16().chain(std::iter::once(0)) {
            block.extend_from_slice(&unit.to_le_bytes());
        }
        pad4(&mut block);
        block.extend_from_slice(value);
        pad4(&mut block);
        block.extend_from_slice(&children);
        let length = block.len() as u16;
        block[0..2].copy_from_slice(&length.to_le_bytes());
        block
    }

    fn joined_blocks(blocks: Vec<Vec<u8>>) -> Vec<u8> {
        let mut joined = Vec::new();
        for block in blocks {
            joined.extend_from_slice(&block);
            pad4(&mut joined);
        }
        joined
    }

    fn fake_version_resource(strings: &[(&str, &str)]) -> Vec<u8> {
        let entries = strings
            .iter()
            .map(|(key, value)| {
                let encoded = utf16z(value);
                version_block(
                    key,
                    1,
                    &encoded,
                    (value.encode_utf16().count() + 1) as u16,
                    Vec::new(),
                )
            })
            .collect::<Vec<_>>();
        let table = version_block("040904b0", 1, &[], 0, joined_blocks(entries));
        let string_file_info = version_block("StringFileInfo", 1, &[], 0, table);
        let translation = 0x04b0_0409_u32.to_le_bytes();
        let var = version_block("Translation", 0, &translation, 4, Vec::new());
        let var_file_info = version_block("VarFileInfo", 1, &[], 0, var);
        let fixed = vec![0_u8; 52];
        version_block(
            "VS_VERSION_INFO",
            0,
            &fixed,
            52,
            joined_blocks(vec![string_file_info, var_file_info]),
        )
    }

    #[test]
    fn fake_windows_version_resource_reads_required_strings() {
        let bytes = fake_version_resource(&[
            ("FileDescription", "Example binary"),
            ("ProductName", "Example Product"),
            ("CompanyName", "Example Publisher"),
            ("ProductVersion", "7.8"),
            ("LegalCopyright", "Copyright Example"),
        ]);
        let parsed = parse_windows_version_resource(&bytes).expect("version strings");
        assert_eq!(parsed.file_description, "Example binary");
        assert_eq!(parsed.product_name, "Example Product");
        assert_eq!(parsed.company_name, "Example Publisher");
        assert_eq!(parsed.product_version, "7.8");
        assert_eq!(parsed.legal_copyright, "Copyright Example");
    }

    #[test]
    fn truncated_version_resources_are_rejected() {
        let bytes = fake_version_resource(&[("ProductName", "Example")]);
        assert!(parse_windows_version_resource(&bytes[..bytes.len() / 2]).is_none());
        let mut corrupted = bytes.clone();
        corrupted[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(parse_windows_version_resource(&corrupted).is_none());
    }

    #[test]
    fn version_resource_hostile_strings_are_sanitized_through_finalize() {
        let hostile = format!("Bad\u{202e}\u{0001}{}", "x".repeat(10_000));
        let bytes = fake_version_resource(&[
            ("FileDescription", hostile.as_str()),
            ("ProductName", hostile.as_str()),
            ("CompanyName", hostile.as_str()),
        ]);
        let parsed = parse_windows_version_resource(&bytes).expect("version strings");
        let metadata = finalize_metadata(
            &parsed.product_name,
            &parsed.company_name,
            "",
            &parsed.file_description,
            "",
            "",
            AppMetadataOrigin::WindowsVersionInfo,
        )
        .expect("metadata");
        assert_eq!(metadata.display_name.chars().count(), 80);
        assert_eq!(metadata.publisher.chars().count(), 80);
        assert_eq!(metadata.description.chars().count(), 240);
        assert!(!metadata.display_name.contains('\u{202e}'));
        assert!(!metadata.description.chars().any(|ch| ch.is_control()));
    }

    #[test]
    fn metadata_cache_uses_path_mtime_and_size_and_stays_bounded() {
        let root = temp_root("cache");
        std::fs::create_dir_all(&root).expect("cache root");
        let file = root.join("example");
        std::fs::write(&file, b"a").expect("write initial");
        let path = file.to_string_lossy().into_owned();
        let mut cache = MetadataReadCache::new(2);
        let mut reads = 0_usize;
        let first = cache.get_or_read(&path, |_| {
            reads += 1;
            Some(metadata())
        });
        assert!(first.is_some());
        let second = cache.get_or_read(&path, |_| {
            reads += 1;
            None
        });
        assert!(second.is_some());
        assert_eq!(reads, 1);
        std::fs::write(&file, b"bb").expect("write changed size");
        let third = cache.get_or_read(&path, |_| {
            reads += 1;
            None
        });
        assert!(third.is_none());
        assert_eq!(reads, 2);
        cache.entries.insert(
            "/other".to_string(),
            MetadataCacheEntry {
                mtime_unix_nanos: 0,
                size: 0,
                inserted: Instant::now(),
                result: None,
            },
        );
        cache.entries.insert(
            "/third".to_string(),
            MetadataCacheEntry {
                mtime_unix_nanos: 0,
                size: 0,
                inserted: Instant::now(),
                result: None,
            },
        );
        assert!(cache.len() <= 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn worker_queue_is_deduplicated_invalid_path_aware_and_bounded() {
        let mut state = MetadataWorkerState::default();
        assert_eq!(
            state.push("relative/path"),
            MetadataSubmitOutcome::InvalidPath
        );
        assert_eq!(state.push("/tmp/one"), MetadataSubmitOutcome::Queued);
        assert_eq!(state.push("/tmp/one"), MetadataSubmitOutcome::Duplicate);
        for index in 1..METADATA_QUEUE_LIMIT {
            assert_eq!(
                state.push(&format!("/tmp/item-{index}")),
                MetadataSubmitOutcome::Queued
            );
        }
        assert_eq!(state.push("/tmp/overflow"), MetadataSubmitOutcome::Full);
        assert_eq!(state.queue.len(), METADATA_QUEUE_LIMIT);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_desktop_entry_metadata_is_sanitized_and_category_mapped() {
        let hostile = format!("Desk\u{202e}top\u{0002}{}", "x".repeat(10_000));
        let entry = crate::icons::LinuxDesktopEntryMetadata {
            name: hostile.clone(),
            generic_name: "Generic fallback".into(),
            comment: hostile,
            categories: "Network;Utility;".into(),
        };
        let metadata = linux_metadata_from_desktop_entry(&entry).expect("desktop metadata");
        assert_eq!(metadata.display_name.chars().count(), 80);
        assert_eq!(metadata.description.chars().count(), 240);
        assert!(!metadata.display_name.contains('\u{202e}'));
        assert!(!metadata.description.chars().any(|ch| ch.is_control()));
        assert_eq!(metadata.category_hint, "networking");
        assert_eq!(metadata.origin, AppMetadataOrigin::LinuxDesktop);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn warm_linux_metadata_reads_measure_below_twenty_milliseconds_per_app() {
        // Build the shared desktop-entry index outside the measurement; it is
        // process-local one-time input shared with the icon pipeline.
        let _ = read_app_metadata("/definitely/not/a-real-spacenetmon-metadata-probe");
        let start = Instant::now();
        const READS: usize = 32;
        for _ in 0..READS {
            let _ = read_app_metadata("/definitely/not/a-real-spacenetmon-metadata-probe");
        }
        let elapsed = start.elapsed();
        eprintln!(
            "CB03 Linux metadata warm read evidence: {READS} reads in {:?} ({:?}/read)",
            elapsed,
            elapsed / READS as u32
        );
        assert!(elapsed < Duration::from_millis(20 * READS as u64));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "performance benchmark evidence; run serially in the final gate"]
    fn linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app() {
        // Prime the shared desktop-entry scan outside the measured samples,
        // then use distinct real probe files so every read is a metadata-cache
        // miss. This is the same read wrapper used by the asynchronous worker.
        let _ = read_app_metadata("/definitely/not/a-real-spacenetmon-metadata-prime");
        let root = temp_root("cache-miss-budget");
        std::fs::create_dir_all(&root).expect("create metadata budget probe directory");
        let mut timings = Vec::new();
        for index in 0..64 {
            let path = root.join(format!("snm-metadata-probe-{index}"));
            std::fs::write(&path, b"").expect("create metadata budget probe executable");
            let path = path.to_string_lossy().into_owned();
            let start = Instant::now();
            assert!(read_app_metadata_cached(&path).is_none());
            timings.push(start.elapsed());
        }
        let _ = std::fs::remove_dir_all(&root);
        timings.sort();
        let p50 = timings[timings.len() / 2];
        let p95_index = (timings.len() * 95).div_ceil(100) - 1;
        let p95 = timings[p95_index];
        let maximum = timings[timings.len() - 1];
        let over_budget = timings
            .iter()
            .filter(|timing| **timing >= Duration::from_millis(20))
            .count();
        println!(
            "CB06 Linux metadata worker cache-miss evidence (shared desktop scan pre-warmed): {} samples, p50 {:?}, p95 {:?}, max {:?}, over_20ms={}",
            timings.len(),
            p50,
            p95,
            maximum,
            over_budget
        );
        assert!(
            p95 < Duration::from_millis(20),
            "metadata worker cache-miss p95 was {p95:?}"
        );
    }
}
