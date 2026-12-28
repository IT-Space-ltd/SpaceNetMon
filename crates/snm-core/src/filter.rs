use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Byte backing for immutable compiled FSTs. Ordinary small indexes stay in
/// memory; large subscription indexes can use a read-only memory map without
/// changing the lookup type or API.
#[derive(Clone)]
enum IndexBytes {
    Memory(Vec<u8>),
    Mapped(MappedRegion),
}

impl AsRef<[u8]> for IndexBytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Memory(bytes) => bytes,
            Self::Mapped(region) => region.as_ref(),
        }
    }
}

#[derive(Clone)]
struct MappedRegion {
    map: Arc<memmap2::Mmap>,
    offset: usize,
    len: usize,
}

impl AsRef<[u8]> for MappedRegion {
    fn as_ref(&self) -> &[u8] {
        &self.map[self.offset..self.offset + self.len]
    }
}

type FstMap = fst::Map<IndexBytes>;

fn packed_rule_meta(list_id: u32, line: u32) -> u64 {
    (u64::from(list_id) << 32) | u64::from(line)
}

fn unpack_rule_meta(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FilterRuleOrigin {
    /// Built-in protection for resolver upstreams, list hosts and local names.
    Safety,
    /// User-controlled personal allow/block entries.
    Personal,
    /// Entries received from a downloaded or imported subscription.
    Subscription,
    /// High-confidence threat-intelligence indicators synchronized by the
    /// application firewall policy. These are kept in a separate runtime index;
    /// the origin is retained for query logs and TLS/DNS block explanations.
    ThreatIntel,
    /// Well-known public DNS-over-HTTPS bootstrap hostnames blocked by the
    /// opt-in DNS-bypass protection. These are kept in a separate runtime
    /// index like threat-intelligence domains.
    DnsBypass,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FilterRuleAction {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DomainPatternKind {
    /// A hosts-file exact-name entry. It does not match subdomains.
    ExactHost,
    /// A domain, wildcard or ||domain^ entry. It matches the name and subdomains.
    DomainSuffix,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainFilterRule {
    pub name: String,
    pub kind: DomainPatternKind,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkFilterRule {
    pub network: IpNet,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedFilterList {
    pub domain_rules: Vec<DomainFilterRule>,
    pub network_rules: Vec<NetworkFilterRule>,
    pub unsupported_lines: u32,
    pub comment_lines: u32,
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('\u{feff}')
        .trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    // DNS transport is ASCII/punycode. List input may nevertheless be typed
    // as Unicode, so normalize it through IDNA once at parse/test time. The
    // resolver hot path never performs this allocation because wire names are
    // already ASCII labels.
    let lower = if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(trimmed).ok()?.to_ascii_lowercase()
    };
    if lower.len() > 253 {
        return None;
    }
    let mut labels = lower.split('.');
    let valid = labels.all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then_some(lower)
}

fn valid_list_domain(name: &str) -> bool {
    // Single labels are valid DNS names but are too ambiguous for downloaded
    // blocklists. Built-in safety entries are constructed internally rather
    // than passing through this public-list validation rule.
    name.contains('.')
}

fn parse_hosts_line(
    line: &str,
    list_id: u32,
    line_no: u32,
    origin: FilterRuleOrigin,
) -> Option<ParsedFilterList> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    if first.parse::<IpAddr>().is_err() {
        return None;
    }
    let mut parsed = ParsedFilterList::default();
    let mut count = 0u32;
    for host in parts {
        if host.starts_with('#') {
            break;
        }
        if let Some(name) = normalize_domain(host).filter(|n| valid_list_domain(n)) {
            parsed.domain_rules.push(DomainFilterRule {
                name,
                kind: DomainPatternKind::ExactHost,
                action: FilterRuleAction::Block,
                origin,
                list_id,
                line: line_no,
            });
            count += 1;
        } else {
            parsed.unsupported_lines += 1;
        }
    }
    (count > 0).then_some(parsed)
}

fn parse_network(
    text: &str,
    action: FilterRuleAction,
    origin: FilterRuleOrigin,
    list_id: u32,
    line: u32,
) -> Option<NetworkFilterRule> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(NetworkFilterRule {
            network: IpNet::from(ip),
            action,
            origin,
            list_id,
            line,
        });
    }
    text.parse::<IpNet>().ok().map(|network| NetworkFilterRule {
        network,
        action,
        origin,
        list_id,
        line,
    })
}

fn adblock_domain_pattern(text: &str) -> Option<(&str, FilterRuleAction)> {
    let (action, rest) = if let Some(rest) = text.strip_prefix("@@||") {
        (FilterRuleAction::Allow, rest)
    } else {
        let rest = text.strip_prefix("||")?;
        (FilterRuleAction::Block, rest)
    };
    let end = rest.find('^')?;
    let domain = &rest[..end];
    let after = &rest[end + 1..];
    // Domain-only rules may carry cosmetic/network modifiers after '$'. Path,
    // regex and element-hiding rules are deliberately not guessed.
    if !(after.is_empty() || after.starts_with('$')) || domain.contains('/') {
        return None;
    }
    Some((domain, action))
}

pub fn parse_filter_list(input: &str, list_id: u32, origin: FilterRuleOrigin) -> ParsedFilterList {
    let mut out = ParsedFilterList::default();
    for (index, original_line) in input.lines().enumerate() {
        let line_no = index as u32 + 1;
        let line = original_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            out.comment_lines += 1;
            continue;
        }

        let mut action = FilterRuleAction::Block;
        let mut domain_text = line;
        let kind = DomainPatternKind::DomainSuffix;
        let mut parsed_rule = false;

        if let Some((domain, adblock_action)) = adblock_domain_pattern(line) {
            action = adblock_action;
            domain_text = domain;
            if let Some(name) = normalize_domain(domain_text).filter(|n| valid_list_domain(n)) {
                out.domain_rules.push(DomainFilterRule {
                    name,
                    kind,
                    action,
                    origin,
                    list_id,
                    line: line_no,
                });
                parsed_rule = true;
            }
        } else if let Some(hosts) = parse_hosts_line(line, list_id, line_no, origin) {
            out.domain_rules.extend(hosts.domain_rules);
            out.unsupported_lines += hosts.unsupported_lines;
            continue;
        } else if let Some(network) = parse_network(line, action, origin, list_id, line_no) {
            out.network_rules.push(network);
            continue;
        } else {
            if let Some(stripped) = line.strip_prefix("*.") {
                domain_text = stripped;
            }
            if !domain_text.contains(char::is_whitespace)
                && !domain_text.contains('/')
                && !domain_text.contains('*')
                && let Some(name) = normalize_domain(domain_text).filter(|n| valid_list_domain(n))
            {
                out.domain_rules.push(DomainFilterRule {
                    name,
                    kind,
                    action,
                    origin,
                    list_id,
                    line: line_no,
                });
                parsed_rule = true;
            }
        }
        if !parsed_rule {
            out.unsupported_lines += 1;
        }
    }
    out
}

fn reversed_domain_key(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len());
    let mut end = name.len();
    loop {
        let start = name[..end].rfind('.').map(|i| i + 1).unwrap_or(0);
        if !out.is_empty() {
            out.push(b'.');
        }
        out.extend_from_slice(&name.as_bytes()[start..end]);
        if start == 0 {
            break;
        }
        end = start - 1;
    }
    (!out.is_empty()).then_some(out)
}

/// Reverse labels in a normalized query into a fixed buffer. The lookup path
/// therefore performs no heap allocation; FST keys are stored in the same
/// label order (`www.example.com` is `com.example.www`).
fn reverse_name_into<'a>(name: &str, buf: &'a mut [u8; 254]) -> Option<&'a [u8]> {
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut pos = 0usize;
    let mut end = name.len();
    loop {
        let start = name[..end].rfind('.').map(|i| i + 1).unwrap_or(0);
        if pos != 0 {
            buf[pos] = b'.';
            pos += 1;
        }
        let len = end - start;
        if pos + len > buf.len() {
            return None;
        }
        buf[pos..pos + len].copy_from_slice(&name.as_bytes()[start..end]);
        pos += len;
        if start == 0 {
            break;
        }
        end = start - 1;
    }
    Some(&buf[..pos])
}

type PackedRuleEntries = Vec<(Vec<u8>, u64)>;

fn entries_contain_key(entries: &[(Vec<u8>, u64)], key: &[u8]) -> bool {
    entries
        .binary_search_by(|(candidate, _)| candidate.as_slice().cmp(key))
        .is_ok()
}

fn has_suffix_ancestor(key: &[u8], suffixes: &[(Vec<u8>, u64)], full: bool) -> bool {
    for (index, byte) in key.iter().enumerate() {
        if *byte == b'.' && entries_contain_key(suffixes, &key[..index]) {
            return true;
        }
    }
    full && entries_contain_key(suffixes, key)
}

fn sort_dedupe_entries(mut entries: PackedRuleEntries) -> PackedRuleEntries {
    // Packed metadata sorts in (list_id, line) order, so the first row for a
    // duplicate canonical key is the deterministic best source metadata.
    entries.sort_unstable_by(|(key_a, meta_a), (key_b, meta_b)| {
        key_a.cmp(key_b).then_with(|| meta_a.cmp(meta_b))
    });
    entries.dedup_by(|next, previous| next.0 == previous.0);
    entries
}

fn push_pending(entries: &mut PackedRuleEntries, key: Vec<u8>, rule: &DomainFilterRule) {
    entries.push((key, packed_rule_meta(rule.list_id, rule.line)));
}

fn compact_suffix_entries(entries: PackedRuleEntries) -> PackedRuleEntries {
    let mut compact = PackedRuleEntries::new();
    for (key, meta) in entries {
        // Keys are lexicographically sorted and reversed-label ancestors are
        // bytewise prefixes of descendants. Checking only accepted ancestors is
        // sufficient: a redundant immediate ancestor is itself covered by an
        // accepted higher ancestor that also covers this descendant.
        if !has_suffix_ancestor(&key, &compact, false) {
            compact.push((key, meta));
        }
    }
    compact
}

fn compact_exact_entries(
    entries: PackedRuleEntries,
    suffixes: &[(Vec<u8>, u64)],
) -> PackedRuleEntries {
    let mut compact = PackedRuleEntries::new();
    for (key, meta) in entries {
        // A suffix entry covers the exact name as well as subdomains, so a
        // same-name or child exact hosts-file entry is redundant.
        if !has_suffix_ancestor(&key, suffixes, true) {
            compact.push((key, meta));
        }
    }
    compact
}

fn finish_space_map(entries: PackedRuleEntries) -> FstMap {
    let mut builder = fst::MapBuilder::memory();
    builder
        .extend_iter(entries)
        .expect("compiled rule keys are sorted and unique");
    let bytes = builder
        .into_inner()
        .expect("in-memory FST serialization cannot fail");
    fst::Map::new(IndexBytes::Memory(bytes)).expect("freshly compiled FST must validate")
}

fn empty_fst_map() -> FstMap {
    let bytes = fst::MapBuilder::memory()
        .into_inner()
        .expect("empty in-memory FST serialization cannot fail");
    fst::Map::new(IndexBytes::Memory(bytes)).expect("empty FST must validate")
}

struct RuleSpacePlan {
    exact: PackedRuleEntries,
    suffixes: PackedRuleEntries,
    redundant_rules: usize,
    entry_count: usize,
}

impl RuleSpacePlan {
    fn build(rules: &[&DomainFilterRule]) -> Self {
        let mut exact = PackedRuleEntries::new();
        let mut suffixes = PackedRuleEntries::new();
        for rule in rules {
            let Some(key) = reversed_domain_key(&rule.name) else {
                continue;
            };
            match rule.kind {
                DomainPatternKind::ExactHost => push_pending(&mut exact, key, rule),
                DomainPatternKind::DomainSuffix => push_pending(&mut suffixes, key, rule),
            }
        }

        let exact = sort_dedupe_entries(exact);
        let suffixes = sort_dedupe_entries(suffixes);
        let source_rules = exact.len() + suffixes.len();
        let suffixes = compact_suffix_entries(suffixes);
        let exact = compact_exact_entries(exact, &suffixes);
        let redundant_rules = source_rules - exact.len() - suffixes.len();
        let entry_count = exact.len() + suffixes.len();
        Self {
            exact,
            suffixes,
            redundant_rules,
            entry_count,
        }
    }

    fn into_memory_space(self) -> RuleSpace {
        RuleSpace {
            exact: finish_space_map(self.exact),
            suffixes: finish_space_map(self.suffixes),
        }
    }
}

#[derive(Clone)]
struct RuleSpace {
    exact: FstMap,
    suffixes: FstMap,
}

impl Default for RuleSpace {
    fn default() -> Self {
        Self {
            exact: empty_fst_map(),
            suffixes: empty_fst_map(),
        }
    }
}

impl RuleSpace {
    fn lookup(&self, normalized_name: &str) -> Option<(usize, DomainPatternKind, u32, u32)> {
        let mut reversed = [0u8; 254];
        let key = reverse_name_into(normalized_name, &mut reversed)?;
        if let Some(packed) = self.exact.get(key) {
            let (list_id, line) = unpack_rule_meta(packed);
            return Some((
                normalized_name.len(),
                DomainPatternKind::ExactHost,
                list_id,
                line,
            ));
        }

        // Test reversed-label ancestors at label boundaries. For
        // com.example.www this checks com, com.example and the full name. In
        // practice TLD/single-label rules are rejected for public lists, so
        // the matching ancestor is normally near the end and still only a
        // handful of fixed-key FST lookups.
        for index in 0..=key.len() {
            if index != key.len() && key[index] != b'.' {
                continue;
            }
            if let Some(packed) = self.suffixes.get(&key[..index]) {
                let (list_id, line) = unpack_rule_meta(packed);
                // Reversing labels preserves each label's length and the dot
                // separators, so the reversed key length is exactly the suffix
                // length in the original query. This lets the compiled index
                // report the matching pattern without storing another copy of
                // every domain string beside the finite-state data.
                return Some((index, DomainPatternKind::DomainSuffix, list_id, line));
            }
        }
        None
    }
}

const MAPPED_INDEX_MAGIC: &[u8; 8] = b"SNMFST01";
const MAPPED_INDEX_SLOTS: usize = 12;
const MAPPED_INDEX_HEADER_LEN: usize = 224;

#[derive(Clone, Copy)]
struct MappedIndexHeader {
    fingerprint: u64,
    domain_rule_count: u64,
    redundant_rule_count: u64,
    segments: [(u64, u64); MAPPED_INDEX_SLOTS],
}

fn put_u64_le(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u64_le(input: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        input[offset..offset + 8]
            .try_into()
            .expect("fixed u64 field"),
    )
}

impl MappedIndexHeader {
    fn encode(&self) -> [u8; MAPPED_INDEX_HEADER_LEN] {
        let mut out = [0u8; MAPPED_INDEX_HEADER_LEN];
        out[..8].copy_from_slice(MAPPED_INDEX_MAGIC);
        put_u64_le(&mut out, 8, self.fingerprint);
        put_u64_le(&mut out, 16, self.domain_rule_count);
        put_u64_le(&mut out, 24, self.redundant_rule_count);
        for (index, (offset, len)) in self.segments.iter().enumerate() {
            put_u64_le(&mut out, 32 + index * 16, *offset);
            put_u64_le(&mut out, 40 + index * 16, *len);
        }
        out
    }

    fn decode(input: &[u8; MAPPED_INDEX_HEADER_LEN]) -> io::Result<Self> {
        if &input[..8] != MAPPED_INDEX_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "compiled domain index has an unknown format",
            ));
        }
        let mut segments = [(0u64, 0u64); MAPPED_INDEX_SLOTS];
        for (index, segment) in segments.iter_mut().enumerate() {
            *segment = (
                get_u64_le(input, 32 + index * 16),
                get_u64_le(input, 40 + index * 16),
            );
        }
        Ok(Self {
            fingerprint: get_u64_le(input, 8),
            domain_rule_count: get_u64_le(input, 16),
            redundant_rule_count: get_u64_le(input, 24),
            segments,
        })
    }
}

fn read_mapped_header(path: &Path) -> io::Result<MappedIndexHeader> {
    let mut file = File::open(path)?;
    let mut header = [0u8; MAPPED_INDEX_HEADER_LEN];
    file.read_exact(&mut header).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot read compiled domain index header {}: {error}",
                path.display()
            ),
        )
    })?;
    MappedIndexHeader::decode(&header)
}

struct CountingIndexWriter {
    inner: std::io::BufWriter<File>,
    position: u64,
}

impl CountingIndexWriter {
    fn new(file: File, position: u64) -> Self {
        Self {
            inner: std::io::BufWriter::new(file),
            position,
        }
    }

    fn position(&self) -> u64 {
        self.position
    }

    fn into_file(mut self) -> io::Result<File> {
        self.inner.flush()?;
        self.inner
            .into_inner()
            .map_err(|error| io::Error::other(error.error().to_string()))
    }
}

impl Write for CountingIndexWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.position = self.position.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn invalid_index_file(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn fst_write_error(error: fst::Error) -> io::Error {
    io::Error::other(format!("cannot serialize compiled domain FST: {error}"))
}

fn fst_read_error(error: fst::Error) -> io::Error {
    invalid_index_file(format!("compiled domain FST validation failed: {error}"))
}

fn write_fst_segment(
    writer: CountingIndexWriter,
    entries: PackedRuleEntries,
) -> io::Result<(CountingIndexWriter, u64, u64)> {
    let start = writer.position();
    let mut builder = fst::MapBuilder::new(writer).map_err(fst_write_error)?;
    builder.extend_iter(entries).map_err(fst_write_error)?;
    let writer = builder.into_inner().map_err(fst_write_error)?;
    let end = writer.position();
    Ok((writer, start, end - start))
}

fn write_mapped_index_file(
    plans: CompiledRulePlans,
    temp_path: &Path,
    fingerprint: u64,
) -> io::Result<()> {
    let (domain_rule_count, redundant_rule_count) = plans.counts();
    let CompiledRulePlans {
        safety_allow,
        personal_allow,
        personal_block,
        threat_blocks,
        subscription_exceptions,
        subscription_blocks,
    } = plans;
    let ordered = [
        safety_allow,
        personal_allow,
        personal_block,
        threat_blocks,
        subscription_exceptions,
        subscription_blocks,
    ];

    let write_result = (|| -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(temp_path)?;
        file.write_all(&[0u8; MAPPED_INDEX_HEADER_LEN])?;
        let mut writer = CountingIndexWriter::new(file, MAPPED_INDEX_HEADER_LEN as u64);
        let mut segments = [(0u64, 0u64); MAPPED_INDEX_SLOTS];
        for (space_index, plan) in ordered.into_iter().enumerate() {
            let RuleSpacePlan {
                exact, suffixes, ..
            } = plan;
            let (next_writer, exact_offset, exact_len) = write_fst_segment(writer, exact)?;
            writer = next_writer;
            segments[space_index * 2] = (exact_offset, exact_len);
            let (next_writer, suffix_offset, suffix_len) = write_fst_segment(writer, suffixes)?;
            writer = next_writer;
            segments[space_index * 2 + 1] = (suffix_offset, suffix_len);
        }
        let mut file = writer.into_file()?;
        let header = MappedIndexHeader {
            fingerprint,
            domain_rule_count: domain_rule_count as u64,
            redundant_rule_count: redundant_rule_count as u64,
            segments,
        };
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header.encode())?;
        file.sync_data()?;
        drop(file);
        // Validate the exact bytes before publishing them with rename. Opening
        // checks the format header and every embedded FST checksum without
        // scanning the whole list.
        let _validated = open_mapped_index_file(temp_path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(temp_path);
    }
    write_result
}

fn map_validated_regions(path: &Path) -> io::Result<(CompiledDomainIndex, MappedIndexHeader)> {
    let header = read_mapped_header(path)?;
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len() as usize;
    if file_len < MAPPED_INDEX_HEADER_LEN {
        return Err(invalid_index_file("compiled domain index is truncated"));
    }
    let mut expected_start = MAPPED_INDEX_HEADER_LEN as u64;
    for (offset, len) in header.segments {
        if len == 0
            || offset < MAPPED_INDEX_HEADER_LEN as u64
            || offset != expected_start
            || offset.saturating_add(len) > file_len as u64
        {
            return Err(invalid_index_file(
                "compiled domain index segment table is corrupt",
            ));
        }
        expected_start = expected_start.saturating_add(len);
    }
    // Keep the file positioned before mmap creation explicit on all platforms.
    file.seek(SeekFrom::Start(0))?;
    // Safety: compiled index files are immutable after atomic publication and
    // live in the daemon-owned state directory. They are never written through
    // another handle while mapped; corrupt or stale files are rejected before use.
    let mmap = unsafe { memmap2::Mmap::map(&file)? };
    let mmap = Arc::new(mmap);
    let mut maps = Vec::with_capacity(MAPPED_INDEX_SLOTS);
    for (offset, len) in header.segments {
        let region = MappedRegion {
            map: Arc::clone(&mmap),
            offset: offset as usize,
            len: len as usize,
        };
        maps.push(fst::Map::new(IndexBytes::Mapped(region)).map_err(fst_read_error)?);
    }
    let mut maps = maps.into_iter();
    let mut next_space = |kind: &str| -> io::Result<RuleSpace> {
        let exact = maps
            .next()
            .ok_or_else(|| invalid_index_file(format!("missing exact {kind} segment")))?;
        let suffixes = maps
            .next()
            .ok_or_else(|| invalid_index_file(format!("missing suffix {kind} segment")))?;
        Ok(RuleSpace { exact, suffixes })
    };
    let index = CompiledDomainIndex {
        safety_allow: next_space("safety allow")?,
        personal_allow: next_space("personal allow")?,
        personal_block: next_space("personal block")?,
        threat_blocks: next_space("threat block")?,
        subscription_exceptions: next_space("subscription exception")?,
        subscription_blocks: next_space("subscription block")?,
        domain_rule_count: usize::try_from(header.domain_rule_count).map_err(|_| {
            invalid_index_file("compiled domain index rule count does not fit this platform")
        })?,
        redundant_rule_count: usize::try_from(header.redundant_rule_count).map_err(|_| {
            invalid_index_file("compiled domain index redundancy count does not fit this platform")
        })?,
    };
    Ok((index, header))
}

fn open_mapped_index_file(path: &Path) -> io::Result<CompiledDomainIndex> {
    map_validated_regions(path).map(|(index, _)| index)
}

fn unique_mapped_index_paths(directory: &Path) -> (PathBuf, PathBuf) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let final_path = directory.join(format!(
        "adblock-domain-index-{}-{nanos}.snmfst",
        std::process::id()
    ));
    let temp_path = directory.join(format!(
        ".adblock-domain-index-{}-{nanos}.snmfst.tmp",
        std::process::id()
    ));
    (final_path, temp_path)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainMatch {
    pub pattern: String,
    pub kind: DomainPatternKind,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainDecision {
    Allow(DomainMatch),
    Block(DomainMatch),
    Forward,
}

impl DomainDecision {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block(_))
    }
}

/// Allocation-free compiled-match metadata. The pattern is not stored in this
/// value because it is always a label-boundary suffix of the already-normalized
/// query; reconstructing a view is a slice operation rather than a heap copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainMatchMeta {
    pub suffix_len: usize,
    pub kind: DomainPatternKind,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

impl DomainMatchMeta {
    pub fn pattern<'a>(&self, normalized_name: &'a str) -> &'a str {
        let start = normalized_name.len().saturating_sub(self.suffix_len);
        &normalized_name[start..]
    }

    pub fn to_domain_match(&self, normalized_name: &str) -> DomainMatch {
        DomainMatch {
            pattern: self.pattern(normalized_name).to_string(),
            kind: self.kind,
            action: self.action,
            origin: self.origin,
            list_id: self.list_id,
            line: self.line,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainVerdict {
    Allow(DomainMatchMeta),
    Block(DomainMatchMeta),
    Forward,
}

impl DomainVerdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block(_))
    }

    pub fn into_decision(self, normalized_name: &str) -> DomainDecision {
        match self {
            Self::Allow(meta) => DomainDecision::Allow(meta.to_domain_match(normalized_name)),
            Self::Block(meta) => DomainDecision::Block(meta.to_domain_match(normalized_name)),
            Self::Forward => DomainDecision::Forward,
        }
    }
}

#[derive(Default)]
pub struct CompiledDomainIndex {
    safety_allow: RuleSpace,
    personal_allow: RuleSpace,
    personal_block: RuleSpace,
    threat_blocks: RuleSpace,
    subscription_exceptions: RuleSpace,
    subscription_blocks: RuleSpace,
    pub domain_rule_count: usize,
    pub redundant_rule_count: usize,
}

struct PartitionedRules<'a> {
    safety_allow: Vec<&'a DomainFilterRule>,
    personal_allow: Vec<&'a DomainFilterRule>,
    personal_block: Vec<&'a DomainFilterRule>,
    threat_blocks: Vec<&'a DomainFilterRule>,
    subscription_exceptions: Vec<&'a DomainFilterRule>,
    subscription_blocks: Vec<&'a DomainFilterRule>,
}

fn partition_rules(rules: &[DomainFilterRule]) -> PartitionedRules<'_> {
    let mut out = PartitionedRules {
        safety_allow: Vec::new(),
        personal_allow: Vec::new(),
        personal_block: Vec::new(),
        threat_blocks: Vec::new(),
        subscription_exceptions: Vec::new(),
        subscription_blocks: Vec::new(),
    };
    for rule in rules {
        let space = match (rule.origin, rule.action) {
            (FilterRuleOrigin::Safety, FilterRuleAction::Allow) => &mut out.safety_allow,
            (FilterRuleOrigin::Personal, FilterRuleAction::Allow) => &mut out.personal_allow,
            (FilterRuleOrigin::Personal, FilterRuleAction::Block) => &mut out.personal_block,
            (FilterRuleOrigin::Subscription, FilterRuleAction::Allow) => {
                &mut out.subscription_exceptions
            }
            (FilterRuleOrigin::Subscription, FilterRuleAction::Block) => {
                &mut out.subscription_blocks
            }
            // Threat-intelligence rules are compiled into their own runtime
            // index, so their precedence relative to adblock rules is applied
            // by FilterRuntime rather than by these subscription spaces.
            (FilterRuleOrigin::ThreatIntel, FilterRuleAction::Block) => &mut out.threat_blocks,
            (FilterRuleOrigin::ThreatIntel, FilterRuleAction::Allow) => {
                &mut out.subscription_exceptions
            }
            // DNS-bypass DoH rules live in their own dedicated runtime index;
            // the resolver rewrites the reported origin back to DnsBypass.
            (FilterRuleOrigin::DnsBypass, FilterRuleAction::Block) => &mut out.threat_blocks,
            (FilterRuleOrigin::DnsBypass, FilterRuleAction::Allow) => {
                &mut out.subscription_exceptions
            }
            // A malformed safety block must not be capable of blocking the
            // resolver itself; keep it in the lowest-precedence space.
            (FilterRuleOrigin::Safety, FilterRuleAction::Block) => &mut out.subscription_blocks,
        };
        space.push(rule);
    }
    out
}

struct CompiledRulePlans {
    safety_allow: RuleSpacePlan,
    personal_allow: RuleSpacePlan,
    personal_block: RuleSpacePlan,
    threat_blocks: RuleSpacePlan,
    subscription_exceptions: RuleSpacePlan,
    subscription_blocks: RuleSpacePlan,
}

impl CompiledRulePlans {
    fn compile(rules: &[DomainFilterRule]) -> Self {
        let partitioned = partition_rules(rules);
        Self {
            safety_allow: RuleSpacePlan::build(&partitioned.safety_allow),
            personal_allow: RuleSpacePlan::build(&partitioned.personal_allow),
            personal_block: RuleSpacePlan::build(&partitioned.personal_block),
            threat_blocks: RuleSpacePlan::build(&partitioned.threat_blocks),
            subscription_exceptions: RuleSpacePlan::build(&partitioned.subscription_exceptions),
            subscription_blocks: RuleSpacePlan::build(&partitioned.subscription_blocks),
        }
    }

    fn counts(&self) -> (usize, usize) {
        let domain_rule_count = self.safety_allow.entry_count
            + self.personal_allow.entry_count
            + self.personal_block.entry_count
            + self.threat_blocks.entry_count
            + self.subscription_exceptions.entry_count
            + self.subscription_blocks.entry_count;
        let redundant_rule_count = self.safety_allow.redundant_rules
            + self.personal_allow.redundant_rules
            + self.personal_block.redundant_rules
            + self.threat_blocks.redundant_rules
            + self.subscription_exceptions.redundant_rules
            + self.subscription_blocks.redundant_rules;
        (domain_rule_count, redundant_rule_count)
    }

    fn into_memory_index(self) -> CompiledDomainIndex {
        let (domain_rule_count, redundant_rule_count) = self.counts();
        CompiledDomainIndex {
            safety_allow: self.safety_allow.into_memory_space(),
            personal_allow: self.personal_allow.into_memory_space(),
            personal_block: self.personal_block.into_memory_space(),
            threat_blocks: self.threat_blocks.into_memory_space(),
            subscription_exceptions: self.subscription_exceptions.into_memory_space(),
            subscription_blocks: self.subscription_blocks.into_memory_space(),
            domain_rule_count,
            redundant_rule_count,
        }
    }
}

fn domain_match_meta(
    suffix_len: usize,
    kind: DomainPatternKind,
    action: FilterRuleAction,
    origin: FilterRuleOrigin,
    list_id: u32,
    line: u32,
) -> DomainMatchMeta {
    DomainMatchMeta {
        suffix_len,
        kind,
        action,
        origin,
        list_id,
        line,
    }
}

impl CompiledDomainIndex {
    pub fn compile(rules: &[DomainFilterRule]) -> Self {
        CompiledRulePlans::compile(rules).into_memory_index()
    }

    /// Compile a large index into a newly created immutable file in
    /// `directory`, validate it, atomically publish the generation with a
    /// rename, and return the opened memory-mapped index plus its artifact
    /// path. Callers own artifact retention/cleanup because a previous mapped
    /// generation may need to survive until the next successful swap.
    pub fn compile_mapped_with_fingerprint(
        rules: &[DomainFilterRule],
        directory: &Path,
        fingerprint: u64,
    ) -> io::Result<(Self, PathBuf)> {
        std::fs::create_dir_all(directory)?;
        let plans = CompiledRulePlans::compile(rules);
        let (final_path, temp_path) = unique_mapped_index_paths(directory);
        write_mapped_index_file(plans, &temp_path, fingerprint)?;
        if let Err(error) = std::fs::rename(&temp_path, &final_path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(error);
        }
        let index = open_mapped_index_file(&final_path).inspect_err(|_| {
            let _ = std::fs::remove_file(&final_path);
        })?;
        Ok((index, final_path))
    }

    pub fn compile_mapped(
        rules: &[DomainFilterRule],
        directory: &Path,
    ) -> io::Result<(Self, PathBuf)> {
        Self::compile_mapped_with_fingerprint(rules, directory, 0)
    }

    /// Fingerprint recorded in a compiled artifact header. This is an opaque
    /// input-version token supplied by the caller, not a security primitive.
    pub fn mapped_index_fingerprint(path: &Path) -> io::Result<u64> {
        read_mapped_header(path).map(|header| header.fingerprint)
    }

    /// Open and validate a previously published compiled artifact.
    pub fn open_mapped(path: &Path) -> io::Result<Self> {
        open_mapped_index_file(path)
    }

    /// Open a compiled artifact only when its caller-supplied input-version
    /// fingerprint matches exactly; otherwise treat it as a cache miss.
    pub fn open_mapped_with_fingerprint(path: &Path, fingerprint: u64) -> io::Result<Option<Self>> {
        if Self::mapped_index_fingerprint(path)? != fingerprint {
            return Ok(None);
        }
        Self::open_mapped(path).map(Some)
    }

    /// Decide a DNS name without heap allocation. Input must already be
    /// lower-case ASCII/punycode; callers use `normalize_query_name` for
    /// untrusted input. The returned metadata borrows nothing and can be
    /// converted into an owned explanatory decision only when a caller needs
    /// display text.
    pub fn verdict_normalized(&self, normalized_name: &str) -> DomainVerdict {
        if let Some((suffix_len, kind, list_id, line)) = self.safety_allow.lookup(normalized_name) {
            return DomainVerdict::Allow(domain_match_meta(
                suffix_len,
                kind,
                FilterRuleAction::Allow,
                FilterRuleOrigin::Safety,
                list_id,
                line,
            ));
        }
        if let Some((suffix_len, kind, list_id, line)) = self.personal_allow.lookup(normalized_name)
        {
            return DomainVerdict::Allow(domain_match_meta(
                suffix_len,
                kind,
                FilterRuleAction::Allow,
                FilterRuleOrigin::Personal,
                list_id,
                line,
            ));
        }
        if let Some((suffix_len, kind, list_id, line)) = self.personal_block.lookup(normalized_name)
        {
            return DomainVerdict::Block(domain_match_meta(
                suffix_len,
                kind,
                FilterRuleAction::Block,
                FilterRuleOrigin::Personal,
                list_id,
                line,
            ));
        }
        if let Some((suffix_len, kind, list_id, line)) = self.threat_blocks.lookup(normalized_name)
        {
            return DomainVerdict::Block(domain_match_meta(
                suffix_len,
                kind,
                FilterRuleAction::Block,
                FilterRuleOrigin::ThreatIntel,
                list_id,
                line,
            ));
        }
        if let Some((suffix_len, kind, list_id, line)) =
            self.subscription_exceptions.lookup(normalized_name)
        {
            return DomainVerdict::Allow(domain_match_meta(
                suffix_len,
                kind,
                FilterRuleAction::Allow,
                FilterRuleOrigin::Subscription,
                list_id,
                line,
            ));
        }
        if let Some((suffix_len, kind, list_id, line)) =
            self.subscription_blocks.lookup(normalized_name)
        {
            return DomainVerdict::Block(domain_match_meta(
                suffix_len,
                kind,
                FilterRuleAction::Block,
                FilterRuleOrigin::Subscription,
                list_id,
                line,
            ));
        }
        DomainVerdict::Forward
    }

    /// Owned explanatory decision for tests, domain tooling and low-rate
    /// diagnostics. DNS hot paths use [`Self::verdict_normalized`] so hit
    /// classification itself performs no string allocation.
    pub fn decide_normalized(&self, normalized_name: &str) -> DomainDecision {
        self.verdict_normalized(normalized_name)
            .into_decision(normalized_name)
    }

    pub fn decide(&self, untrusted_name: &str) -> Option<DomainDecision> {
        normalize_query_name(untrusted_name)
            .as_deref()
            .map(|name| self.decide_normalized(name))
    }
}

pub fn normalize_query_name(raw: &str) -> Option<String> {
    normalize_domain(raw)
}

/// Sorted, non-overlapping IP intervals compiled once per list update. The
/// firewall backends can use the same normalized input for kernel interval
/// sets, while tests and diagnostics can perform cheap binary-search checks
/// without walking the original CIDR list.
#[derive(Clone, Debug, Default)]
pub struct CompiledNetworkIndex {
    v4_blocked: Vec<(u32, u32)>,
    v6_blocked: Vec<(u128, u128)>,
    pub source_rule_count: usize,
}

fn merge_v4(mut intervals: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    intervals.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = out.last_mut()
            && start <= last_end.saturating_add(1)
        {
            *last_end = (*last_end).max(end);
            continue;
        }
        out.push((start, end));
    }
    out
}

fn merge_v6(mut intervals: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    intervals.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = out.last_mut()
            && start <= last_end.saturating_add(1)
        {
            *last_end = (*last_end).max(end);
            continue;
        }
        out.push((start, end));
    }
    out
}

fn contains_v4(intervals: &[(u32, u32)], value: u32) -> bool {
    let index = intervals.partition_point(|(_, end)| *end < value);
    intervals
        .get(index)
        .is_some_and(|(start, _)| value >= *start)
}

fn contains_v6(intervals: &[(u128, u128)], value: u128) -> bool {
    let index = intervals.partition_point(|(_, end)| *end < value);
    intervals
        .get(index)
        .is_some_and(|(start, _)| value >= *start)
}

impl CompiledNetworkIndex {
    pub fn compile(rules: &[NetworkFilterRule]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut source_rule_count = 0usize;
        for rule in rules {
            if rule.action != FilterRuleAction::Block {
                continue;
            }
            source_rule_count += 1;
            match rule.network.network() {
                IpAddr::V4(addr) => {
                    let prefix = rule.network.prefix_len().min(32);
                    let host_bits = 32u32 - u32::from(prefix);
                    let start = u32::from(addr);
                    let size = if host_bits == 32 {
                        u64::from(u32::MAX) + 1
                    } else {
                        1u64 << host_bits
                    };
                    let end = start as u64 + size - 1;
                    v4.push((start, end.min(u64::from(u32::MAX)) as u32));
                }
                IpAddr::V6(addr) => {
                    let prefix = rule.network.prefix_len().min(128);
                    let host_bits = 128u32.saturating_sub(u32::from(prefix));
                    let start = u128::from(addr);
                    if prefix == 0 {
                        v6.push((0, u128::MAX));
                    } else {
                        let size = 1u128 << host_bits;
                        v6.push((start, start.saturating_add(size - 1)));
                    }
                }
            }
        }
        Self {
            v4_blocked: merge_v4(v4),
            v6_blocked: merge_v6(v6),
            source_rule_count,
        }
    }

    pub fn contains_blocked(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => contains_v4(&self.v4_blocked, u32::from(addr)),
            IpAddr::V6(addr) => contains_v6(&self.v6_blocked, u128::from(addr)),
        }
    }

    pub fn interval_count(&self) -> usize {
        self.v4_blocked.len() + self.v6_blocked.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config as ProptestConfig, TestRng, TestRunner};

    fn compile(lines: &str) -> CompiledDomainIndex {
        let parsed = parse_filter_list(lines, 7, FilterRuleOrigin::Subscription);
        CompiledDomainIndex::compile(&parsed.domain_rules)
    }

    #[test]
    fn plain_and_adblock_domain_rules_match_subdomains() {
        let index = compile("example.com\n||tracking.test^\n*.wild.test\n");
        assert!(index.decide("example.com").unwrap().is_blocked());
        assert!(index.decide("www.example.com").unwrap().is_blocked());
        assert!(index.decide("a.tracking.test").unwrap().is_blocked());
        assert!(index.decide("x.y.wild.test").unwrap().is_blocked());
        assert!(!index.decide("notexample.com").unwrap().is_blocked());
    }

    #[test]
    fn hosts_file_entries_are_exact_only() {
        let parsed = parse_filter_list(
            "0.0.0.0 exact.test\n127.0.0.1 exact2.test\n",
            1,
            FilterRuleOrigin::Subscription,
        );
        assert_eq!(parsed.domain_rules.len(), 2);
        let index = CompiledDomainIndex::compile(&parsed.domain_rules);
        assert!(index.decide("exact.test").unwrap().is_blocked());
        assert!(!index.decide("www.exact.test").unwrap().is_blocked());
    }

    #[test]
    fn precedence_is_safety_personal_allow_personal_block_exception_then_lists() {
        let parsed = parse_filter_list(
            "bad.test\n@@||exception.test^\n",
            9,
            FilterRuleOrigin::Subscription,
        );
        let mut rules = parsed.domain_rules;
        rules.push(DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Personal,
            list_id: 1,
            line: 1,
        });
        rules.push(DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Personal,
            list_id: 2,
            line: 1,
        });
        rules.push(DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Safety,
            list_id: 0,
            line: 1,
        });
        let index = CompiledDomainIndex::compile(&rules);
        assert!(matches!(
            index.decide("bad.test").unwrap(),
            DomainDecision::Allow(DomainMatch {
                origin: FilterRuleOrigin::Safety,
                ..
            })
        ));
        assert!(matches!(
            index.decide("sub.exception.test").unwrap(),
            DomainDecision::Allow(_)
        ));
    }

    #[test]
    fn underscore_names_and_network_entries_are_accepted() {
        let parsed = parse_filter_list(
            "under_score.test\n192.0.2.10\n2001:db8::/32\n/regex/unsupported\n",
            1,
            FilterRuleOrigin::Subscription,
        );
        assert_eq!(parsed.domain_rules.len(), 1);
        assert_eq!(parsed.network_rules.len(), 2);
        assert_eq!(parsed.unsupported_lines, 1);
    }

    #[test]
    fn redundant_child_exact_entries_are_dropped() {
        let rules = vec![
            DomainFilterRule {
                name: "test".into(),
                kind: DomainPatternKind::DomainSuffix,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::Subscription,
                list_id: 1,
                line: 1,
            },
            DomainFilterRule {
                name: "exact.test".into(),
                kind: DomainPatternKind::ExactHost,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::Subscription,
                list_id: 2,
                line: 2,
            },
        ];
        let index = CompiledDomainIndex::compile(&rules);
        let DomainDecision::Block(m) = index.decide("exact.test").unwrap() else {
            panic!("expected block");
        };
        assert_eq!(m.kind, DomainPatternKind::DomainSuffix);
        assert_eq!(m.list_id, 1);
        assert_eq!(index.redundant_rule_count, 1);
    }

    #[test]
    fn unicode_bom_crlf_and_single_label_list_entries_are_normalized() {
        let parsed = parse_filter_list(
            "\u{feff}b\u{e4}d.example\r\nlocalhost\r\n||xn--bcher-kva.example^\r\n",
            1,
            FilterRuleOrigin::Subscription,
        );
        assert_eq!(parsed.domain_rules.len(), 2);
        assert_eq!(parsed.unsupported_lines, 1);
        let index = CompiledDomainIndex::compile(&parsed.domain_rules);
        assert!(
            index
                .decide("www.xn--bcher-kva.example")
                .unwrap()
                .is_blocked()
        );
        assert!(index.decide("b\u{e4}d.example").unwrap().is_blocked());
    }

    #[test]
    fn network_ranges_are_merged_and_binary_searchable() {
        let parsed = parse_filter_list(
            "192.0.2.0/25\n192.0.2.128/25\n198.51.100.10\n2001:db8::/126\n",
            1,
            FilterRuleOrigin::Subscription,
        );
        let index = CompiledNetworkIndex::compile(&parsed.network_rules);
        assert_eq!(index.source_rule_count, 4);
        assert!(index.contains_blocked("192.0.2.10".parse().unwrap()));
        assert!(index.contains_blocked("192.0.2.200".parse().unwrap()));
        assert!(index.contains_blocked("2001:db8::3".parse().unwrap()));
        assert!(!index.contains_blocked("192.0.3.1".parse().unwrap()));
        assert!(!index.contains_blocked("2001:db8::4".parse().unwrap()));
        assert_eq!(index.interval_count(), 3);
    }

    #[test]
    fn mapped_compiled_index_roundtrips_and_matches_memory_decisions() {
        let parsed = parse_filter_list(
            "example.com\n||tracking.test^\n*.wild.test\n0.0.0.0 exact-only.test\n@@||allow.example.com^\nunder_score.test\n",
            7,
            FilterRuleOrigin::Subscription,
        );
        let memory = CompiledDomainIndex::compile(&parsed.domain_rules);
        let directory = std::env::temp_dir().join(format!(
            "snm-mapped-index-test-{}-{}",
            std::process::id(),
            now_unix_ms_for_test()
        ));
        let (mapped, artifact) = CompiledDomainIndex::compile_mapped_with_fingerprint(
            &parsed.domain_rules,
            &directory,
            0x5a5a,
        )
        .expect("mapped compile");
        assert!(artifact.exists());
        assert_eq!(
            CompiledDomainIndex::mapped_index_fingerprint(&artifact).unwrap(),
            0x5a5a
        );
        assert_eq!(mapped.domain_rule_count, memory.domain_rule_count);
        assert_eq!(mapped.redundant_rule_count, memory.redundant_rule_count);
        for name in [
            "example.com",
            "www.example.com",
            "deep.tracking.test",
            "wild.test",
            "x.y.wild.test",
            "exact-only.test",
            "www.exact-only.test",
            "sub.allow.example.com",
            "under_score.test",
            "unrelated.test",
        ] {
            assert_eq!(
                mapped.decide(name),
                memory.decide(name),
                "mapped/memory mismatch for {name}"
            );
        }
        let reopened = CompiledDomainIndex::open_mapped_with_fingerprint(&artifact, 0x5a5a)
            .expect("fingerprinted open")
            .expect("matching fingerprint");
        assert_eq!(
            reopened.decide("www.example.com"),
            memory.decide("www.example.com")
        );
        assert!(
            CompiledDomainIndex::open_mapped_with_fingerprint(&artifact, 0x5a5b)
                .expect("mismatched fingerprint open")
                .is_none()
        );
        let _ = std::fs::remove_file(&artifact);
        let _ = std::fs::remove_dir(&directory);
    }

    fn now_unix_ms_for_test() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    fn reference_suffix_match(name: &str, suffix: &str) -> bool {
        name == suffix
            || (name.len() > suffix.len()
                && name.ends_with(suffix)
                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
    }

    fn base36_test_label(mut value: u64, width: usize) -> String {
        const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let mut out = vec![b'0'; width];
        for index in (0..width).rev() {
            out[index] = DIGITS[(value % 36) as usize];
            value /= 36;
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn reference_cross_check_for_one_million_generated_names() {
        let parsed = parse_filter_list(
            "example.com\n||tracking.test^\n*.wild.test\n0.0.0.0 exact-only.test\nunder_score.test\n",
            3,
            FilterRuleOrigin::Subscription,
        );
        let index = CompiledDomainIndex::compile(&parsed.domain_rules);
        let suffixes = [
            "example.com",
            "tracking.test",
            "wild.test",
            "under_score.test",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut expected_hits = 0usize;
        let mut expected_misses = 0usize;
        for case in 0..1_000_000u32 {
            // SplitMix-style deterministic pseudo-randomness keeps the million-name
            // corpus reproducible without adding a random-seed dependency or test
            // input file.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut random = state;
            random = (random ^ (random >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            random = (random ^ (random >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            random ^= random >> 31;
            let label = base36_test_label(random, 8);
            let name = match random % 10 {
                0 => format!("{label}.example.com"),
                1 => format!("deep.{label}.tracking.test"),
                2 => format!("x.{label}.wild.test"),
                3 if case.is_multiple_of(97) => "exact-only.test".to_string(),
                4 => format!("{label}.under_score.test"),
                5 => format!("www.{label}.invalid"),
                6 => format!("{label}.notexample.com"),
                7 => format!("{label}.example.com.evil.test"),
                8 => format!("bad{label}example.com"),
                _ => format!("{label}.other.test"),
            };
            let expected = suffixes
                .iter()
                .any(|suffix| reference_suffix_match(&name, suffix))
                || name == "exact-only.test";
            if expected {
                expected_hits += 1;
            } else {
                expected_misses += 1;
            }
            assert_eq!(
                index.verdict_normalized(&name).is_blocked(),
                expected,
                "reference mismatch for {name}"
            );
        }
        assert!(expected_hits > 300_000);
        assert!(expected_misses > 300_000);
    }

    fn deterministic_proptest_runner(cases: u32) -> TestRunner {
        // Keep the corpus deterministic and bounded inside the project's
        // serialized 4 GiB verification environment.
        let config = ProptestConfig {
            cases,
            max_shrink_iters: 0,
            failure_persistence: None,
            ..ProptestConfig::default()
        };
        let algorithm = config.rng_algorithm;
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(algorithm))
    }

    #[test]
    fn parser_fuzz_generated_text_never_panics_and_keeps_counts_bounded() {
        let mut runner = deterministic_proptest_runner(256);
        let strategy = proptest::collection::vec(proptest::char::any(), 0..1024);
        runner
            .run(&strategy, |chars| {
                let input = chars.into_iter().collect::<String>();
                let parsed = parse_filter_list(&input, 77, FilterRuleOrigin::Subscription);
                // A hosts-file row can account one unsupported token per host, while
                // ordinary rows account at most one unsupported line. These loose
                // bounds catch count corruption without encoding arbitrary input
                // classification twice.
                let token_bound = input.split_whitespace().count() + input.lines().count() + 1;
                prop_assert!(parsed.unsupported_lines as usize <= token_bound);
                prop_assert!(parsed.domain_rules.len() <= token_bound);
                prop_assert!(parsed.network_rules.len() <= input.lines().count() + 1);
                for rule in &parsed.domain_rules {
                    prop_assert!(valid_list_domain(&rule.name));
                    prop_assert!(
                        normalize_domain(&rule.name).as_deref() == Some(rule.name.as_str())
                    );
                    prop_assert!(rule.line > 0);
                    prop_assert_eq!(rule.list_id, 77);
                }
                for rule in &parsed.network_rules {
                    prop_assert!(rule.line > 0);
                    prop_assert_eq!(rule.list_id, 77);
                }
                Ok(())
            })
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    fn resident_memory_kb() -> Option<u64> {
        std::fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "release-build performance acceptance check"]
    fn compiled_index_release_performance_300k_domains() {
        let mut input = String::new();
        for i in 0..300_000u32 {
            input.push_str(&format!("d{i}.example{i}.com\n"));
        }
        let parse_start = std::time::Instant::now();
        let parsed = parse_filter_list(&input, 1, FilterRuleOrigin::Subscription);
        let memory_before_kb = resident_memory_kb();
        let compile_start = std::time::Instant::now();
        let index = CompiledDomainIndex::compile(&parsed.domain_rules);
        let compile_elapsed = compile_start.elapsed();
        let memory_after_kb = resident_memory_kb();
        eprintln!(
            "parsed {} rules in {:?}; compiled in {:?}; active {}, redundant {}; index rss delta {:?}",
            parsed.domain_rules.len(),
            parse_start.elapsed(),
            compile_elapsed,
            index.domain_rule_count,
            index.redundant_rule_count,
            memory_before_kb
                .zip(memory_after_kb)
                .map(|(before, after)| after.saturating_sub(before))
        );

        let mut hit_times = Vec::new();
        let mut miss_times = Vec::new();
        for i in 0..20_000u32 {
            let hit = format!("www.d{}.example{}.com", i % 300_000, i % 300_000);
            let miss = format!("www.unknown{}.example", i);
            let started = std::time::Instant::now();
            assert!(index.decide(&hit).unwrap().is_blocked());
            hit_times.push(started.elapsed());
            let started = std::time::Instant::now();
            assert!(!index.decide(&miss).unwrap().is_blocked());
            miss_times.push(started.elapsed());
        }
        let fst_bytes = [
            &index.safety_allow,
            &index.personal_allow,
            &index.personal_block,
            &index.subscription_exceptions,
            &index.subscription_blocks,
        ]
        .iter()
        .map(|space| {
            space.exact.as_fst().as_bytes().len() + space.suffixes.as_fst().as_bytes().len()
        })
        .sum::<usize>();
        eprintln!("retained index estimate: fst {} bytes", fst_bytes);

        hit_times.sort_unstable();
        miss_times.sort_unstable();
        let hit_p99 = hit_times[(hit_times.len() * 99) / 100];
        let miss_p99 = miss_times[(miss_times.len() * 99) / 100];
        eprintln!("lookup p99: hit {hit_p99:?}, miss {miss_p99:?}");
        eprintln!(
            "pf11-benchmark workload=adblock-lookup rules={} compile_ms={:.3} hit_p99_us={:.3} miss_p99_us={:.3} fst_bytes={}",
            parsed.domain_rules.len(),
            compile_elapsed.as_secs_f64() * 1000.0,
            hit_p99.as_secs_f64() * 1_000_000.0,
            miss_p99.as_secs_f64() * 1_000_000.0,
            fst_bytes
        );
        assert!(compile_elapsed < std::time::Duration::from_secs(3));
        assert!(hit_p99 < std::time::Duration::from_micros(50));
        assert!(miss_p99 < std::time::Duration::from_micros(50));
    }
}
