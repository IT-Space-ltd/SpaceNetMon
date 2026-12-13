use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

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

#[derive(Clone, Debug)]
struct StoredRuleMeta {
    list_id: u32,
    line: u32,
}

#[derive(Clone, Debug)]
struct PendingRuleMeta {
    list_id: u32,
    line: u32,
}

impl PendingRuleMeta {
    fn better_than(&self, other: &Self) -> bool {
        (self.list_id, self.line) < (other.list_id, other.line)
    }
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

fn upsert_pending(
    map: &mut BTreeMap<Vec<u8>, PendingRuleMeta>,
    key: Vec<u8>,
    rule: &DomainFilterRule,
) {
    let pending = PendingRuleMeta {
        list_id: rule.list_id,
        line: rule.line,
    };
    match map.get_mut(&key) {
        Some(existing) if !pending.better_than(existing) => {}
        Some(existing) => *existing = pending,
        None => {
            map.insert(key, pending);
        }
    }
}

fn has_suffix_ancestor(
    key: &[u8],
    suffixes: &BTreeMap<Vec<u8>, PendingRuleMeta>,
    full: bool,
) -> bool {
    for (index, byte) in key.iter().enumerate() {
        if *byte == b'.' && suffixes.contains_key(&key[..index]) {
            return true;
        }
    }
    full && suffixes.contains_key(key)
}

fn finish_space_map(
    entries: BTreeMap<Vec<u8>, PendingRuleMeta>,
) -> (fst::Map<Vec<u8>>, Vec<StoredRuleMeta>) {
    let mut metadata = Vec::with_capacity(entries.len());
    let mut rows = Vec::with_capacity(entries.len());
    for (key, meta) in entries {
        let index = metadata.len() as u64;
        metadata.push(StoredRuleMeta {
            list_id: meta.list_id,
            line: meta.line,
        });
        rows.push((key, index));
    }
    let map = fst::Map::from_iter(rows).unwrap_or_default();
    (map, metadata)
}

#[derive(Clone, Default)]
struct RuleSpace {
    exact: fst::Map<Vec<u8>>,
    exact_meta: Vec<StoredRuleMeta>,
    suffixes: fst::Map<Vec<u8>>,
    suffix_meta: Vec<StoredRuleMeta>,
    redundant_rules: usize,
}

impl RuleSpace {
    fn build(rules: &[&DomainFilterRule]) -> Self {
        let mut exact = BTreeMap::<Vec<u8>, PendingRuleMeta>::new();
        let mut suffixes = BTreeMap::<Vec<u8>, PendingRuleMeta>::new();
        for rule in rules {
            let Some(key) = reversed_domain_key(&rule.name) else {
                continue;
            };
            match rule.kind {
                DomainPatternKind::ExactHost => upsert_pending(&mut exact, key, rule),
                DomainPatternKind::DomainSuffix => upsert_pending(&mut suffixes, key, rule),
            }
        }

        let source_rules = exact.len() + suffixes.len();
        let suffix_keys = suffixes.keys().cloned().collect::<Vec<_>>();
        let mut compact_suffixes = BTreeMap::new();
        for key in suffix_keys {
            if !has_suffix_ancestor(&key, &suffixes, false)
                && let Some(meta) = suffixes.get(&key)
            {
                compact_suffixes.insert(key, meta.clone());
            }
        }

        let exact_keys = exact.keys().cloned().collect::<Vec<_>>();
        let mut compact_exact = BTreeMap::new();
        for key in exact_keys {
            // A suffix entry covers the exact name as well as subdomains, so
            // a same-name or child exact hosts-file entry is redundant.
            if !has_suffix_ancestor(&key, &compact_suffixes, true)
                && let Some(meta) = exact.get(&key)
            {
                compact_exact.insert(key, meta.clone());
            }
        }
        let redundant_rules = source_rules - compact_exact.len() - compact_suffixes.len();
        let (exact, exact_meta) = finish_space_map(compact_exact);
        let (suffixes, suffix_meta) = finish_space_map(compact_suffixes);
        Self {
            exact,
            exact_meta,
            suffixes,
            suffix_meta,
            redundant_rules,
        }
    }

    fn source_len(&self) -> usize {
        self.exact_meta.len() + self.suffix_meta.len()
    }

    fn lookup(&self, normalized_name: &str) -> Option<(usize, DomainPatternKind, u32, u32)> {
        let mut reversed = [0u8; 254];
        let key = reverse_name_into(normalized_name, &mut reversed)?;
        if let Some(index) = self.exact.get(key) {
            let meta = self.exact_meta.get(index as usize)?;
            return Some((
                normalized_name.len(),
                DomainPatternKind::ExactHost,
                meta.list_id,
                meta.line,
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
            if let Some(value) = self.suffixes.get(&key[..index]) {
                let meta = self.suffix_meta.get(value as usize)?;
                // Reversing labels preserves each label's length and the dot
                // separators, so the reversed key length is exactly the suffix
                // length in the original query. This lets the compiled index
                // report the matching pattern without storing another copy of
                // every domain string beside the finite-state data.
                return Some((
                    index,
                    DomainPatternKind::DomainSuffix,
                    meta.list_id,
                    meta.line,
                ));
            }
        }
        None
    }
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

fn domain_match(
    normalized_name: &str,
    suffix_len: usize,
    kind: DomainPatternKind,
    action: FilterRuleAction,
    origin: FilterRuleOrigin,
    list_id: u32,
    line: u32,
) -> DomainMatch {
    let start = normalized_name.len().saturating_sub(suffix_len);
    DomainMatch {
        pattern: normalized_name[start..].to_string(),
        kind,
        action,
        origin,
        list_id,
        line,
    }
}

impl CompiledDomainIndex {
    pub fn compile(rules: &[DomainFilterRule]) -> Self {
        let mut index = Self {
            domain_rule_count: rules.len(),
            ..Self::default()
        };
        let mut safety_allow = Vec::new();
        let mut personal_allow = Vec::new();
        let mut personal_block = Vec::new();
        let mut threat_blocks = Vec::new();
        let mut subscription_exceptions = Vec::new();
        let mut subscription_blocks = Vec::new();
        for rule in rules {
            let space = match (rule.origin, rule.action) {
                (FilterRuleOrigin::Safety, FilterRuleAction::Allow) => &mut safety_allow,
                (FilterRuleOrigin::Personal, FilterRuleAction::Allow) => &mut personal_allow,
                (FilterRuleOrigin::Personal, FilterRuleAction::Block) => &mut personal_block,
                (FilterRuleOrigin::Subscription, FilterRuleAction::Allow) => {
                    &mut subscription_exceptions
                }
                (FilterRuleOrigin::Subscription, FilterRuleAction::Block) => {
                    &mut subscription_blocks
                }
                // Threat-intelligence rules are compiled into their own runtime
                // index, so their precedence relative to adblock rules is applied
                // by FilterRuntime rather than by these subscription spaces.
                (FilterRuleOrigin::ThreatIntel, FilterRuleAction::Block) => &mut threat_blocks,
                (FilterRuleOrigin::ThreatIntel, FilterRuleAction::Allow) => {
                    &mut subscription_exceptions
                }
                // DNS-bypass DoH rules live in their own dedicated runtime
                // index; the space only needs to exist for compile(). The
                // resolver rewrites the reported origin back to DnsBypass.
                (FilterRuleOrigin::DnsBypass, FilterRuleAction::Block) => &mut threat_blocks,
                (FilterRuleOrigin::DnsBypass, FilterRuleAction::Allow) => {
                    &mut subscription_exceptions
                }
                // A malformed safety block must not be capable of blocking the
                // resolver itself; keep it in the lowest-precedence space.
                (FilterRuleOrigin::Safety, FilterRuleAction::Block) => &mut subscription_blocks,
            };
            space.push(rule);
        }
        index.safety_allow = RuleSpace::build(&safety_allow);
        index.personal_allow = RuleSpace::build(&personal_allow);
        index.personal_block = RuleSpace::build(&personal_block);
        index.threat_blocks = RuleSpace::build(&threat_blocks);
        index.subscription_exceptions = RuleSpace::build(&subscription_exceptions);
        index.subscription_blocks = RuleSpace::build(&subscription_blocks);
        index.domain_rule_count = index.safety_allow.source_len()
            + index.personal_allow.source_len()
            + index.personal_block.source_len()
            + index.threat_blocks.source_len()
            + index.subscription_exceptions.source_len()
            + index.subscription_blocks.source_len();
        index.redundant_rule_count = index.safety_allow.redundant_rules
            + index.personal_allow.redundant_rules
            + index.personal_block.redundant_rules
            + index.threat_blocks.redundant_rules
            + index.subscription_exceptions.redundant_rules
            + index.subscription_blocks.redundant_rules;
        index
    }

    /// Decide a DNS name without allocating. Input must already be lower-case
    /// ASCII/punycode; callers use `normalize_query_name` for untrusted input.
    pub fn decide_normalized(&self, normalized_name: &str) -> DomainDecision {
        // This closure cannot be generic over self lifetime in older Rust
        // syntax, so perform the five precedence lookups explicitly.
        if let Some((suffix_len, kind, list_id, line)) = self.safety_allow.lookup(normalized_name) {
            return DomainDecision::Allow(domain_match(
                normalized_name,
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
            return DomainDecision::Allow(domain_match(
                normalized_name,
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
            return DomainDecision::Block(domain_match(
                normalized_name,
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
            return DomainDecision::Block(domain_match(
                normalized_name,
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
            return DomainDecision::Allow(domain_match(
                normalized_name,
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
            return DomainDecision::Block(domain_match(
                normalized_name,
                suffix_len,
                kind,
                FilterRuleAction::Block,
                FilterRuleOrigin::Subscription,
                list_id,
                line,
            ));
        }
        DomainDecision::Forward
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
    fn reference_cross_check_for_generated_names() {
        let parsed = parse_filter_list(
            "example.com\n||tracking.test^\n*.wild.test\n0.0.0.0 exact-only.test\n",
            3,
            FilterRuleOrigin::Subscription,
        );
        let index = CompiledDomainIndex::compile(&parsed.domain_rules);
        let suffixes = ["example.com", "tracking.test", "wild.test"];
        for label in ["", "a", "deep.name", "not"] {
            for base in [
                "example.com",
                "tracking.test",
                "wild.test",
                "exact-only.test",
                "other.test",
            ] {
                let name = if label.is_empty() {
                    base.to_string()
                } else {
                    format!("{label}.{base}")
                };
                let expected = suffixes
                    .iter()
                    .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
                    || name == "exact-only.test";
                assert_eq!(
                    index.decide(&name).unwrap().is_blocked(),
                    expected,
                    "unexpected verdict for {name}"
                );
            }
        }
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
        let metadata_bytes = index.domain_rule_count * std::mem::size_of::<StoredRuleMeta>();
        eprintln!(
            "retained index estimate: fst {} bytes + metadata {} bytes = {} bytes",
            fst_bytes,
            metadata_bytes,
            fst_bytes + metadata_bytes
        );

        hit_times.sort_unstable();
        miss_times.sort_unstable();
        let hit_p99 = hit_times[(hit_times.len() * 99) / 100];
        let miss_p99 = miss_times[(miss_times.len() * 99) / 100];
        eprintln!("lookup p99: hit {hit_p99:?}, miss {miss_p99:?}");
        assert!(compile_elapsed < std::time::Duration::from_secs(3));
        assert!(hit_p99 < std::time::Duration::from_micros(50));
        assert!(miss_p99 < std::time::Duration::from_micros(50));
    }
}
