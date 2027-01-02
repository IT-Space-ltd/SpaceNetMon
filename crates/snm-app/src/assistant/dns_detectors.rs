use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};

const CONTENT_NETWORK_SUFFIXES: &[&str] = &[
    "akamaihd.net",
    "akamaized.net",
    "azureedge.net",
    "cdn77.org",
    "cloudfront.net",
    "edgecastcdn.net",
    "edgesuite.net",
    "fastly.net",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsQueryObservation<'a> {
    pub timestamp_ms: u64,
    pub name: &'a str,
    pub query_type: &'a str,
    pub result: &'a str,
    pub app_key: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsCountScope {
    PerApp,
    Computer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsCountSubject<'a> {
    App(&'a str),
    Computer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsNameWindowSummary<'a> {
    pub subject: DnsCountSubject<'a>,
    pub distinct_names: Vec<&'a str>,
    pub matching_queries: usize,
}

impl DnsNameWindowSummary<'_> {
    pub fn distinct_name_count(&self) -> usize {
        self.distinct_names.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsBlockedLookupRatio<'a> {
    pub app_key: &'a str,
    pub blocked: usize,
    pub total: usize,
}

fn canonical_dns_name(name: &str) -> &str {
    name.trim().trim_end_matches('.')
}

fn ascii_uppercase_count(value: &str) -> usize {
    value
        .bytes()
        .filter(|byte| byte.is_ascii_uppercase())
        .count()
}

fn ascii_caseless_cmp(left: &str, right: &str) -> Ordering {
    left.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
        .then_with(|| ascii_uppercase_count(left).cmp(&ascii_uppercase_count(right)))
        .then_with(|| left.as_bytes().cmp(right.as_bytes()))
}

fn ascii_bytes_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

pub fn dns_name_matches_exact_or_dot_boundary(host: &str, suffix: &str) -> bool {
    let host = canonical_dns_name(host);
    let suffix = canonical_dns_name(suffix);
    if host.is_empty() || suffix.is_empty() {
        return false;
    }
    if host.len() == suffix.len() {
        return ascii_bytes_equal(host.as_bytes(), suffix.as_bytes());
    }
    if host.len() <= suffix.len() {
        return false;
    }
    let boundary = host.len() - suffix.len() - 1;
    host.as_bytes()[boundary] == b'.'
        && ascii_bytes_equal(&host.as_bytes()[boundary + 1..], suffix.as_bytes())
}

pub fn dns_name_matches_any_suffix<'suffix>(
    host: &str,
    suffixes: impl IntoIterator<Item = &'suffix str>,
) -> bool {
    suffixes
        .into_iter()
        .any(|suffix| dns_name_matches_exact_or_dot_boundary(host, suffix))
}

pub fn dns_name_is_builtin_content_network(name: &str) -> bool {
    dns_name_matches_any_suffix(name, CONTENT_NETWORK_SUFFIXES.iter().copied())
}

pub fn shannon_entropy_bits(label: &str) -> f64 {
    let len = label.len();
    if len == 0 {
        return 0.0;
    }
    let mut counts = [0_usize; 256];
    for byte in label.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let len = len as f64;
    counts
        .iter()
        .filter(|count| **count != 0)
        .map(|count| {
            let probability = *count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}

pub fn ascii_case_insensitive_levenshtein(left: &str, right: &str) -> usize {
    let (long, short) = if left.len() >= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    let mut previous: Vec<usize> = (0..=short.len()).collect();
    let mut current = vec![0_usize; short.len() + 1];
    for (row, long_byte) in long.bytes().enumerate() {
        current[0] = row + 1;
        let long_byte = long_byte.to_ascii_lowercase();
        for (column, short_byte) in short.bytes().enumerate() {
            let cost = usize::from(long_byte != short_byte.to_ascii_lowercase());
            current[column + 1] = previous[column + 1]
                .saturating_add(1)
                .min(current[column].saturating_add(1))
                .min(previous[column].saturating_add(cost));
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[short.len()]
}

fn ascii_case_insensitive_distance_is_exactly_one(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() == right.len() {
        let mut differences = 0_usize;
        for (left, right) in left.iter().zip(right) {
            if !left.eq_ignore_ascii_case(right) {
                differences += 1;
                if differences > 1 {
                    return false;
                }
            }
        }
        return differences == 1;
    }
    if left.len().abs_diff(right.len()) != 1 {
        return false;
    }
    let (shorter, longer) = if left.len() < right.len() {
        (left, right)
    } else {
        (right, left)
    };
    let mut shorter_index = 0_usize;
    let mut longer_index = 0_usize;
    let mut skipped = false;
    while shorter_index < shorter.len() {
        if shorter[shorter_index].eq_ignore_ascii_case(&longer[longer_index]) {
            shorter_index += 1;
            longer_index += 1;
            continue;
        }
        if skipped {
            return false;
        }
        skipped = true;
        longer_index += 1;
    }
    true
}

fn timestamp_in_window(timestamp_ms: u64, now_ms: u64, window_ms: u64) -> bool {
    timestamp_ms <= now_ms && timestamp_ms >= now_ms.saturating_sub(window_ms)
}

fn attributed_app(app_key: Option<&str>) -> Option<&str> {
    let app_key = app_key?.trim();
    (!app_key.is_empty()).then_some(app_key)
}

fn ascii_set_contains(value: &str, set: &[&str]) -> bool {
    let value = value.trim();
    !value.is_empty()
        && set
            .iter()
            .any(|entry| ascii_bytes_equal(value.as_bytes(), entry.trim().as_bytes()))
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SubjectKey<'a> {
    App(&'a str),
    Computer,
}

#[derive(Clone, Copy)]
struct AsciiNameKey<'a>(&'a str);

impl PartialEq for AsciiNameKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        ascii_bytes_equal(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for AsciiNameKey<'_> {}

impl Hash for AsciiNameKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for byte in self.0.bytes() {
            state.write_u8(byte.to_ascii_lowercase());
        }
    }
}

#[derive(Default)]
struct NameAccumulator<'a> {
    matching_queries: usize,
    names: HashMap<AsciiNameKey<'a>, &'a str>,
}

fn subject_key_cmp<'a>(left: &SubjectKey<'a>, right: &SubjectKey<'a>) -> Ordering {
    match (left, right) {
        (SubjectKey::Computer, SubjectKey::Computer) => Ordering::Equal,
        (SubjectKey::Computer, SubjectKey::App(_)) => Ordering::Less,
        (SubjectKey::App(_), SubjectKey::Computer) => Ordering::Greater,
        (SubjectKey::App(left), SubjectKey::App(right)) => left.cmp(right),
    }
}

fn public_subject<'a>(subject: SubjectKey<'a>) -> DnsCountSubject<'a> {
    match subject {
        SubjectKey::App(app_key) => DnsCountSubject::App(app_key),
        SubjectKey::Computer => DnsCountSubject::Computer,
    }
}

fn aggregate_windowed_names<'a, I, Matches>(
    entries: I,
    now_ms: u64,
    window_ms: u64,
    scope: DnsCountScope,
    mut matches: Matches,
) -> Vec<DnsNameWindowSummary<'a>>
where
    I: IntoIterator<Item = DnsQueryObservation<'a>>,
    Matches: FnMut(&DnsQueryObservation<'a>) -> bool,
{
    let mut groups: HashMap<SubjectKey<'a>, NameAccumulator<'a>> = HashMap::new();
    for entry in entries {
        if !timestamp_in_window(entry.timestamp_ms, now_ms, window_ms) {
            continue;
        }
        let subject = match scope {
            DnsCountScope::PerApp => {
                let Some(app_key) = attributed_app(entry.app_key) else {
                    continue;
                };
                SubjectKey::App(app_key)
            }
            DnsCountScope::Computer => SubjectKey::Computer,
        };
        if !matches(&entry) {
            continue;
        }
        let accumulator = groups.entry(subject).or_default();
        accumulator.matching_queries = accumulator.matching_queries.saturating_add(1);
        let name = canonical_dns_name(entry.name);
        if name.is_empty() {
            continue;
        }
        let key = AsciiNameKey(name);
        match accumulator.names.entry(key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(name);
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                if ascii_caseless_cmp(name, slot.get()) == Ordering::Less {
                    slot.insert(name);
                }
            }
        }
    }

    let mut summaries = groups
        .into_iter()
        .map(|(subject, accumulator)| {
            let mut distinct_names = accumulator.names.into_values().collect::<Vec<_>>();
            distinct_names.sort_by(|left, right| ascii_caseless_cmp(left, right));
            DnsNameWindowSummary {
                subject: public_subject(subject),
                distinct_names,
                matching_queries: accumulator.matching_queries,
            }
        })
        .collect::<Vec<_>>();
    summaries.sort_by(|left, right| {
        let left_subject = match left.subject {
            DnsCountSubject::App(app_key) => SubjectKey::App(app_key),
            DnsCountSubject::Computer => SubjectKey::Computer,
        };
        let right_subject = match right.subject {
            DnsCountSubject::App(app_key) => SubjectKey::App(app_key),
            DnsCountSubject::Computer => SubjectKey::Computer,
        };
        subject_key_cmp(&left_subject, &right_subject)
    });
    summaries
}

pub fn long_name_counts_by_app<'a, I>(
    entries: I,
    now_ms: u64,
    window_ms: u64,
    min_name_chars: usize,
) -> Vec<DnsNameWindowSummary<'a>>
where
    I: IntoIterator<Item = DnsQueryObservation<'a>>,
{
    aggregate_windowed_names(entries, now_ms, window_ms, DnsCountScope::PerApp, |entry| {
        let name = canonical_dns_name(entry.name);
        !name.is_empty() && name.chars().count() >= min_name_chars
    })
}

pub fn unusual_query_type_counts_by_app<'a, I>(
    entries: I,
    now_ms: u64,
    window_ms: u64,
    unusual_types: &[&str],
) -> Vec<DnsNameWindowSummary<'a>>
where
    I: IntoIterator<Item = DnsQueryObservation<'a>>,
{
    aggregate_windowed_names(entries, now_ms, window_ms, DnsCountScope::PerApp, |entry| {
        ascii_set_contains(entry.query_type, unusual_types)
    })
}

pub fn failing_name_counts<'a, I>(
    entries: I,
    now_ms: u64,
    window_ms: u64,
    failure_results: &[&str],
    scope: DnsCountScope,
) -> Vec<DnsNameWindowSummary<'a>>
where
    I: IntoIterator<Item = DnsQueryObservation<'a>>,
{
    aggregate_windowed_names(entries, now_ms, window_ms, scope, |entry| {
        ascii_set_contains(entry.result, failure_results)
    })
}

fn main_label(name: &str) -> Option<&str> {
    let name = canonical_dns_name(name);
    name.split('.').next().filter(|label| !label.is_empty())
}

pub fn is_random_looking_dns_name(
    name: &str,
    min_main_label_chars: usize,
    min_entropy_bits: f64,
) -> bool {
    if dns_name_is_builtin_content_network(name) {
        return false;
    }
    let Some(label) = main_label(name) else {
        return false;
    };
    label.chars().count() >= min_main_label_chars && shannon_entropy_bits(label) >= min_entropy_bits
}

pub fn random_looking_name_counts_by_app<'a, I>(
    entries: I,
    now_ms: u64,
    window_ms: u64,
    min_main_label_chars: usize,
    min_entropy_bits: f64,
) -> Vec<DnsNameWindowSummary<'a>>
where
    I: IntoIterator<Item = DnsQueryObservation<'a>>,
{
    aggregate_windowed_names(entries, now_ms, window_ms, DnsCountScope::PerApp, |entry| {
        is_random_looking_dns_name(entry.name, min_main_label_chars, min_entropy_bits)
    })
}

pub fn blocked_lookup_ratios_by_app<'a, I>(
    entries: I,
    now_ms: u64,
    window_ms: u64,
    blocked_results: &[&str],
) -> Vec<DnsBlockedLookupRatio<'a>>
where
    I: IntoIterator<Item = DnsQueryObservation<'a>>,
{
    #[derive(Default)]
    struct BlockedAccumulator {
        blocked: usize,
        total: usize,
    }

    let mut groups: HashMap<&'a str, BlockedAccumulator> = HashMap::new();
    for entry in entries {
        if !timestamp_in_window(entry.timestamp_ms, now_ms, window_ms) {
            continue;
        }
        let Some(app_key) = attributed_app(entry.app_key) else {
            continue;
        };
        let accumulator = groups.entry(app_key).or_default();
        accumulator.total = accumulator.total.saturating_add(1);
        if ascii_set_contains(entry.result, blocked_results) {
            accumulator.blocked = accumulator.blocked.saturating_add(1);
        }
    }
    let mut ratios = groups
        .into_iter()
        .map(|(app_key, accumulator)| DnsBlockedLookupRatio {
            app_key,
            blocked: accumulator.blocked,
            total: accumulator.total,
        })
        .collect::<Vec<_>>();
    ratios.sort_by(|left, right| left.app_key.cmp(right.app_key));
    ratios
}

pub fn blocked_ratio_reaches(
    blocked: usize,
    total: usize,
    min_total: usize,
    min_percent: u32,
) -> bool {
    total != 0
        && total >= min_total
        && (blocked as u128) * 100 >= (total as u128) * u128::from(min_percent)
}

fn valid_dot_labels(name: &str) -> bool {
    !name.is_empty() && !name.split('.').any(str::is_empty)
}

fn trailing_labels(name: &str, label_count: usize) -> Option<&str> {
    if label_count == 0 {
        return None;
    }
    let name = canonical_dns_name(name);
    if !valid_dot_labels(name) {
        return None;
    }
    let mut labels_seen = 1_usize;
    for (index, _) in name.rmatch_indices('.') {
        if labels_seen == label_count {
            return Some(&name[index + 1..]);
        }
        labels_seen += 1;
    }
    (labels_seen == label_count).then_some(name)
}

/// Bounded deterministic index used by production wiring to avoid scanning
/// every catalog domain for every bounded query-log row. It preserves the
/// exact `look_alike_service_match` result because any exact/suffix or
/// edit-distance-one pair must have the same service label count and a
/// compared length within one byte.
#[derive(Clone, Debug, Default)]
pub struct DnsLookAlikeServiceIndex {
    services: Vec<String>,
    by_label_count_and_len: BTreeMap<(usize, usize), Vec<usize>>,
    label_counts: Vec<usize>,
}

impl DnsLookAlikeServiceIndex {
    pub fn new(services: impl IntoIterator<Item = String>) -> Self {
        let mut services = services
            .into_iter()
            .filter_map(|service| {
                let canonical = canonical_dns_name(&service).to_ascii_lowercase();
                (valid_dot_labels(&canonical)).then_some(canonical)
            })
            .collect::<Vec<_>>();
        services.sort();
        services.dedup();
        let mut by_label_count_and_len: BTreeMap<(usize, usize), Vec<usize>> = BTreeMap::new();
        for (index, service) in services.iter().enumerate() {
            let label_count = service.bytes().filter(|byte| *byte == b'.').count() + 1;
            by_label_count_and_len
                .entry((label_count, service.len()))
                .or_default()
                .push(index);
        }
        let mut label_counts = by_label_count_and_len
            .keys()
            .map(|(label_count, _)| *label_count)
            .collect::<Vec<_>>();
        label_counts.sort_unstable();
        label_counts.dedup();
        Self {
            services,
            by_label_count_and_len,
            label_counts,
        }
    }

    pub fn len(&self) -> usize {
        self.services.len()
    }

    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    /// Conservative candidate slice for the exact pure matcher. The filter is
    /// only a performance index: exact/suffix services are never removed
    /// because their compared trailing labels have the same length, and every
    /// edit-distance-one pair differs in length by at most one byte.
    pub fn potential_matches<'a>(&'a self, candidate: &str) -> Vec<&'a str> {
        let candidate = canonical_dns_name(candidate);
        if !valid_dot_labels(candidate) {
            return Vec::new();
        }
        let mut matches = Vec::new();
        for label_count in &self.label_counts {
            let Some(compared_candidate) = trailing_labels(candidate, *label_count) else {
                continue;
            };
            let compared_len = compared_candidate.len();
            for service_len in compared_len.saturating_sub(1)..=compared_len.saturating_add(1) {
                if let Some(indices) = self
                    .by_label_count_and_len
                    .get(&(*label_count, service_len))
                {
                    matches.extend(indices.iter().map(|index| self.services[*index].as_str()));
                }
            }
        }
        matches
    }
}

pub fn look_alike_service_match<'a>(
    candidate: &str,
    well_known_services: &[&'a str],
    min_label_chars: usize,
) -> Option<&'a str> {
    let candidate = canonical_dns_name(candidate);
    if !valid_dot_labels(candidate) {
        return None;
    }
    for &service in well_known_services {
        if dns_name_matches_exact_or_dot_boundary(candidate, service) {
            return None;
        }
    }

    let mut best: Option<&'a str> = None;
    for &service in well_known_services {
        let service = canonical_dns_name(service);
        if !valid_dot_labels(service) {
            continue;
        }
        let service_label_count = service.bytes().filter(|byte| *byte == b'.').count() + 1;
        let Some(compared_candidate) = trailing_labels(candidate, service_label_count) else {
            continue;
        };
        let Some(compared_main_label) = compared_candidate.split('.').next() else {
            continue;
        };
        if compared_main_label.chars().count() < min_label_chars {
            continue;
        }
        if !ascii_case_insensitive_distance_is_exactly_one(compared_candidate, service) {
            continue;
        }
        if best.is_none_or(|current| ascii_caseless_cmp(service, current) == Ordering::Less) {
            best = Some(service);
        }
    }
    best
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/dns_detectors.rs"]
mod tests;
