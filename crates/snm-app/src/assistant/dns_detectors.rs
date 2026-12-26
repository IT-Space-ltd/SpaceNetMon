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
mod tests {
    use super::*;

    fn entry<'a>(
        timestamp_ms: u64,
        name: &'a str,
        query_type: &'a str,
        result: &'a str,
        app_key: Option<&'a str>,
    ) -> DnsQueryObservation<'a> {
        DnsQueryObservation {
            timestamp_ms,
            name,
            query_type,
            result,
            app_key,
        }
    }

    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 0.000_000_001,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn entropy_uses_fixed_byte_distribution_vectors() {
        assert_close(shannon_entropy_bits(""), 0.0);
        assert_close(shannon_entropy_bits("a"), 0.0);
        assert_close(shannon_entropy_bits("aaaa"), 0.0);
        assert_close(shannon_entropy_bits("ab"), 1.0);
        assert_close(shannon_entropy_bits("abcd"), 2.0);
        assert_close(shannon_entropy_bits("aab"), 0.918_295_834_054_489_6);
        assert_close(shannon_entropy_bits("abcdefg"), 2.807_354_922_057_604);
    }

    #[test]
    fn edit_distance_uses_fixed_ascii_case_insensitive_vectors() {
        for (left, right, expected) in [
            ("", "", 0),
            ("abc", "abc", 0),
            ("ABC", "abc", 0),
            ("abc", "abd", 1),
            ("AbC", "aBd", 1),
            ("abc", "ab", 1),
            ("abc", "abcd", 1),
            ("abc", "acb", 2),
            ("kitten", "sitting", 3),
            ("", "abc", 3),
        ] {
            assert_eq!(
                ascii_case_insensitive_levenshtein(left, right),
                expected,
                "{left} versus {right}"
            );
        }
    }

    #[test]
    fn exact_or_dot_boundary_suffix_matching_is_deterministic() {
        assert!(dns_name_matches_exact_or_dot_boundary(
            "deep.Service.Example.",
            "service.example"
        ));
        assert!(dns_name_matches_exact_or_dot_boundary(
            "service.example",
            "SERVICE.EXAMPLE."
        ));
        assert!(!dns_name_matches_exact_or_dot_boundary(
            "badservice.example",
            "service.example"
        ));
        assert!(!dns_name_matches_exact_or_dot_boundary(
            "service.example.evil",
            "service.example"
        ));
        assert!(dns_name_matches_any_suffix(
            "x.cloudfront.net",
            ["example.com", "cloudfront.net"]
        ));
    }

    #[test]
    fn sliding_window_includes_edges_and_excludes_outside_or_future_entries() {
        let entries = [
            entry(74_999, "longalpha", "A", "forwarded", Some("app")),
            entry(75_000, "longbeta", "A", "forwarded", Some("app")),
            entry(100_000, "longgamma", "A", "forwarded", Some("app")),
            entry(100_001, "longdelta", "A", "forwarded", Some("app")),
        ];
        let summaries = long_name_counts_by_app(entries, 100_000, 25_000, 7);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].matching_queries, 2);
        assert_eq!(summaries[0].distinct_names, ["longbeta", "longgamma"]);
    }

    #[test]
    fn window_start_saturates_at_zero_without_wrapping() {
        let entries = [
            entry(0, "longzero", "A", "forwarded", Some("app")),
            entry(6, "longfuture", "A", "forwarded", Some("app")),
        ];
        let summaries = long_name_counts_by_app(entries, 5, u64::MAX, 7);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].distinct_names, ["longzero"]);
    }

    #[test]
    fn empty_and_single_inputs_have_explicit_counts() {
        let empty: [DnsQueryObservation<'static>; 0] = [];
        assert!(long_name_counts_by_app(empty, 1_000, 500, 4).is_empty());
        assert!(unusual_query_type_counts_by_app(empty, 1_000, 500, &["TXT"]).is_empty());
        assert!(
            failing_name_counts(empty, 1_000, 500, &["NXDOMAIN"], DnsCountScope::Computer)
                .is_empty()
        );
        assert!(random_looking_name_counts_by_app(empty, 1_000, 500, 7, 2.8).is_empty());
        assert!(blocked_lookup_ratios_by_app(empty, 1_000, 500, &["blocked"]).is_empty());
        assert_eq!(look_alike_service_match("microsft.com", &[], 6), None);
        let single = [entry(1_000, "alpha", "A", "forwarded", Some("app"))];
        let summaries = long_name_counts_by_app(single, 1_000, 500, 5);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].distinct_name_count(), 1);
        assert_eq!(summaries[0].matching_queries, 1);
    }

    #[test]
    fn long_name_count_uses_case_insensitive_distinct_names_at_the_length_boundary() {
        let entries = [
            entry(900, "abcdefgh", "A", "forwarded", Some("app")),
            entry(950, "ABCDEFGH.", "A", "forwarded", Some("app")),
            entry(975, "abcdefg", "A", "forwarded", Some("app")),
        ];
        let summaries = long_name_counts_by_app(entries, 1_000, 500, 8);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].matching_queries, 2);
        assert_eq!(summaries[0].distinct_names, ["abcdefgh"]);
    }

    #[test]
    fn unusual_type_counts_count_lookups_and_skip_unattributed_entries() {
        let entries = [
            entry(900, "one.example", "txt", "forwarded", Some("app")),
            entry(910, "two.example", " NULL ", "forwarded", Some("app")),
            entry(920, "two.example", "ANY", "forwarded", Some("app")),
            entry(930, "three.example", "A", "forwarded", Some("app")),
            entry(940, "four.example", "TXT", "forwarded", None),
        ];
        let summaries =
            unusual_query_type_counts_by_app(entries, 1_000, 500, &["TXT", "null", "any"]);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].subject, DnsCountSubject::App("app"));
        assert_eq!(summaries[0].matching_queries, 3);
        assert_eq!(summaries[0].distinct_names, ["one.example", "two.example"]);
    }

    #[test]
    fn failing_names_support_per_app_and_whole_computer_scopes() {
        let entries = [
            entry(900, "missing-one.example", "A", "NXDOMAIN", Some("app")),
            entry(910, "MISSING-ONE.example", "AAAA", "nxdomain", Some("app")),
            entry(920, "missing-two.example", "A", "NXDOMAIN", Some("other")),
            entry(930, "missing-three.example", "A", "NXDOMAIN", None),
            entry(940, "present.example", "A", "forwarded", Some("app")),
        ];
        let per_app =
            failing_name_counts(entries, 1_000, 500, &["nxdomain"], DnsCountScope::PerApp);
        assert_eq!(per_app.len(), 2);
        assert_eq!(per_app[0].subject, DnsCountSubject::App("app"));
        assert_eq!(per_app[0].distinct_names, ["missing-one.example"]);
        assert_eq!(per_app[1].subject, DnsCountSubject::App("other"));

        let computer =
            failing_name_counts(entries, 1_000, 500, &["nxdomain"], DnsCountScope::Computer);
        assert_eq!(computer.len(), 1);
        assert_eq!(computer[0].subject, DnsCountSubject::Computer);
        assert_eq!(computer[0].matching_queries, 4);
        assert_eq!(computer[0].distinct_name_count(), 3);
    }

    #[test]
    fn random_looking_names_use_main_label_boundaries_and_content_network_exclusion() {
        let entries = [
            entry(900, "abcdefg.example", "A", "forwarded", Some("app")),
            entry(910, "ABCDEFG.example", "A", "forwarded", Some("app")),
            entry(920, "abcdef.example", "A", "forwarded", Some("app")),
            entry(930, "aaaaaaa.example", "A", "forwarded", Some("app")),
            entry(940, "abcdefg.cloudfront.net", "A", "forwarded", Some("app")),
        ];
        let summaries = random_looking_name_counts_by_app(entries, 1_000, 500, 7, 2.8);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].matching_queries, 2);
        assert_eq!(summaries[0].distinct_names, ["abcdefg.example"]);
        assert!(is_random_looking_dns_name("abcdefg.example", 7, 2.8));
        assert!(is_random_looking_dns_name(
            "abcdefg.example",
            7,
            shannon_entropy_bits("abcdefg")
        ));
        assert!(!is_random_looking_dns_name("abcdef.example", 7, 2.8));
        assert!(!is_random_looking_dns_name("aaaaaaa.example", 7, 2.8));
        assert!(!is_random_looking_dns_name(
            "abcdefg.cloudfront.net",
            7,
            2.8
        ));
    }

    #[test]
    fn blocked_ratio_counts_windowed_attributed_lookups_with_exact_integer_boundary() {
        let entries = [
            entry(900, "one.example", "A", "blocked", Some("app")),
            entry(910, "two.example", "A", "forwarded", Some("app")),
            entry(920, "three.example", "A", "BLOCKED", Some("app")),
            entry(930, "four.example", "A", "blocked", Some("app")),
            entry(940, "five.example", "A", "blocked", None),
            entry(100, "old.example", "A", "blocked", Some("app")),
        ];
        let ratios = blocked_lookup_ratios_by_app(entries, 1_000, 500, &["blocked"]);
        assert_eq!(ratios.len(), 1);
        assert_eq!(
            ratios[0],
            DnsBlockedLookupRatio {
                app_key: "app",
                blocked: 3,
                total: 4,
            }
        );
        assert!(blocked_ratio_reaches(3, 4, 4, 75));
        assert!(blocked_ratio_reaches(
            usize::MAX,
            usize::MAX,
            usize::MAX,
            100
        ));
        assert!(!blocked_ratio_reaches(2, 4, 4, 75));
        assert!(!blocked_ratio_reaches(3, 4, 5, 75));
        assert!(!blocked_ratio_reaches(0, 0, 0, 75));
    }

    #[test]
    fn look_alike_matching_uses_same_shape_suffixes_and_excludes_known_names() {
        let services = ["microsoft.com", "apple.com"];
        assert_eq!(
            look_alike_service_match("microsft.com", &services, 6),
            Some("microsoft.com")
        );
        assert_eq!(
            look_alike_service_match("www.microsft.com", &services, 6),
            Some("microsoft.com")
        );
        assert_eq!(
            look_alike_service_match("MICROSFT.COM.", &services, 6),
            Some("microsoft.com")
        );
        assert_eq!(
            look_alike_service_match("microsoft.com", &services, 6),
            None
        );
        assert_eq!(
            look_alike_service_match("login.microsoft.com", &services, 6),
            None
        );
        assert_eq!(
            look_alike_service_match("microsoft.com.evil", &services, 6),
            None
        );
        assert_eq!(look_alike_service_match("microsxx.com", &services, 6), None);
        assert_eq!(look_alike_service_match("aple.com", &services, 6), None);
        assert_eq!(
            look_alike_service_match("microsft.com", &services, 8),
            Some("microsoft.com")
        );
        assert_eq!(look_alike_service_match("microsft.com", &services, 9), None);
    }

    #[test]
    fn look_alike_comparison_prefers_deterministic_caseless_service_order() {
        let services = ["zicrosoft.com", "microsoft.com"];
        assert_eq!(
            look_alike_service_match("icrosoft.com", &services, 6),
            Some("microsoft.com")
        );
    }

    #[test]
    fn look_alike_index_is_conservative_against_full_service_scans() {
        let services = [
            "microsoft.com",
            "apple.com",
            "example.co.uk",
            "cdn.microsoft.com",
        ];
        let owned = services
            .iter()
            .map(|service| (*service).to_string())
            .collect::<Vec<_>>();
        let index = DnsLookAlikeServiceIndex::new(owned);
        assert_eq!(index.len(), services.len());
        for candidate in [
            "microsft.com",
            "www.microsft.com",
            "microsoft.com",
            "login.microsoft.com",
            "microsoft.com.evil",
            "exampl.co.uk",
            "sub.exampl.co.uk",
            "unrelated.test",
        ] {
            let full = look_alike_service_match(candidate, &services, 6);
            let filtered_services = index.potential_matches(candidate);
            let filtered = look_alike_service_match(candidate, &filtered_services, 6);
            assert_eq!(filtered, full, "indexed lookup for {candidate}");
        }
    }

    #[test]
    fn very_long_labels_have_bounded_explicit_results() {
        let long_label = "x".repeat(100_000);
        assert_close(shannon_entropy_bits(&long_label), 0.0);
        let candidate = format!("{long_label}.example");
        assert!(!is_random_looking_dns_name(&candidate, 7, 2.8));
        let services = ["microsoft.com"];
        assert_eq!(look_alike_service_match(&candidate, &services, 6), None);
    }
}
