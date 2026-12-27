use std::collections::HashMap;
use std::net::IpAddr;

fn elapsed_since_ms(now_ms: i64, since_ms: i64) -> u64 {
    let elapsed = i128::from(now_ms) - i128::from(since_ms);
    if elapsed <= 0 {
        0
    } else {
        elapsed.min(i128::from(u64::MAX)) as u64
    }
}

fn trimmed_nonempty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

fn ascii_case_insensitive_equal(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .all(|(left, right)| left.eq_ignore_ascii_case(&right))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum DestinationKey<'a> {
    Ip(IpAddr),
    Text(&'a str),
}

fn destination_key(value: &str) -> Option<DestinationKey<'_>> {
    let value = trimmed_nonempty(value)?;
    if let Ok(ip) = value.parse::<IpAddr>() {
        Some(DestinationKey::Ip(ip))
    } else {
        Some(DestinationKey::Text(value))
    }
}

fn same_device_address(left: &str, right: &str) -> bool {
    let Some(left) = trimmed_nonempty(left) else {
        return false;
    };
    let Some(right) = trimmed_nonempty(right) else {
        return false;
    };
    match (left.parse::<IpAddr>(), right.parse::<IpAddr>()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionStartTime {
    Unknown,
    Known { unix_ms: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongOpenConnectionAssessment {
    StartTimeUnknown,
    AlwaysConnectedExcluded,
    BelowThreshold { elapsed_ms: u64 },
    ReachesThreshold { elapsed_ms: u64 },
}

impl LongOpenConnectionAssessment {
    pub fn reaches_threshold(self) -> bool {
        matches!(self, Self::ReachesThreshold { .. })
    }
}

pub fn assess_long_open_connection(
    start_time: ConnectionStartTime,
    now_ms: i64,
    min_open_ms: u64,
    always_connected_exclusion: bool,
) -> LongOpenConnectionAssessment {
    let ConnectionStartTime::Known { unix_ms } = start_time else {
        return LongOpenConnectionAssessment::StartTimeUnknown;
    };
    if always_connected_exclusion {
        return LongOpenConnectionAssessment::AlwaysConnectedExcluded;
    }
    let elapsed_ms = elapsed_since_ms(now_ms, unix_ms);
    if elapsed_ms >= min_open_ms {
        LongOpenConnectionAssessment::ReachesThreshold { elapsed_ms }
    } else {
        LongOpenConnectionAssessment::BelowThreshold { elapsed_ms }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenConnectionEndpoint<'a> {
    pub app_key: &'a str,
    pub destination: &'a str,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelConnectionCount<'a> {
    pub app_key: &'a str,
    pub destination: &'a str,
    pub port: u16,
    pub count: usize,
}

struct ParallelAccumulator<'a> {
    destination: &'a str,
    count: usize,
}

pub fn parallel_connection_counts_reaching<'a, I>(
    connections: I,
    min_count: usize,
) -> Vec<ParallelConnectionCount<'a>>
where
    I: IntoIterator<Item = OpenConnectionEndpoint<'a>>,
{
    let mut groups: HashMap<(&'a str, DestinationKey<'a>, u16), ParallelAccumulator<'a>> =
        HashMap::new();
    for connection in connections {
        let Some(app_key) = trimmed_nonempty(connection.app_key) else {
            continue;
        };
        let Some(destination_key) = destination_key(connection.destination) else {
            continue;
        };
        let destination = connection.destination.trim();
        let accumulator = groups
            .entry((app_key, destination_key, connection.port))
            .or_insert_with(|| ParallelAccumulator {
                destination,
                count: 0,
            });
        accumulator.count = accumulator.count.saturating_add(1);
        if destination < accumulator.destination {
            accumulator.destination = destination;
        }
    }

    let mut rows = groups
        .into_iter()
        .filter_map(|((app_key, _, port), accumulator)| {
            (accumulator.count >= min_count).then_some(ParallelConnectionCount {
                app_key,
                destination: accumulator.destination,
                port,
                count: accumulator.count,
            })
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        (left.app_key, left.destination, left.port).cmp(&(
            right.app_key,
            right.destination,
            right.port,
        ))
    });
    rows
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountryFirstSeenRecord<'a> {
    pub country: &'a str,
    pub first_seen_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstSeenCountryAssessment {
    AlreadySeen { first_seen_ms: i64 },
    NewCountry,
    InsufficientHistory,
}

pub fn assess_first_seen_country<'a, I>(
    history: I,
    candidate_country: &str,
    history_since_ms: Option<i64>,
    now_ms: i64,
    min_history_age_ms: u64,
) -> FirstSeenCountryAssessment
where
    I: IntoIterator<Item = CountryFirstSeenRecord<'a>>,
{
    let Some(candidate_country) = trimmed_nonempty(candidate_country) else {
        return FirstSeenCountryAssessment::InsufficientHistory;
    };
    let mut matching_first_seen_ms = None::<i64>;
    for record in history {
        let Some(country) = trimmed_nonempty(record.country) else {
            continue;
        };
        if !ascii_case_insensitive_equal(country, candidate_country) {
            continue;
        }
        matching_first_seen_ms = Some(
            matching_first_seen_ms.map_or(record.first_seen_ms, |current| {
                current.min(record.first_seen_ms)
            }),
        );
    }
    if let Some(first_seen_ms) = matching_first_seen_ms {
        return FirstSeenCountryAssessment::AlreadySeen { first_seen_ms };
    }
    let Some(history_since_ms) = history_since_ms else {
        return FirstSeenCountryAssessment::InsufficientHistory;
    };
    if elapsed_since_ms(now_ms, history_since_ms) >= min_history_age_ms {
        FirstSeenCountryAssessment::NewCountry
    } else {
        FirstSeenCountryAssessment::InsufficientHistory
    }
}

/// Assesses a currently observed country connection. Store B is flushed before
/// review, so the first observation may already be present as a history row.
/// Such a row is still first-connection evidence only when its first-seen
/// timestamp is exactly the first-monitor-observation timestamp of the active
/// connection being assessed; an older row proves the country is not new.
pub fn assess_first_seen_country_observation<'a, I>(
    history: I,
    candidate_country: &str,
    candidate_first_observed_ms: i64,
    history_since_ms: Option<i64>,
    now_ms: i64,
    min_history_age_ms: u64,
) -> FirstSeenCountryAssessment
where
    I: IntoIterator<Item = CountryFirstSeenRecord<'a>>,
{
    match assess_first_seen_country(
        history,
        candidate_country,
        history_since_ms,
        now_ms,
        min_history_age_ms,
    ) {
        FirstSeenCountryAssessment::AlreadySeen { first_seen_ms }
            if first_seen_ms == candidate_first_observed_ms
                && history_since_ms
                    .is_some_and(|since| elapsed_since_ms(now_ms, since) >= min_history_age_ms) =>
        {
            FirstSeenCountryAssessment::NewCountry
        }
        assessment => assessment,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppDestinationRecord<'a> {
    pub app_key: &'a str,
    pub destination: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoRecordedNameCount<'a> {
    pub app_key: &'a str,
    pub destinations: Vec<&'a str>,
}

impl NoRecordedNameCount<'_> {
    pub fn count(&self) -> usize {
        self.destinations.len()
    }
}

#[derive(Default)]
struct NoRecordedNameAccumulator<'a> {
    destinations: HashMap<DestinationKey<'a>, &'a str>,
}

pub fn no_recorded_name_counts_reaching<'a, I, N>(
    entries: I,
    destinations_with_recorded_names: N,
    min_count: usize,
) -> Vec<NoRecordedNameCount<'a>>
where
    I: IntoIterator<Item = AppDestinationRecord<'a>>,
    N: IntoIterator<Item = &'a str>,
{
    let named = destinations_with_recorded_names
        .into_iter()
        .filter_map(destination_key)
        .collect::<std::collections::HashSet<_>>();
    let mut groups: HashMap<&'a str, NoRecordedNameAccumulator<'a>> = HashMap::new();
    for entry in entries {
        let Some(app_key) = trimmed_nonempty(entry.app_key) else {
            continue;
        };
        let Some(destination_key) = destination_key(entry.destination) else {
            continue;
        };
        let accumulator = groups.entry(app_key).or_default();
        if named.contains(&destination_key) {
            continue;
        }
        let destination = entry.destination.trim();
        accumulator
            .destinations
            .entry(destination_key)
            .and_modify(|representative| {
                if destination < *representative {
                    *representative = destination;
                }
            })
            .or_insert(destination);
    }

    let mut rows = groups
        .into_iter()
        .filter_map(|(app_key, accumulator)| {
            let mut destinations = accumulator.destinations.into_values().collect::<Vec<_>>();
            destinations.sort_unstable();
            (destinations.len() >= min_count).then_some(NoRecordedNameCount {
                app_key,
                destinations,
            })
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.app_key.cmp(right.app_key));
    rows
}

pub fn newly_open_ports(previous_ports: &[u16], current_ports: &[u16]) -> Vec<u16> {
    let mut new_ports = current_ports
        .iter()
        .copied()
        .filter(|port| !previous_ports.contains(port))
        .collect::<Vec<_>>();
    new_ports.sort_unstable();
    new_ports.dedup();
    new_ports
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingRuleMatchBy {
    Ip,
    Mac,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingRuleDirection {
    From,
    To,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingRuleAddressReferenceKind {
    IpMatch,
    MacSnapshotOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardingRuleAddressShape<'a> {
    pub rule_id: &'a str,
    pub device_addresses: &'a [&'a str],
    pub match_by: ForwardingRuleMatchBy,
    pub direction: ForwardingRuleDirection,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardingRuleOldAddressReference<'a> {
    pub rule_id: &'a str,
    pub stale_addresses: Vec<&'a str>,
    pub reference_kind: ForwardingRuleAddressReferenceKind,
    pub direction: ForwardingRuleDirection,
    pub enabled: bool,
    pub also_references_new_address: bool,
}

pub fn forwarding_rules_referencing_old_device_address<'a, I>(
    old_address: &str,
    new_address: &str,
    rules: I,
) -> Vec<ForwardingRuleOldAddressReference<'a>>
where
    I: IntoIterator<Item = ForwardingRuleAddressShape<'a>>,
{
    if trimmed_nonempty(old_address).is_none()
        || trimmed_nonempty(new_address).is_none()
        || same_device_address(old_address, new_address)
    {
        return Vec::new();
    }

    rules
        .into_iter()
        .filter_map(|rule| {
            let mut stale_addresses = Vec::<&'a str>::new();
            for address in rule.device_addresses {
                if same_device_address(address, old_address)
                    && !stale_addresses
                        .iter()
                        .any(|existing| same_device_address(existing, address))
                {
                    stale_addresses.push(address.trim());
                }
            }
            if stale_addresses.is_empty() {
                return None;
            }
            stale_addresses.sort_unstable();
            let also_references_new_address = rule
                .device_addresses
                .iter()
                .any(|address| same_device_address(address, new_address));
            Some(ForwardingRuleOldAddressReference {
                rule_id: rule.rule_id,
                stale_addresses,
                reference_kind: match rule.match_by {
                    ForwardingRuleMatchBy::Ip => ForwardingRuleAddressReferenceKind::IpMatch,
                    ForwardingRuleMatchBy::Mac => {
                        ForwardingRuleAddressReferenceKind::MacSnapshotOnly
                    }
                },
                direction: rule.direction,
                enabled: rule.enabled,
                also_references_new_address,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceLastSeenRecord<'a> {
    pub device_key: &'a str,
    pub last_seen_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnseenDevice<'a> {
    pub device_key: &'a str,
    pub last_seen_ms: i64,
    pub unseen_for_ms: u64,
}

pub fn devices_unseen_for_at_least<'a, I>(
    devices: I,
    now_ms: i64,
    min_unseen_ms: u64,
) -> Vec<UnseenDevice<'a>>
where
    I: IntoIterator<Item = DeviceLastSeenRecord<'a>>,
{
    let mut latest_by_device = HashMap::<&'a str, i64>::new();
    for device in devices {
        let Some(device_key) = trimmed_nonempty(device.device_key) else {
            continue;
        };
        let Some(last_seen_ms) = device.last_seen_ms else {
            continue;
        };
        latest_by_device
            .entry(device_key)
            .and_modify(|current| *current = (*current).max(last_seen_ms))
            .or_insert(last_seen_ms);
    }

    let mut rows = latest_by_device
        .into_iter()
        .filter_map(|(device_key, last_seen_ms)| {
            let unseen_for_ms = elapsed_since_ms(now_ms, last_seen_ms);
            (unseen_for_ms >= min_unseen_ms).then_some(UnseenDevice {
                device_key,
                last_seen_ms,
                unseen_for_ms,
            })
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.device_key.cmp(right.device_key));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection<'a>(
        app_key: &'a str,
        destination: &'a str,
        port: u16,
    ) -> OpenConnectionEndpoint<'a> {
        OpenConnectionEndpoint {
            app_key,
            destination,
            port,
        }
    }

    fn country<'a>(country_code: &'a str, first_seen_ms: i64) -> CountryFirstSeenRecord<'a> {
        CountryFirstSeenRecord {
            country: country_code,
            first_seen_ms,
        }
    }

    fn app_destination<'a>(app_key: &'a str, destination: &'a str) -> AppDestinationRecord<'a> {
        AppDestinationRecord {
            app_key,
            destination,
        }
    }

    fn rule_shape<'a>(
        rule_id: &'a str,
        device_addresses: &'a [&'a str],
        match_by: ForwardingRuleMatchBy,
        direction: ForwardingRuleDirection,
        enabled: bool,
    ) -> ForwardingRuleAddressShape<'a> {
        ForwardingRuleAddressShape {
            rule_id,
            device_addresses,
            match_by,
            direction,
            enabled,
        }
    }

    fn last_seen<'a>(device_key: &'a str, last_seen_ms: Option<i64>) -> DeviceLastSeenRecord<'a> {
        DeviceLastSeenRecord {
            device_key,
            last_seen_ms,
        }
    }

    #[test]
    fn long_open_detection_uses_the_exact_inclusive_duration_boundary() {
        let start = ConnectionStartTime::Known { unix_ms: 1_000 };
        assert_eq!(
            assess_long_open_connection(start, 10_999, 10_000, false),
            LongOpenConnectionAssessment::BelowThreshold { elapsed_ms: 9_999 }
        );
        assert_eq!(
            assess_long_open_connection(start, 11_000, 10_000, false),
            LongOpenConnectionAssessment::ReachesThreshold { elapsed_ms: 10_000 }
        );
        assert!(assess_long_open_connection(start, 11_001, 10_000, false).reaches_threshold());
    }

    #[test]
    fn long_open_detection_keeps_unknown_start_and_exclusion_distinct() {
        assert_eq!(
            assess_long_open_connection(ConnectionStartTime::Unknown, 11_000, 10_000, false),
            LongOpenConnectionAssessment::StartTimeUnknown
        );
        assert_eq!(
            assess_long_open_connection(ConnectionStartTime::Unknown, 11_000, 10_000, true),
            LongOpenConnectionAssessment::StartTimeUnknown
        );
        assert_eq!(
            assess_long_open_connection(
                ConnectionStartTime::Known { unix_ms: 1_000 },
                50_000,
                10_000,
                true,
            ),
            LongOpenConnectionAssessment::AlwaysConnectedExcluded
        );
    }

    #[test]
    fn long_open_detection_clamps_clock_skew_to_zero_elapsed() {
        assert_eq!(
            assess_long_open_connection(
                ConnectionStartTime::Known { unix_ms: 20_000 },
                10_000,
                0,
                false,
            ),
            LongOpenConnectionAssessment::ReachesThreshold { elapsed_ms: 0 }
        );
        assert_eq!(
            assess_long_open_connection(
                ConnectionStartTime::Known { unix_ms: 20_000 },
                10_000,
                1,
                false,
            ),
            LongOpenConnectionAssessment::BelowThreshold { elapsed_ms: 0 }
        );
    }

    #[test]
    fn timestamp_elapsed_calculation_saturates_extreme_spans() {
        assert_eq!(
            assess_long_open_connection(
                ConnectionStartTime::Known { unix_ms: i64::MIN },
                i64::MAX,
                u64::MAX,
                false,
            ),
            LongOpenConnectionAssessment::ReachesThreshold {
                elapsed_ms: u64::MAX,
            }
        );
    }

    #[test]
    fn first_country_observation_accepts_only_the_row_created_by_this_connection() {
        let history = [country("NL", 10_000)];
        assert_eq!(
            assess_first_seen_country_observation(history, "nl", 10_000, Some(0), 20_000, 5_000,),
            FirstSeenCountryAssessment::NewCountry
        );
        assert_eq!(
            assess_first_seen_country_observation(history, "nl", 11_000, Some(0), 20_000, 5_000,),
            FirstSeenCountryAssessment::AlreadySeen {
                first_seen_ms: 10_000
            }
        );
        assert_eq!(
            assess_first_seen_country_observation(
                history,
                "nl",
                10_000,
                Some(18_000),
                20_000,
                5_000,
            ),
            FirstSeenCountryAssessment::AlreadySeen {
                first_seen_ms: 10_000
            }
        );
    }

    #[test]
    fn parallel_connection_counts_use_exact_groups_and_the_inclusive_threshold() {
        let rows = parallel_connection_counts_reaching(
            [
                connection("alpha", "192.0.2.10", 443),
                connection("alpha", "192.0.2.10", 443),
                connection("alpha", "192.0.2.10", 443),
                connection("alpha", "192.0.2.10", 80),
                connection("beta", "192.0.2.10", 443),
                connection("alpha", "192.0.2.11", 443),
            ],
            3,
        );
        assert_eq!(
            rows,
            vec![ParallelConnectionCount {
                app_key: "alpha",
                destination: "192.0.2.10",
                port: 443,
                count: 3,
            }]
        );
    }

    #[test]
    fn parallel_connection_counts_canonicalise_ip_literals_but_not_application_keys() {
        let rows = parallel_connection_counts_reaching(
            [
                connection("alpha", "2001:db8::10", 443),
                connection("alpha", "2001:DB8:0:0:0:0:0:10", 443),
                connection("alpha", "2001:db8::10", 443),
                connection("Alpha", "2001:db8::10", 443),
            ],
            3,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].app_key, "alpha");
        assert_eq!(rows[0].count, 3);
    }

    #[test]
    fn parallel_connection_counts_handle_empty_and_unattributed_inputs() {
        assert!(parallel_connection_counts_reaching([], 1).is_empty());
        assert!(
            parallel_connection_counts_reaching(
                [
                    connection("", "192.0.2.10", 443),
                    connection("  ", "192.0.2.10", 443),
                    connection("alpha", "", 443),
                    connection("alpha", "  ", 443),
                ],
                1,
            )
            .is_empty()
        );
    }

    #[test]
    fn parallel_connection_counts_sort_deterministically() {
        let rows = parallel_connection_counts_reaching(
            [
                connection("beta", "192.0.2.20", 443),
                connection("alpha", "192.0.2.20", 444),
                connection("alpha", "192.0.2.10", 443),
                connection("beta", "192.0.2.20", 443),
                connection("alpha", "192.0.2.20", 444),
                connection("alpha", "192.0.2.10", 443),
            ],
            2,
        );
        assert_eq!(
            rows.iter()
                .map(|row| (row.app_key, row.destination, row.port))
                .collect::<Vec<_>>(),
            vec![
                ("alpha", "192.0.2.10", 443),
                ("alpha", "192.0.2.20", 444),
                ("beta", "192.0.2.20", 443),
            ]
        );
    }

    #[test]
    fn first_seen_country_uses_the_exact_inclusive_history_age_boundary() {
        let history = [country("US", 10)];
        assert_eq!(
            assess_first_seen_country(history, "DE", Some(1_000), 10_999, 10_000),
            FirstSeenCountryAssessment::InsufficientHistory
        );
        assert_eq!(
            assess_first_seen_country(history, "DE", Some(1_000), 11_000, 10_000),
            FirstSeenCountryAssessment::NewCountry
        );
    }

    #[test]
    fn first_seen_country_reports_insufficient_history_for_empty_or_missing_history_facts() {
        assert_eq!(
            assess_first_seen_country([], "DE", None, 11_000, 0),
            FirstSeenCountryAssessment::InsufficientHistory
        );
        assert_eq!(
            assess_first_seen_country([country("US", 10)], "DE", None, 11_000, 0),
            FirstSeenCountryAssessment::InsufficientHistory
        );
        assert_eq!(
            assess_first_seen_country([country("US", 10)], "", Some(0), 11_000, 0),
            FirstSeenCountryAssessment::InsufficientHistory
        );
    }

    #[test]
    fn first_seen_country_matches_country_codes_without_case_or_space_noise() {
        assert_eq!(
            assess_first_seen_country(
                [country("us", 200), country("US", 90)],
                " US ",
                None,
                1_000,
                60_000,
            ),
            FirstSeenCountryAssessment::AlreadySeen { first_seen_ms: 90 }
        );
    }

    #[test]
    fn no_recorded_name_counts_use_distinct_destinations_and_the_inclusive_threshold() {
        let rows = no_recorded_name_counts_reaching(
            [
                app_destination("alpha", "203.0.113.10"),
                app_destination("alpha", "203.0.113.10"),
                app_destination("alpha", "203.0.113.11"),
                app_destination("alpha", "192.0.2.20"),
                app_destination("beta", "203.0.113.12"),
            ],
            ["192.0.2.20"],
            2,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].app_key, "alpha");
        assert_eq!(rows[0].count(), 2);
        assert_eq!(rows[0].destinations, ["203.0.113.10", "203.0.113.11"]);
    }

    #[test]
    fn no_recorded_name_counts_canonicalise_ip_literals_in_the_named_set() {
        let rows = no_recorded_name_counts_reaching(
            [
                app_destination("alpha", "2001:db8::10"),
                app_destination("alpha", "203.0.113.10"),
            ],
            ["2001:DB8:0:0:0:0:0:10"],
            1,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].destinations, ["203.0.113.10"]);
    }

    #[test]
    fn no_recorded_name_counts_keep_zero_count_groups_at_a_zero_threshold() {
        let rows = no_recorded_name_counts_reaching(
            [
                app_destination("alpha", "192.0.2.20"),
                app_destination("beta", "203.0.113.10"),
            ],
            ["192.0.2.20"],
            0,
        );
        assert_eq!(
            rows.iter()
                .map(|row| (row.app_key, row.count()))
                .collect::<Vec<_>>(),
            vec![("alpha", 0), ("beta", 1)]
        );
    }

    #[test]
    fn no_recorded_name_counts_handle_empty_inputs() {
        assert!(no_recorded_name_counts_reaching([], [], 1).is_empty());
        assert!(
            no_recorded_name_counts_reaching(
                [
                    app_destination("", "203.0.113.10"),
                    app_destination("alpha", "")
                ],
                [],
                1,
            )
            .is_empty()
        );
    }

    #[test]
    fn newly_open_ports_are_sorted_unique_and_only_in_current_records() {
        assert_eq!(
            newly_open_ports(&[80, 443], &[22, 80, 22, 443, 8_080]),
            vec![22, 8_080]
        );
        assert!(newly_open_ports(&[80], &[]).is_empty());
        assert_eq!(newly_open_ports(&[], &[443, 80]), vec![80, 443]);
    }

    #[test]
    fn forwarding_rule_address_diff_reports_rule_shape_and_old_references() {
        let ip_addresses = ["192.0.2.10", "192.0.2.10", "192.0.2.20"];
        let mac_addresses = ["192.0.2.10"];
        let rows = forwarding_rules_referencing_old_device_address(
            "192.0.2.10",
            "192.0.2.20",
            [
                rule_shape(
                    "ip-rule",
                    &ip_addresses,
                    ForwardingRuleMatchBy::Ip,
                    ForwardingRuleDirection::Both,
                    false,
                ),
                rule_shape(
                    "mac-rule",
                    &mac_addresses,
                    ForwardingRuleMatchBy::Mac,
                    ForwardingRuleDirection::From,
                    true,
                ),
            ],
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].rule_id, "ip-rule");
        assert_eq!(rows[0].stale_addresses, ["192.0.2.10"]);
        assert_eq!(
            rows[0].reference_kind,
            ForwardingRuleAddressReferenceKind::IpMatch
        );
        assert_eq!(rows[0].direction, ForwardingRuleDirection::Both);
        assert!(!rows[0].enabled);
        assert!(rows[0].also_references_new_address);
        assert_eq!(rows[1].rule_id, "mac-rule");
        assert_eq!(
            rows[1].reference_kind,
            ForwardingRuleAddressReferenceKind::MacSnapshotOnly
        );
        assert!(!rows[1].also_references_new_address);
    }

    #[test]
    fn forwarding_rule_address_diff_matches_ip_literals_by_numeric_value() {
        let addresses = ["2001:DB8:0:0:0:0:0:10"];
        let rows = forwarding_rules_referencing_old_device_address(
            "2001:db8::10",
            "2001:db8::20",
            [rule_shape(
                "ipv6-rule",
                &addresses,
                ForwardingRuleMatchBy::Ip,
                ForwardingRuleDirection::To,
                true,
            )],
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].stale_addresses, ["2001:DB8:0:0:0:0:0:10"]);
    }

    #[test]
    fn forwarding_rule_address_diff_is_empty_without_a_change_or_old_reference() {
        let old_only = ["192.0.2.10"];
        let new_only = ["192.0.2.20"];
        assert!(
            forwarding_rules_referencing_old_device_address(
                "192.0.2.10",
                "192.0.2.10",
                [rule_shape(
                    "unchanged",
                    &old_only,
                    ForwardingRuleMatchBy::Ip,
                    ForwardingRuleDirection::Both,
                    true,
                )],
            )
            .is_empty()
        );
        assert!(
            forwarding_rules_referencing_old_device_address(
                "192.0.2.10",
                "192.0.2.20",
                [rule_shape(
                    "new-only",
                    &new_only,
                    ForwardingRuleMatchBy::Ip,
                    ForwardingRuleDirection::Both,
                    true,
                )],
            )
            .is_empty()
        );
        assert!(forwarding_rules_referencing_old_device_address("", "192.0.2.20", []).is_empty());
    }

    #[test]
    fn unseen_devices_use_the_exact_inclusive_duration_boundary() {
        let rows = devices_unseen_for_at_least(
            [
                last_seen("alpha", Some(1_000)),
                last_seen("beta", Some(2_000)),
                last_seen("gamma", Some(2_001)),
                last_seen("missing", None),
            ],
            12_000,
            10_000,
        );
        assert_eq!(
            rows.iter()
                .map(|row| (row.device_key, row.unseen_for_ms))
                .collect::<Vec<_>>(),
            vec![("alpha", 11_000), ("beta", 10_000)]
        );
    }

    #[test]
    fn unseen_devices_use_the_latest_duplicate_and_clamp_future_timestamps() {
        let rows = devices_unseen_for_at_least(
            [
                last_seen("alpha", Some(1_000)),
                last_seen("alpha", Some(11_000)),
                last_seen("future", Some(20_000)),
            ],
            12_000,
            1,
        );
        assert_eq!(
            rows.iter()
                .map(|row| (row.device_key, row.last_seen_ms, row.unseen_for_ms))
                .collect::<Vec<_>>(),
            vec![("alpha", 11_000, 1_000)]
        );
    }

    #[test]
    fn unseen_devices_handle_empty_inputs() {
        assert!(devices_unseen_for_at_least([], 12_000, 0).is_empty());
        assert!(devices_unseen_for_at_least([last_seen("  ", Some(0))], 12_000, 0).is_empty());
    }
}
