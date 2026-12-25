use crate::models::Connection;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

pub const ROLLING_DESTINATION_RING_ENTRIES_PER_APP: usize = 600;
pub const ROLLING_DESTINATION_MAX_APPS: usize = 300;
pub const ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS: usize = 2_000;
pub const ROLLING_BLOCKED_ATTEMPT_MINUTES: usize = 60;
const MAX_ACTIVE_INGEST_CONNECTIONS: usize = 8_192;
const MAX_DESTINATION_BYTES: usize = 253;
const MAX_APP_DISPLAY_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RollingDestinationEvent {
    timestamp_ms: i64,
    destination: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RollingDestinationApp {
    app_display: String,
    entries: VecDeque<RollingDestinationEvent>,
    last_activity_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RollingAppDestinationSummary {
    pub app_key: String,
    pub app_display: String,
    pub distinct_destinations: usize,
    pub ring_entries: usize,
    pub oldest_event_ms: Option<i64>,
    pub newest_event_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RollingWindowsSnapshot {
    pub started_ms: Option<i64>,
    pub collected_at_ms: i64,
    pub window_covered_ms: u64,
    pub active_connection_overflow_recent: bool,
    pub evicted_apps: u64,
    pub apps: BTreeMap<String, RollingAppDestinationSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ActiveRollingConnection {
    generation: u64,
    app_key: String,
}

#[derive(Clone, Debug, Default)]
pub struct AssistantRollingWindows {
    started_ms: Option<i64>,
    active_connections: HashMap<String, ActiveRollingConnection>,
    generation: u64,
    apps: HashMap<String, RollingDestinationApp>,
    last_active_overflow_ms: Option<i64>,
    evicted_apps: u64,
}

impl AssistantRollingWindows {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }

    pub fn is_empty(&self) -> bool {
        self.started_ms.is_none()
            && self.active_connections.is_empty()
            && self.apps.is_empty()
            && self.last_active_overflow_ms.is_none()
            && self.evicted_apps == 0
    }

    #[cfg(test)]
    pub(crate) fn clear_active_connections_for_hot_path_test(&mut self) {
        self.active_connections.clear();
    }

    pub fn snapshot(&self, now_ms: i64, window_ms: i64) -> RollingWindowsSnapshot {
        let window_covered_ms = self
            .started_ms
            .map(|started| now_ms.saturating_sub(started).max(0) as u64)
            .unwrap_or(0);
        let active_connection_overflow_recent = self
            .last_active_overflow_ms
            .is_some_and(|overflow| now_ms.saturating_sub(overflow) < window_ms);
        let cutoff_ms = now_ms.saturating_sub(window_ms);
        let apps = self
            .apps
            .iter()
            .map(|(app_key, app)| {
                let mut distinct = HashSet::new();
                let mut oldest_event_ms = None;
                let mut newest_event_ms = None;
                for event in &app.entries {
                    if event.timestamp_ms < cutoff_ms || event.timestamp_ms > now_ms {
                        continue;
                    }
                    distinct.insert(event.destination.as_str());
                    oldest_event_ms =
                        Some(oldest_event_ms.map_or(event.timestamp_ms, |oldest: i64| {
                            oldest.min(event.timestamp_ms)
                        }));
                    newest_event_ms =
                        Some(newest_event_ms.map_or(event.timestamp_ms, |newest: i64| {
                            newest.max(event.timestamp_ms)
                        }));
                }
                (
                    app_key.clone(),
                    RollingAppDestinationSummary {
                        app_key: app_key.clone(),
                        app_display: app.app_display.clone(),
                        distinct_destinations: distinct.len(),
                        ring_entries: app.entries.len(),
                        oldest_event_ms,
                        newest_event_ms,
                    },
                )
            })
            .collect();
        RollingWindowsSnapshot {
            started_ms: self.started_ms,
            collected_at_ms: now_ms,
            window_covered_ms,
            active_connection_overflow_recent,
            evicted_apps: self.evicted_apps,
            apps,
        }
    }
}

fn sanitize_limited(value: &str, max_bytes: usize) -> String {
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for ch in value.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if output.len() + ch.len_utf8() > max_bytes {
            break;
        }
        output.push(ch);
    }
    output
}

fn exact_destination(conn: &Connection) -> Option<String> {
    let mut host_bytes = [0_u8; MAX_DESTINATION_BYTES];
    let mut host_len = 0_usize;
    for ch in conn.remote_host.trim().chars() {
        if ch.is_control() {
            continue;
        }
        let len = ch.len_utf8();
        if host_len + len > host_bytes.len() {
            break;
        }
        ch.encode_utf8(&mut host_bytes[host_len..]);
        host_len += len;
    }
    let host = std::str::from_utf8(&host_bytes[..host_len]).unwrap_or("");
    if !host.is_empty() && host != "-" {
        let fast_ascii = !host.ends_with('.')
            && host.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'.' | b'_')
            });
        let mut normalized = if fast_ascii {
            host.to_string()
        } else {
            crate::identify::normalize_domain(host)
        };
        if normalized.len() > MAX_DESTINATION_BYTES {
            let mut end = MAX_DESTINATION_BYTES;
            while !normalized.is_char_boundary(end) {
                end -= 1;
            }
            normalized.truncate(end);
        }
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    match conn.remote_ip.trim().parse::<IpAddr>() {
        Ok(address) if !address.is_unspecified() => Some(address.to_string()),
        _ => None,
    }
}

fn exact_app_display(conn: &Connection) -> String {
    let display = sanitize_limited(&conn.app, MAX_APP_DISPLAY_BYTES);
    if !display.is_empty() {
        return display;
    }
    sanitize_limited(
        conn.exe
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default(),
        MAX_APP_DISPLAY_BYTES,
    )
}

fn evict_least_recent_app(
    apps: &mut HashMap<String, RollingDestinationApp>,
    evicted_apps: &mut u64,
) -> bool {
    let Some(oldest_key) = apps
        .iter()
        .min_by(|(left_key, left), (right_key, right)| {
            left.last_activity_ms
                .cmp(&right.last_activity_ms)
                .then_with(|| left_key.cmp(right_key))
        })
        .map(|(key, _)| key.clone())
    else {
        return false;
    };
    apps.remove(&oldest_key);
    *evicted_apps = evicted_apps.saturating_add(1);
    true
}

fn enforce_app_cap(apps: &mut HashMap<String, RollingDestinationApp>, evicted_apps: &mut u64) {
    while apps.len() > ROLLING_DESTINATION_MAX_APPS && evict_least_recent_app(apps, evicted_apps) {}
}

pub fn observe_connections<'conn, FirstSeen, Connections>(
    windows: &mut AssistantRollingWindows,
    connections: Connections,
    learn_enabled: bool,
    first_seen_unix: FirstSeen,
    now_ms: i64,
) where
    FirstSeen: Fn(&str) -> Option<i64>,
    Connections: IntoIterator<Item = &'conn Connection>,
{
    if !learn_enabled {
        windows.clear();
        return;
    }
    if windows.started_ms.is_none() {
        windows.started_ms = Some(now_ms.max(0));
    }
    windows.generation = windows.generation.wrapping_add(1);
    if windows.generation == 0 {
        windows.generation = 1;
        windows.active_connections.clear();
    }
    let generation = windows.generation;
    for conn in connections {
        if conn.key.is_empty() || conn.remote_port == 0 || conn.state.eq_ignore_ascii_case("LISTEN")
        {
            continue;
        }
        if let Some(active) = windows.active_connections.get_mut(conn.key.as_str()) {
            active.generation = generation;
            if let Some(app) = windows.apps.get_mut(active.app_key.as_str()) {
                app.last_activity_ms = now_ms;
            }
            continue;
        }
        if windows.active_connections.len() >= MAX_ACTIVE_INGEST_CONNECTIONS {
            windows.last_active_overflow_ms = Some(now_ms);
            continue;
        }
        let Some(destination) = exact_destination(conn) else {
            continue;
        };
        let app_key = crate::scorecard::app_key(conn);
        if app_key.is_empty() {
            continue;
        }
        let first_seen_ms = first_seen_unix(&conn.key)
            .map(|seconds| seconds.max(0).saturating_mul(1000))
            .unwrap_or_else(|| now_ms.max(0))
            .min(now_ms.max(0));
        windows.active_connections.insert(
            conn.key.clone(),
            ActiveRollingConnection {
                generation,
                app_key: app_key.clone(),
            },
        );
        let app_exists = windows.apps.contains_key(app_key.as_str());
        if !app_exists && windows.apps.len() >= ROLLING_DESTINATION_MAX_APPS {
            evict_least_recent_app(&mut windows.apps, &mut windows.evicted_apps);
        }
        if !app_exists && windows.apps.len() >= ROLLING_DESTINATION_MAX_APPS {
            windows.active_connections.remove(conn.key.as_str());
            continue;
        }
        let app = windows.apps.entry(app_key).or_default();
        if app.app_display.is_empty() {
            app.app_display = exact_app_display(conn);
        }
        if app.entries.len() >= ROLLING_DESTINATION_RING_ENTRIES_PER_APP {
            app.entries.pop_front();
        }
        app.entries.push_back(RollingDestinationEvent {
            timestamp_ms: first_seen_ms,
            destination,
        });
        app.last_activity_ms = now_ms;
    }
    windows
        .active_connections
        .retain(|_, active| active.generation == generation);
    enforce_app_cap(&mut windows.apps, &mut windows.evicted_apps);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockedAttemptWindow {
    counts: [u32; ROLLING_BLOCKED_ATTEMPT_MINUTES],
    bucket_minutes: [i64; ROLLING_BLOCKED_ATTEMPT_MINUTES],
    last_activity_ms: i64,
}

impl Default for BlockedAttemptWindow {
    fn default() -> Self {
        Self {
            counts: [0; ROLLING_BLOCKED_ATTEMPT_MINUTES],
            bucket_minutes: [i64::MIN; ROLLING_BLOCKED_ATTEMPT_MINUTES],
            last_activity_ms: 0,
        }
    }
}

impl BlockedAttemptWindow {
    fn record(&mut self, timestamp_ms: i64) {
        let minute = timestamp_ms.max(0).div_euclid(60_000);
        let index = minute.rem_euclid(ROLLING_BLOCKED_ATTEMPT_MINUTES as i64) as usize;
        if self.bucket_minutes[index] != minute {
            self.bucket_minutes[index] = minute;
            self.counts[index] = 0;
        }
        self.counts[index] = self.counts[index].saturating_add(1);
        self.last_activity_ms = self.last_activity_ms.max(timestamp_ms);
    }

    fn count(&self, now_ms: i64) -> u64 {
        let current_minute = now_ms.max(0).div_euclid(60_000);
        let mut total = 0_u64;
        for index in 0..ROLLING_BLOCKED_ATTEMPT_MINUTES {
            let minute = self.bucket_minutes[index];
            if minute != i64::MIN
                && minute <= current_minute
                && current_minute.saturating_sub(minute) < ROLLING_BLOCKED_ATTEMPT_MINUTES as i64
            {
                total = total.saturating_add(u64::from(self.counts[index]));
            }
        }
        total
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockedAttemptPairSummary {
    pub app_key: String,
    pub destination: String,
    pub count: u64,
    pub last_activity_ms: i64,
}

#[derive(Clone, Debug, Default)]
pub struct BlockedAttemptWindows {
    started_ms: Option<i64>,
    pairs: HashMap<String, HashMap<String, BlockedAttemptWindow>>,
    pair_count: usize,
    evicted_pairs: u64,
}

fn bounded_key<'a>(value: &'a str, max_bytes: usize) -> Option<Cow<'a, str>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes && trimmed.chars().all(|ch| !ch.is_control()) {
        return Some(Cow::Borrowed(trimmed));
    }
    let sanitized = sanitize_limited(trimmed, max_bytes);
    (!sanitized.is_empty()).then_some(Cow::Owned(sanitized))
}

impl BlockedAttemptWindows {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }

    pub fn started_ms(&self) -> Option<i64> {
        self.started_ms
    }

    pub fn pair_count(&self) -> usize {
        self.pair_count
    }

    pub fn evicted_pairs(&self) -> u64 {
        self.evicted_pairs
    }

    fn evict_least_recent_pair(&mut self) -> bool {
        let Some((app_key, destination)) = self
            .pairs
            .iter()
            .flat_map(|(app_key, destinations)| {
                destinations
                    .iter()
                    .map(move |(destination, window)| (app_key, destination, window))
            })
            .min_by(
                |(left_app, left_destination, left), (right_app, right_destination, right)| {
                    left.last_activity_ms
                        .cmp(&right.last_activity_ms)
                        .then_with(|| left_app.cmp(right_app))
                        .then_with(|| left_destination.cmp(right_destination))
                },
            )
            .map(|(app_key, destination, _)| (app_key.clone(), destination.clone()))
        else {
            return false;
        };
        if let Some(destinations) = self.pairs.get_mut(app_key.as_str()) {
            destinations.remove(destination.as_str());
            if destinations.is_empty() {
                self.pairs.remove(app_key.as_str());
            }
        }
        self.pair_count = self.pair_count.saturating_sub(1);
        self.evicted_pairs = self.evicted_pairs.saturating_add(1);
        true
    }

    pub fn record_blocked_attempt(
        &mut self,
        app_key: &str,
        destination: &str,
        timestamp_ms: i64,
    ) -> bool {
        let Some(app_key) = bounded_key(app_key, 253) else {
            return false;
        };
        let Some(destination) = bounded_key(destination, MAX_DESTINATION_BYTES) else {
            return false;
        };
        if self.started_ms.is_none() {
            self.started_ms = Some(timestamp_ms.max(0));
        }
        let pair_exists = self
            .pairs
            .get(app_key.as_ref())
            .is_some_and(|destinations| destinations.contains_key(destination.as_ref()));
        if pair_exists {
            let window = self
                .pairs
                .get_mut(app_key.as_ref())
                .and_then(|destinations| destinations.get_mut(destination.as_ref()))
                .expect("blocked-attempt pair exists after lookup");
            window.record(timestamp_ms);
            return true;
        }
        while self.pair_count >= ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS && self.evict_least_recent_pair()
        {
        }
        if self.pair_count >= ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS {
            return false;
        }
        self.pair_count = self.pair_count.saturating_add(1);
        let window = self
            .pairs
            .entry(app_key.into_owned())
            .or_default()
            .entry(destination.into_owned())
            .or_default();
        window.record(timestamp_ms);
        true
    }

    pub fn count(&self, app_key: &str, destination: &str, now_ms: i64) -> u64 {
        let Some(app_key) = bounded_key(app_key, 253) else {
            return 0;
        };
        let Some(destination) = bounded_key(destination, MAX_DESTINATION_BYTES) else {
            return 0;
        };
        self.pairs
            .get(app_key.as_ref())
            .and_then(|destinations| destinations.get(destination.as_ref()))
            .map_or(0, |window| window.count(now_ms))
    }

    pub fn window_covered_ms(&self, now_ms: i64) -> u64 {
        self.started_ms
            .map(|started| now_ms.saturating_sub(started).max(0) as u64)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_MS: i64 = 1_700_000_000_000;

    fn connection(key: &str, exe: &str, host: &str, remote_ip: &str) -> Connection {
        Connection {
            key: key.into(),
            app: "Example App".into(),
            exe: exe.into(),
            pid: 42,
            proto: "tcp".into(),
            local_ip: "192.168.1.10".into(),
            local_port: 50_000,
            remote_ip: remote_ip.into(),
            remote_port: 443,
            remote_host: host.into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: "https".into(),
            service_category: "web".into(),
        }
    }

    #[test]
    fn destination_window_counts_distinct_hosts_only_inside_ten_minutes() {
        let mut windows = AssistantRollingWindows::new();
        let rows = vec![
            connection("old", "/opt/example", "old.example.com", "192.0.2.10"),
            connection("one", "/opt/example", "one.example.com", "192.0.2.11"),
            connection("two", "/opt/example", "two.example.com", "192.0.2.12"),
            connection("repeat", "/opt/example", "one.example.com", "192.0.2.11"),
        ];
        observe_connections(
            &mut windows,
            &rows[..1],
            true,
            |_| Some((BASE_MS - 600_001) / 1000),
            BASE_MS - 1,
        );
        observe_connections(
            &mut windows,
            &rows[1..],
            true,
            |_| Some((BASE_MS - 60_000) / 1000),
            BASE_MS,
        );
        let snapshot = windows.snapshot(BASE_MS, 600_000);
        let app = snapshot.apps.get("example").expect("app row exists");
        assert_eq!(app.distinct_destinations, 2);
        assert_eq!(app.ring_entries, 4);
        assert_eq!(snapshot.window_covered_ms, 1);
    }

    #[test]
    fn exact_ip_is_used_when_no_hostname_exists() {
        let mut windows = AssistantRollingWindows::new();
        let conn = connection("ip", "/opt/example", "", "2001:db8::10");
        observe_connections(
            &mut windows,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS,
        );
        let snapshot = windows.snapshot(BASE_MS, 600_000);
        assert_eq!(snapshot.apps["example"].distinct_destinations, 1);
        assert_eq!(snapshot.apps["example"].newest_event_ms, Some(BASE_MS));
    }

    #[test]
    fn destination_ring_is_capped_at_six_hundred_entries_per_app() {
        let mut windows = AssistantRollingWindows::new();
        for round in 0..10 {
            let rows = (0..70)
                .map(|index| {
                    connection(
                        &format!("conn-{round}-{index}"),
                        "/opt/example",
                        &format!("host-{round}-{index}.example.com"),
                        "192.0.2.10",
                    )
                })
                .collect::<Vec<_>>();
            observe_connections(
                &mut windows,
                &rows,
                true,
                |_| Some(BASE_MS / 1000),
                BASE_MS + round,
            );
        }
        let snapshot = windows.snapshot(BASE_MS + 10, 600_000);
        assert_eq!(snapshot.apps["example"].ring_entries, 600);
    }

    #[test]
    fn least_recently_active_app_is_evicted_at_three_hundred_apps() {
        let mut windows = AssistantRollingWindows::new();
        for index in 0..ROLLING_DESTINATION_MAX_APPS {
            let rows = vec![connection(
                &format!("conn-{index}"),
                &format!("/opt/app{index}"),
                "host.example.com",
                "192.0.2.10",
            )];
            observe_connections(
                &mut windows,
                &rows,
                true,
                |_| Some(BASE_MS / 1000),
                BASE_MS + index as i64,
            );
        }
        let refresh = vec![connection(
            "conn-0",
            "/opt/app0",
            "host.example.com",
            "192.0.2.10",
        )];
        observe_connections(
            &mut windows,
            &refresh,
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + 1_000,
        );
        let added = vec![connection(
            "conn-new",
            "/opt/newapp",
            "host.example.com",
            "192.0.2.10",
        )];
        observe_connections(
            &mut windows,
            &added,
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + 1_001,
        );
        let snapshot = windows.snapshot(BASE_MS + 1_001, 600_000);
        assert_eq!(snapshot.apps.len(), ROLLING_DESTINATION_MAX_APPS);
        assert!(snapshot.apps.contains_key("app0"));
        assert!(!snapshot.apps.contains_key("app1"));
        assert!(snapshot.apps.contains_key("newapp"));
        assert_eq!(snapshot.evicted_apps, 1);
    }

    #[test]
    fn active_connection_overflow_is_explicit_and_expires_after_the_window() {
        let mut windows = AssistantRollingWindows::new();
        let rows = (0..=MAX_ACTIVE_INGEST_CONNECTIONS)
            .map(|index| {
                connection(
                    &format!("overflow-{index}"),
                    "/opt/example",
                    &format!("host-{index}.example.com"),
                    "192.0.2.10",
                )
            })
            .collect::<Vec<_>>();
        observe_connections(&mut windows, &rows, true, |_| Some(BASE_MS / 1000), BASE_MS);
        assert!(
            windows
                .snapshot(BASE_MS, 600_000)
                .active_connection_overflow_recent
        );
        assert!(
            !windows
                .snapshot(BASE_MS + 600_000, 600_000)
                .active_connection_overflow_recent
        );
    }

    #[test]
    fn learning_off_clears_destination_and_blocked_windows() {
        let mut windows = AssistantRollingWindows::new();
        let conn = connection("conn", "/opt/example", "host.example.com", "192.0.2.10");
        observe_connections(
            &mut windows,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS,
        );
        assert!(!windows.is_empty());
        observe_connections(
            &mut windows,
            std::slice::from_ref(&conn),
            false,
            |_| Some(BASE_MS / 1000),
            BASE_MS + 1_000,
        );
        assert!(windows.is_empty());

        let mut blocked = BlockedAttemptWindows::new();
        assert!(blocked.record_blocked_attempt("example", "host.example.com", BASE_MS));
        blocked.clear();
        assert_eq!(blocked.started_ms(), None);
        assert_eq!(blocked.pair_count(), 0);
    }

    #[test]
    fn restart_honesty_starts_with_zero_coverage_after_clear() {
        let mut windows = AssistantRollingWindows::new();
        let conn = connection("conn", "/opt/example", "host.example.com", "192.0.2.10");
        observe_connections(
            &mut windows,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS,
        );
        assert_eq!(
            windows
                .snapshot(BASE_MS + 599_999, 600_000)
                .window_covered_ms,
            599_999
        );
        windows.clear();
        observe_connections(
            &mut windows,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + 600_000,
        );
        assert_eq!(
            windows
                .snapshot(BASE_MS + 600_000, 600_000)
                .window_covered_ms,
            0
        );
    }

    #[test]
    fn blocked_window_counts_exact_sixty_one_minute_buckets() {
        let mut windows = BlockedAttemptWindows::new();
        windows.record_blocked_attempt("example", "host.example.com", BASE_MS - 3_600_001);
        for index in 0..20 {
            assert!(windows.record_blocked_attempt(
                "example",
                "host.example.com",
                BASE_MS - index * 1_000
            ));
        }
        assert_eq!(windows.count("example", "host.example.com", BASE_MS), 20);
        assert_eq!(windows.count("example", "other.example.com", BASE_MS), 0);
        assert_eq!(windows.window_covered_ms(BASE_MS), 3_600_001);
    }

    #[test]
    fn blocked_window_evicts_least_recent_pair_at_two_thousand_pairs() {
        let mut windows = BlockedAttemptWindows::new();
        for index in 0..ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS {
            assert!(windows.record_blocked_attempt(
                &format!("app{index}"),
                "host.example.com",
                BASE_MS + index as i64,
            ));
        }
        assert!(windows.record_blocked_attempt("app0", "host.example.com", BASE_MS + 10_000));
        assert!(windows.record_blocked_attempt("newapp", "host.example.com", BASE_MS + 10_001));
        assert_eq!(windows.pair_count(), ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS);
        assert_eq!(windows.evicted_pairs(), 1);
        assert!(windows.count("app0", "host.example.com", BASE_MS + 10_001) >= 1);
        assert_eq!(
            windows.count("app1", "host.example.com", BASE_MS + 10_001),
            0
        );
    }
}
