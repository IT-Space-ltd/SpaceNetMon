use crate::models::{BlacklistEntry, Connection};
use fst::Map;
use ipnet::IpNet;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

pub type ParsedIndicator = (&'static str, String);

/// Source/list metadata for one canonical synchronized threat indicator. The
/// row ids support batched usage accounting and the source labels explain the
/// exact list evidence. This type lives in the Slint-independent library so
/// deterministic assistant ingestion can consume it without depending on the
/// binary-only firewall UI module.
#[derive(Clone, Debug, Default)]
pub struct ThreatIndicatorInfo {
    pub row_ids: Vec<i64>,
    pub sources: Vec<Arc<str>>,
}

pub type ThreatIndicatorSourceMap = HashMap<(String, String), ThreatIndicatorInfo>;

#[derive(Default)]
pub struct IndicatorParser {
    seen: HashSet<(&'static str, String)>,
}

impl IndicatorParser {
    pub fn parse_line(&mut self, original_line: &str, output: &mut Vec<ParsedIndicator>) {
        self.parse_line_inner(original_line, output, true);
    }

    pub fn parse_line_unduplicated(
        &mut self,
        original_line: &str,
        output: &mut Vec<ParsedIndicator>,
    ) {
        self.parse_line_inner(original_line, output, false);
    }

    fn parse_line_inner(
        &mut self,
        original_line: &str,
        output: &mut Vec<ParsedIndicator>,
        deduplicate: bool,
    ) {
        let line = original_line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with("//") {
            return;
        }
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            return;
        };
        if first.parse::<IpAddr>().is_ok()
            && let Some(second) = parts.next()
        {
            self.parse_candidate(second, output, deduplicate);
            for candidate in parts {
                self.parse_candidate(candidate, output, deduplicate);
            }
        } else {
            self.parse_candidate(first, output, deduplicate);
        }
    }

    fn parse_candidate(
        &mut self,
        candidate: &str,
        output: &mut Vec<ParsedIndicator>,
        deduplicate: bool,
    ) {
        let candidate = normalize_indicator_candidate(candidate);
        if candidate.is_empty() || candidate.as_ref() == "localhost" {
            return;
        }
        let Some((kind, value)) = classify_indicator(candidate.as_ref()) else {
            return;
        };
        if !deduplicate || self.seen.insert((kind, value.clone())) {
            output.push((kind, value));
        }
    }
}

pub fn parse_indicators(text: &str) -> Vec<(String, String)> {
    let mut output = Vec::new();
    let mut parsed = Vec::new();
    let mut parser = IndicatorParser::default();
    for line in text.lines() {
        parser.parse_line(line, &mut parsed);
        output.extend(
            parsed
                .drain(..)
                .map(|(kind, value)| (kind.to_string(), value)),
        );
    }
    output
}

fn normalize_indicator_candidate(value: &str) -> Cow<'_, str> {
    let mut value = value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .trim_start_matches("||")
        .trim_end_matches('^');
    if let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        value = authority.rsplit('@').next().unwrap_or_default();
    }
    if let Some((host, _port)) = value.rsplit_once(':')
        && !host.contains(':')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.contains('.')
    {
        value = host;
    }
    let value = value.trim_matches(|c| c == '"' || c == '\'' || c == '%');
    if value.is_ascii() && !value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(value.to_lowercase())
    }
}

fn classify_indicator(value: &str) -> Option<ParsedIndicator> {
    if let Ok(network) = value.parse::<IpNet>() {
        return Some(("cidr", network.to_string()));
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(("ip", ip.to_string()));
    }
    if let Some((host, port)) = parse_ip_port(value) {
        return Some((
            "ipport",
            if host.is_ipv6() {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            },
        ));
    }
    let valid_domain = value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.len() <= 253;
    valid_domain.then(|| ("domain", value.to_string()))
}

fn parse_ip_port(value: &str) -> Option<(IpAddr, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return host.parse::<IpAddr>().ok().zip(port.parse::<u16>().ok());
    }
    let (host, port) = value.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    host.parse::<IpAddr>().ok().zip(port.parse::<u16>().ok())
}

/// Canonical enforcement-snapshot form of a numeric indicator, matching the
/// values the daemon synchronizes and reports hits with. A stored row value
/// can differ textually (a non-truncated CIDR keeps its host bits, a /32
/// CIDR keeps its suffix), so kernel-attributed hits must be mapped through
/// this canonicalization instead of a raw text comparison.
pub fn threat_indicator_key(kind: &str, value: &str) -> Option<String> {
    match kind {
        "ip" => value.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string()),
        "cidr" => snm_core::normalize_threat_cidr(value).ok(),
        "ipport" => snm_core::parse_threat_ipport(value).ok().map(|(ip, port)| {
            if ip.is_ipv6() {
                format!("[{ip}]:{port}")
            } else {
                format!("{ip}:{port}")
            }
        }),
        _ => None,
    }
}

/// Compiled in-memory indicator index. The raw blacklist can contain
/// hundreds of thousands of domains; scanning it once per connection is not
/// viable, so exact addresses are hash-indexed and domains use a compressed
/// finite-state index. Only CIDRs use a small linear fallback. Source strings
/// are interned because feed rows share one long source URL.
#[derive(Default)]
pub struct BlacklistMatcher {
    domains: Map<Vec<u8>>,
    domain_meta: Vec<MatchMeta>,
    pending_domains: Vec<(String, MatchMeta)>,
    ips: HashMap<IpAddr, MatchMeta>,
    ipports: HashMap<(IpAddr, u16), MatchMeta>,
    cidrs: Vec<(IpNet, MatchMeta)>,
    sources: HashMap<String, Arc<str>>,
    source_ranges: Vec<(i64, i64, Arc<str>)>,
}

#[derive(Clone)]
struct MatchMeta {
    id: i64,
}

pub struct BlacklistMatch {
    pub id: i64,
    pub kind: &'static str,
    pub value: String,
    pub source: String,
}

impl BlacklistMatcher {
    #[cfg(test)]
    pub fn compile(entries: &[BlacklistEntry]) -> Self {
        let mut matcher = Self::default();
        for entry in entries {
            matcher.add_entry(entry.clone());
        }
        matcher.finish()
    }

    pub fn finish(mut self) -> Self {
        self.pending_domains
            .sort_unstable_by(|(value_a, meta_a), (value_b, meta_b)| {
                value_a.cmp(value_b).then_with(|| meta_a.id.cmp(&meta_b.id))
            });
        self.pending_domains
            .dedup_by(|next, previous| next.0 == previous.0);
        self.pending_domains.shrink_to_fit();

        let mut domain_meta = Vec::with_capacity(self.pending_domains.len());
        let mut builder = fst::MapBuilder::memory();
        let mut valid = true;
        for (value, meta) in std::mem::take(&mut self.pending_domains) {
            let index = domain_meta.len() as u64;
            domain_meta.push(meta);
            if builder.insert(value, index).is_err() {
                valid = false;
                break;
            }
        }
        if valid {
            domain_meta.shrink_to_fit();
            self.domain_meta = domain_meta;
            self.domains = builder.into_map();
        }
        self
    }

    /// Add one row incrementally. Database row ids define priority, so callers
    /// must stream rows in ascending id order just as the database returns them.
    /// Consuming the row lets already-normalized feed domains move into the
    /// pending index without copying hundreds of thousands of strings.
    pub fn add_entry(&mut self, entry: BlacklistEntry) {
        if !entry.enabled {
            return;
        }
        self.record_source(entry.id, &entry.source);
        let meta = MatchMeta { id: entry.id };
        match entry.kind.as_str() {
            "domain" => {
                let value = normalize_domain_owned(entry.value);
                if !value.is_empty() {
                    self.pending_domains.push((value, meta));
                }
            }
            "ip" => {
                if let Ok(ip) = entry.value.parse::<IpAddr>() {
                    self.ips.entry(ip).or_insert(meta);
                }
            }
            "ipport" => {
                if let Some(key) = parse_ip_port(&entry.value) {
                    self.ipports.entry(key).or_insert(meta);
                }
            }
            "cidr" => {
                if let Ok(network) = entry.value.parse::<IpNet>() {
                    self.cidrs.push((network, meta));
                }
            }
            _ => {}
        }
    }

    fn record_source(&mut self, id: i64, source: &str) {
        let interned = if let Some(existing) = self.sources.get(source) {
            Arc::clone(existing)
        } else {
            let interned: Arc<str> = Arc::from(source);
            self.sources
                .insert(source.to_string(), Arc::clone(&interned));
            interned
        };
        if let Some((_, end, range_source)) = self.source_ranges.last_mut()
            && id > *end
            && Arc::ptr_eq(range_source, &interned)
        {
            *end = id;
            return;
        }
        self.source_ranges.push((id, id, interned));
    }

    fn source_for_id(&self, id: i64) -> &str {
        self.source_ranges
            .binary_search_by(|(start, end, _)| {
                if id < *start {
                    std::cmp::Ordering::Greater
                } else if id > *end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()
            .and_then(|index| self.source_ranges.get(index))
            .map(|(_, _, source)| source.as_ref())
            .unwrap_or_default()
    }

    fn make_match(&self, kind: &'static str, value: &str, meta: &MatchMeta) -> BlacklistMatch {
        BlacklistMatch {
            id: meta.id,
            kind,
            value: value.to_string(),
            source: self.source_for_id(meta.id).to_string(),
        }
    }

    /// Return the source of the first numeric IP/IP:port/CIDR match in
    /// original blacklist order. Connection classification otherwise returns
    /// one best row across all indicator kinds; the assistant's exact IP-hit
    /// counters must not lose numeric evidence merely because a lower-id
    /// domain row also matches. This borrowed-source form avoids adding a
    /// per-connection allocation to the alert hot path.
    pub fn network_match_source(&self, conn: &Connection) -> Option<&str> {
        let Ok(ip) = conn.remote_ip.parse::<IpAddr>() else {
            return None;
        };
        let mut best: Option<i64> = None;
        let mut consider = |id: i64| {
            if best.is_none_or(|current_id| id < current_id) {
                best = Some(id);
            }
        };
        if let Some(meta) = self.ips.get(&ip) {
            consider(meta.id);
        }
        if let Some(meta) = self.ipports.get(&(ip, conn.remote_port)) {
            consider(meta.id);
        }
        for (network, meta) in &self.cidrs {
            if network.contains(&ip) {
                consider(meta.id);
            }
        }
        best.map(|id| self.source_for_id(id))
    }

    /// Return the first matching row in original blacklist order.
    pub fn match_entry(&self, conn: &Connection) -> Option<BlacklistMatch> {
        #[derive(Clone)]
        enum Hit {
            Domain(String, MatchMeta),
            Ip(String, MatchMeta),
            IpPort(String, MatchMeta),
            Cidr(String, MatchMeta),
        }
        impl Hit {
            fn id(&self) -> i64 {
                match self {
                    Self::Domain(_, meta)
                    | Self::Ip(_, meta)
                    | Self::IpPort(_, meta)
                    | Self::Cidr(_, meta) => meta.id,
                }
            }
            fn finish(self, matcher: &BlacklistMatcher) -> BlacklistMatch {
                match self {
                    Self::Domain(value, meta) => matcher.make_match("domain", &value, &meta),
                    Self::Ip(value, meta) => matcher.make_match("ip", &value, &meta),
                    Self::IpPort(value, meta) => matcher.make_match("ipport", &value, &meta),
                    Self::Cidr(value, meta) => matcher.make_match("cidr", &value, &meta),
                }
            }
        }

        let mut best: Option<Hit> = None;
        let mut consider = |hit: Hit| {
            if best.as_ref().is_none_or(|current| hit.id() < current.id()) {
                best = Some(hit);
            }
        };

        let host = normalize_domain(&conn.remote_host);
        if !host.is_empty() {
            let mut suffix = host.as_str();
            loop {
                if let Some(index) = self.domains.get(suffix)
                    && let Some(meta) = self.domain_meta.get(index as usize)
                {
                    consider(Hit::Domain(suffix.to_string(), meta.clone()));
                }
                let Some(dot) = suffix.find('.') else {
                    break;
                };
                suffix = &suffix[dot + 1..];
                if suffix.is_empty() {
                    break;
                }
            }
        }

        if let Ok(ip) = conn.remote_ip.parse::<IpAddr>() {
            if let Some(meta) = self.ips.get(&ip) {
                consider(Hit::Ip(ip.to_string(), meta.clone()));
            }
            if let Some(meta) = self.ipports.get(&(ip, conn.remote_port)) {
                let value = if ip.is_ipv6() {
                    format!("[{ip}]:{}", conn.remote_port)
                } else {
                    format!("{ip}:{}", conn.remote_port)
                };
                consider(Hit::IpPort(value, meta.clone()));
            }
            for (network, meta) in &self.cidrs {
                if network.contains(&ip) {
                    consider(Hit::Cidr(network.to_string(), meta.clone()));
                }
            }
        }
        best.map(|hit| hit.finish(self))
    }
}

fn normalize_domain(value: &str) -> String {
    value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_lowercase()
}

fn normalize_domain_owned(value: String) -> String {
    let normalized = value.trim().trim_end_matches('.').trim_start_matches("*.");
    let already_lowercase = if normalized.is_ascii() {
        !normalized.bytes().any(|byte| byte.is_ascii_uppercase())
    } else {
        normalized.chars().all(|ch| {
            let mut lowercase = ch.to_lowercase();
            lowercase.next() == Some(ch) && lowercase.next().is_none()
        })
    };
    let already_normalized = normalized.len() == value.len() && already_lowercase;
    if already_normalized {
        value
    } else {
        normalized.to_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_blocklist_forms() {
        let parsed = parse_indicators(
            "# comment\n0.0.0.0 ads.example\n1.2.3.4\n192.0.2.0/24\n[2001:db8::1]:443\nexample.org\n",
        );
        assert!(parsed.contains(&("domain".into(), "ads.example".into())));
        assert!(parsed.contains(&("ip".into(), "1.2.3.4".into())));
        assert!(parsed.contains(&("cidr".into(), "192.0.2.0/24".into())));
        assert!(parsed.contains(&("ipport".into(), "[2001:db8::1]:443".into())));
        assert!(parsed.contains(&("domain".into(), "example.org".into())));
        let urls = parse_indicators("https://sub.example.com/path?q=1\nhttp://192.0.2.8:8080/x\n");
        assert!(urls.contains(&("domain".into(), "sub.example.com".into())));
    }

    #[test]
    fn indicator_parser_deduplicates_canonical_rows() {
        let parsed =
            parse_indicators("Example.COM\nexample.com\n*.example.com\n192.0.2.8\n192.0.2.8\n");
        assert_eq!(
            parsed,
            vec![
                ("domain".to_string(), "example.com".to_string()),
                ("ip".to_string(), "192.0.2.8".to_string()),
            ]
        );
    }

    #[test]
    fn matches_domain_ip_cidr_and_ipport() {
        let conn = Connection {
            key: "test".into(),
            app: "app".into(),
            exe: "app".into(),
            pid: 1,
            proto: "TCP".into(),
            local_ip: "192.0.2.2".into(),
            local_port: 10000,
            remote_ip: "192.0.2.8".into(),
            remote_port: 8080,
            remote_host: "sub.example.com".into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: "http".into(),
            service_category: "web".into(),
        };
        let entry = |kind: &str, value: &str| BlacklistEntry {
            id: 1,
            kind: kind.into(),
            value: value.into(),
            source: "test".into(),
            enabled: true,
            usage_count: 0,
            last_used: 0,
        };
        for (kind, value, expected) in [
            ("domain", "example.com", true),
            ("ip", "192.0.2.8", true),
            ("cidr", "192.0.2.0/24", true),
            ("ipport", "192.0.2.8:8080", true),
            ("ipport", "192.0.2.8:443", false),
        ] {
            let entries = vec![entry(kind, value)];
            let matcher = BlacklistMatcher::compile(&entries);
            assert_eq!(matcher.match_entry(&conn).is_some(), expected);
        }
    }
    #[test]
    fn parser_accepts_adblock_domain_and_underscore_forms() {
        let parsed = parse_indicators(
            "||ads.example^
under_score.example
",
        );
        assert_eq!(
            parsed,
            vec![
                ("domain".to_string(), "ads.example".to_string()),
                ("domain".to_string(), "under_score.example".to_string()),
            ]
        );
    }

    #[test]
    fn compiled_matcher_preserves_original_row_priority_across_kinds() {
        let conn = Connection {
            key: "test".into(),
            app: "app".into(),
            exe: "app".into(),
            pid: 1,
            proto: "TCP".into(),
            local_ip: "192.0.2.2".into(),
            local_port: 10000,
            remote_ip: "192.0.2.8".into(),
            remote_port: 443,
            remote_host: "sub.example.com".into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: "https".into(),
            service_category: "web".into(),
        };
        let entry = |id: i64, kind: &str, value: &str| BlacklistEntry {
            id,
            kind: kind.into(),
            value: value.into(),
            source: "test".into(),
            enabled: true,
            usage_count: 0,
            last_used: 0,
        };
        // Rows are streamed from the database in ascending id order; the first
        // row in that original order must win when several kinds match.
        let entries = vec![
            entry(3, "domain", "example.com"),
            entry(7, "ip", "192.0.2.8"),
        ];
        let matcher = BlacklistMatcher::compile(&entries);
        let hit = matcher
            .match_entry(&conn)
            .expect("domain and IP both match");
        assert_eq!(hit.id, 3);
        assert_eq!(hit.kind, "domain");
        assert_eq!(
            matcher.network_match_source(&conn),
            Some("test"),
            "numeric IP evidence remains visible behind a domain match"
        );
    }

    #[test]
    fn matcher_reports_first_duplicate_rows_compressed_source() {
        let entry = |id: i64, source: &str| BlacklistEntry {
            id,
            kind: "domain".into(),
            value: "example.com".into(),
            source: source.into(),
            enabled: true,
            usage_count: 0,
            last_used: 0,
        };
        let entries = vec![entry(2, "first"), entry(5, "second")];
        let matcher = BlacklistMatcher::compile(&entries);
        let conn = Connection {
            remote_host: "www.example.com".into(),
            ..Default::default()
        };
        let hit = matcher
            .match_entry(&conn)
            .expect("duplicate domain matches");
        assert_eq!(hit.id, 2);
        assert_eq!(hit.source, "first");
    }

    #[test]
    fn compiled_matcher_uses_domain_suffixes_and_exact_network_rows() {
        let conn = Connection {
            key: "test".into(),
            app: "app".into(),
            exe: "app".into(),
            pid: 1,
            proto: "TCP".into(),
            local_ip: "192.0.2.2".into(),
            local_port: 10000,
            remote_ip: "192.0.2.8".into(),
            remote_port: 443,
            remote_host: "deep.sub.example.com".into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: "https".into(),
            service_category: "web".into(),
        };
        let entry = |kind: &str, value: &str, enabled: bool| BlacklistEntry {
            id: 1,
            kind: kind.into(),
            value: value.into(),
            source: "test".into(),
            enabled,
            usage_count: 0,
            last_used: 0,
        };
        let entries = vec![
            entry("domain", "example.com", true),
            entry("ip", "192.0.2.8", true),
            entry("domain", "disabled.example", false),
        ];
        let matcher = BlacklistMatcher::compile(&entries);
        assert_eq!(
            matcher.match_entry(&conn).map(|hit| hit.value),
            Some("example.com".into())
        );
        assert!(matcher.domains.contains_key("example.com"));
        assert!(!matcher.domains.contains_key("disabled.example"));
    }
    #[test]
    fn compiled_matcher_is_thread_shareable() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<BlacklistMatcher>();
    }
}
