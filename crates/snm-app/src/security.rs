use crate::models::{BlacklistEntry, Connection};
use fst::Map;
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::rc::Rc;

pub fn parse_indicators(text: &str) -> Vec<(String, String)> {
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for original_line in text.lines() {
        let line = original_line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let parts = line.split_whitespace().collect::<Vec<_>>();
        let candidates: Vec<&str> = if parts.len() > 1 && parts[0].parse::<IpAddr>().is_ok() {
            parts[1..].to_vec()
        } else {
            vec![parts[0]]
        };
        for candidate in candidates {
            let candidate = normalize_indicator_candidate(candidate);
            if candidate.is_empty() || candidate.eq_ignore_ascii_case("localhost") {
                continue;
            }
            if let Some((kind, value)) = classify_indicator(&candidate)
                && seen.insert((kind.clone(), value.clone()))
            {
                output.push((kind, value));
            }
        }
    }
    output
}

fn normalize_indicator_candidate(value: &str) -> String {
    let mut value = value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .trim_start_matches("||")
        .trim_end_matches('^')
        .to_string();
    if let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let without_user = authority.rsplit('@').next().unwrap_or_default();
        value = without_user.to_string();
    }
    if let Some((host, _port)) = value.rsplit_once(':')
        && !host.contains(':')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.contains('.')
    {
        value = host.to_string();
    }
    value
        .trim_matches(|c| c == '"' || c == '\'' || c == '%')
        .to_lowercase()
}

fn classify_indicator(value: &str) -> Option<(String, String)> {
    let lower = value.to_lowercase();
    if let Ok(network) = lower.parse::<IpNet>() {
        return Some(("cidr".into(), network.to_string()));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return Some(("ip".into(), ip.to_string()));
    }
    if let Some((host, port)) = parse_ip_port(&lower) {
        return Some((
            "ipport".into(),
            if host.is_ipv6() {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            },
        ));
    }
    let valid_domain = lower
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && lower.contains('.')
        && !lower.starts_with('.')
        && !lower.ends_with('.')
        && lower.len() <= 253;
    valid_domain.then(|| ("domain".into(), lower))
}

fn parse_ip_port(value: &str) -> Option<(IpAddr, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return host
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| port.parse::<u16>().ok().map(|port| (ip, port)));
    }
    let (host, port) = value.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    host.parse::<IpAddr>()
        .ok()
        .and_then(|ip| port.parse::<u16>().ok().map(|port| (ip, port)))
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
    sources: HashMap<String, Rc<str>>,
}

#[derive(Clone)]
struct MatchMeta {
    id: i64,
    ordinal: usize,
    source: Rc<str>,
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
        for (ordinal, entry) in entries.iter().enumerate() {
            matcher.add_entry(entry, ordinal);
        }
        matcher.finish()
    }

    pub fn finish(mut self) -> Self {
        self.pending_domains
            .sort_unstable_by(|(value_a, meta_a), (value_b, meta_b)| {
                value_a
                    .cmp(value_b)
                    .then_with(|| meta_a.ordinal.cmp(&meta_b.ordinal))
            });
        self.pending_domains
            .dedup_by(|next, previous| next.0 == previous.0);
        self.pending_domains.shrink_to_fit();

        self.domain_meta = Vec::with_capacity(self.pending_domains.len());
        let mut rows = Vec::with_capacity(self.pending_domains.len());
        for (value, meta) in std::mem::take(&mut self.pending_domains) {
            let index = self.domain_meta.len() as u64;
            self.domain_meta.push(meta);
            rows.push((value.into_bytes(), index));
        }
        self.domain_meta.shrink_to_fit();
        self.domains = Map::from_iter(rows).unwrap_or_default();
        self
    }

    /// Add one row incrementally. `ordinal` preserves the original database
    /// ordering when callers stream rows instead of materializing them all.
    pub fn add_entry(&mut self, entry: &BlacklistEntry, ordinal: usize) {
        if !entry.enabled {
            return;
        }
        let meta = MatchMeta {
            id: entry.id,
            ordinal,
            source: self.intern_source(&entry.source),
        };
        match entry.kind.as_str() {
            "domain" => {
                let value = normalize_domain(&entry.value);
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

    fn intern_source(&mut self, source: &str) -> Rc<str> {
        if let Some(existing) = self.sources.get(source) {
            return Rc::clone(existing);
        }
        let interned: Rc<str> = Rc::from(source);
        self.sources
            .insert(source.to_string(), Rc::clone(&interned));
        interned
    }

    fn make_match(kind: &'static str, value: &str, meta: &MatchMeta) -> BlacklistMatch {
        BlacklistMatch {
            id: meta.id,
            kind,
            value: value.to_string(),
            source: meta.source.to_string(),
        }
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
            fn ordinal(&self) -> usize {
                match self {
                    Self::Domain(_, meta)
                    | Self::Ip(_, meta)
                    | Self::IpPort(_, meta)
                    | Self::Cidr(_, meta) => meta.ordinal,
                }
            }
            fn finish(self) -> BlacklistMatch {
                match self {
                    Self::Domain(value, meta) => {
                        BlacklistMatcher::make_match("domain", &value, &meta)
                    }
                    Self::Ip(value, meta) => BlacklistMatcher::make_match("ip", &value, &meta),
                    Self::IpPort(value, meta) => {
                        BlacklistMatcher::make_match("ipport", &value, &meta)
                    }
                    Self::Cidr(value, meta) => BlacklistMatcher::make_match("cidr", &value, &meta),
                }
            }
        }

        let mut best: Option<Hit> = None;
        let mut consider = |hit: Hit| {
            if best
                .as_ref()
                .is_none_or(|current| hit.ordinal() < current.ordinal())
            {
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
        best.map(Hit::finish)
    }
}

fn normalize_domain(value: &str) -> String {
    value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_lowercase()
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
        assert!(matcher.domains.get("example.com").is_some());
        assert!(matcher.domains.get("disabled.example").is_none());
    }
}
