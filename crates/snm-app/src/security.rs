use crate::models::{BlacklistEntry, Connection};
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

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
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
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

/// Compiled in-memory indicator index. The raw blacklist can contain
/// hundreds of thousands of domains; scanning it once per connection is not
/// viable, so exact addresses/domains are hash-indexed and only CIDRs use a
/// small linear fallback.
#[derive(Default)]
pub struct BlacklistMatcher {
    domains: HashMap<String, usize>,
    ips: HashMap<IpAddr, usize>,
    ipports: HashMap<(IpAddr, u16), usize>,
    cidrs: Vec<(IpNet, usize)>,
}

impl BlacklistMatcher {
    pub fn compile(entries: &[BlacklistEntry]) -> Self {
        let mut matcher = Self::default();
        for (index, entry) in entries.iter().enumerate() {
            if !entry.enabled {
                continue;
            }
            match entry.kind.as_str() {
                "domain" => {
                    let value = normalize_domain(&entry.value);
                    if !value.is_empty() {
                        matcher.domains.entry(value).or_insert(index);
                    }
                }
                "ip" => {
                    if let Ok(ip) = entry.value.parse::<IpAddr>() {
                        matcher.ips.entry(ip).or_insert(index);
                    }
                }
                "ipport" => {
                    if let Some(key) = parse_ip_port(&entry.value) {
                        matcher.ipports.entry(key).or_insert(index);
                    }
                }
                "cidr" => {
                    if let Ok(network) = entry.value.parse::<IpNet>() {
                        matcher.cidrs.push((network, index));
                    }
                }
                _ => {}
            }
        }
        matcher
    }

    /// Return the index of the first matching row in the original entry vector.
    pub fn match_index(&self, conn: &Connection) -> Option<usize> {
        let mut best: Option<usize> = None;
        let mut consider = |index: usize| {
            if best.is_none_or(|current| index < current) {
                best = Some(index);
            }
        };

        let host = normalize_domain(&conn.remote_host);
        if !host.is_empty() {
            let mut suffix = host.as_str();
            loop {
                if let Some(index) = self.domains.get(suffix) {
                    consider(*index);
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
            if let Some(index) = self.ips.get(&ip) {
                consider(*index);
            }
            if let Some(index) = self.ipports.get(&(ip, conn.remote_port)) {
                consider(*index);
            }
            for (network, index) in &self.cidrs {
                if network.contains(&ip) {
                    consider(*index);
                }
            }
        }
        best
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
            assert_eq!(matcher.match_index(&conn).is_some(), expected);
        }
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
        assert_eq!(matcher.match_index(&conn), Some(0));
        assert!(matcher.domains.contains_key("example.com"));
        assert!(!matcher.domains.contains_key("disabled.example"));
    }
}
