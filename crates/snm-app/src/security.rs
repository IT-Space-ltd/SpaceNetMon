use crate::models::{BlacklistEntry, Connection};
use ipnet::IpNet;
use std::net::IpAddr;

pub fn parse_indicators(text: &str) -> Vec<(String, String)> {
    let mut output = Vec::new();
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
                && !output
                    .iter()
                    .any(|existing| existing == &(kind.clone(), value.clone()))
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

pub fn blacklist_match_entry<'a>(
    conn: &Connection,
    entries: &'a [BlacklistEntry],
) -> Option<&'a BlacklistEntry> {
    let host = normalize_domain(&conn.remote_host);
    let ip = conn.remote_ip.parse::<IpAddr>().ok();
    for entry in entries.iter().filter(|entry| entry.enabled) {
        let matched = match entry.kind.as_str() {
            "domain" => {
                let indicator = entry
                    .value
                    .trim()
                    .trim_end_matches('.')
                    .trim_start_matches("*.");
                !host.is_empty()
                    && (host == indicator
                        || (host.len() > indicator.len()
                            && host.ends_with(indicator)
                            && host.as_bytes()[host.len() - indicator.len() - 1] == b'.'))
            }
            "ip" => match (ip, entry.value.parse::<IpAddr>()) {
                (Some(ip), Ok(indicator_ip)) => ip == indicator_ip,
                _ => false,
            },
            "cidr" => {
                let network = entry.value.parse::<IpNet>().ok();
                match (network, ip) {
                    (Some(network), Some(ip)) => network.contains(&ip),
                    _ => false,
                }
            }
            "ipport" => {
                if let Some((indicator_ip, indicator_port)) = parse_ip_port(&entry.value) {
                    ip == Some(indicator_ip) && conn.remote_port == indicator_port
                } else {
                    false
                }
            }
            _ => false,
        };
        if matched {
            return Some(entry);
        }
    }
    None
}

pub fn blacklist_match(conn: &Connection, entries: &[BlacklistEntry]) -> Option<String> {
    blacklist_match_entry(conn, entries)
        .map(|entry| format!("{} {} ({})", entry.kind, entry.value, entry.source))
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
        assert!(blacklist_match_entry(&conn, &[entry("domain", "example.com")]).is_some());
        assert!(blacklist_match_entry(&conn, &[entry("ip", "192.0.2.8")]).is_some());
        assert!(blacklist_match_entry(&conn, &[entry("cidr", "192.0.2.0/24")]).is_some());
        assert!(blacklist_match_entry(&conn, &[entry("ipport", "192.0.2.8:8080")]).is_some());
        assert!(blacklist_match_entry(&conn, &[entry("ipport", "192.0.2.8:443")]).is_none());
    }
}
