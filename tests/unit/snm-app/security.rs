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
impl BlacklistMatcher {
    pub fn compile(entries: &[BlacklistEntry]) -> Self {
        let mut matcher = Self::default();
        for entry in entries {
            matcher.add_entry(entry.clone());
        }
        matcher.finish()
    }
}

#[test]
fn unduplicated_parser_preserves_repeat_rows_and_canonicalizes_numeric_keys() {
    let mut parser = IndicatorParser::default();
    let mut rows = Vec::new();
    for line in "example.com\nexample.com\n".lines() {
        parser.parse_line_unduplicated(line, &mut rows);
    }
    assert_eq!(
        rows,
        vec![
            ("domain", "example.com".to_string()),
            ("domain", "example.com".to_string()),
        ]
    );
    assert_eq!(
        threat_indicator_key("ip", " 192.0.2.8 "),
        Some("192.0.2.8".to_string())
    );
}

#[test]
fn unicode_domain_lowercase_detection_uses_unicode_lowercase_rules() {
    assert_eq!(normalize_domain_owned("straße".to_string()), "straße");
    assert_eq!(normalize_domain_owned("STRASSE".to_string()), "strasse");
}
