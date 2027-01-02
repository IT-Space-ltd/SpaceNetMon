use super::*;

fn test_connection() -> Connection {
    Connection {
        key: "test".into(),
        app: "Firefox".into(),
        exe: "/usr/lib/firefox/firefox".into(),
        pid: 1234,
        proto: "TCP".into(),
        local_ip: "192.168.1.10".into(),
        local_port: 51234,
        remote_ip: "93.184.216.34".into(),
        remote_port: 443,
        remote_host: "example.com".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn encrypted_status_for_test(
    config: EncryptedDnsConfig,
    runtime: snm_core::EncryptedDnsRuntimeStatus,
) -> snm_core::AdblockStatus {
    snm_core::AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 0,
        listen_port: 53,
        bound_addresses: vec!["127.0.0.1:53".into()],
        upstreams: vec!["192.0.2.53:53".into()],
        blocked_answer: "zero".into(),
        query_log_mode: "full".into(),
        encrypted_dns: config,
        encrypted_dns_status: runtime,
        lan_dns: Default::default(),
        domain_rule_count: 0,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists: Vec::new(),
        stats: Default::default(),
        recent_queries: Vec::new(),
        personal_allow_content: String::new(),
        personal_block_content: String::new(),
        last_error: None,
    }
}

#[test]
fn dt29_protection_checklist_golden_slint_property_values() {
    let firewall = snm_core::FirewallDaemonStatus {
        enabled: true,
        active: true,
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        threat_firewall_enabled: true,
        threat_firewall_active: true,
        threat_firewall_indicators: 1,
        ..Default::default()
    };
    let adblock = encrypted_status_for_test(
        EncryptedDnsConfig {
            enabled: true,
            ..Default::default()
        },
        snm_core::EncryptedDnsRuntimeStatus {
            active: true,
            ..Default::default()
        },
    );
    let tls = running_tls_status(snm_core::TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    });
    let rows =
        assistant::evaluate_protection_checklist(Some(&firewall), Some(&adblock), Some(&tls));
    let ui_rows = assistant_protection_ui_rows(&rows);
    let mut actual = format!(
        "title_key={}\ntitle={}\n",
        assistant::protection_checklist::TITLE_KEY,
        assistant::checklist_text(assistant::protection_checklist::TITLE_KEY)
            .expect("checklist title is registered")
    );
    for (index, row) in ui_rows.iter().enumerate() {
        actual.push_str(&format!(
            "row={}\nrow_key={}\nlabel_key={}\nlabel={}\nstate_key={}\nstate={}\nstate_rank={}\naction_key={}\naction={}\nnavigation={}\n",
            index + 1,
            row.row_key,
            row.label_key,
            row.label,
            row.state_key,
            row.state_label,
            row.state_rank,
            row.action_key,
            row.action_label,
            row.navigation_key,
        ));
    }
    assert_eq!(
        actual,
        include_str!("../../../.devin/dt29-protection-checklist-golden.txt")
    );
}

#[test]
fn connection_model_cap_retains_bounded_rows_with_explicit_overflow() {
    let row = ConnRow {
        key: "row".into(),
        label: "row".into(),
        proto: "".into(),
        local: "".into(),
        ip: "".into(),
        port: "".into(),
        service: "".into(),
        country: "".into(),
        asn: "".into(),
        state: "".into(),
        depth: 0,
        is_group: false,
        group_kind: -1,
        expanded: false,
        count: 0,
        tone: 0,
        selected: false,
        icon: icons::letter_tile_icon("row"),
        category_icon: icons::category_icon("other"),
    };
    let mut rows = vec![row; CONNECTION_MODEL_ROWS + 3];
    let mut visible = vec![
        VisibleConn {
            is_group: false,
            key: "row".into(),
            app: String::new(),
            group_kind: -1,
            conn: None,
        };
        CONNECTION_MODEL_ROWS + 3
    ];
    cap_connection_model_rows(&mut rows, &mut visible);
    assert_eq!(rows.len(), CONNECTION_MODEL_ROWS);
    assert_eq!(visible.len(), CONNECTION_MODEL_ROWS);
    assert!(rows.last().is_some_and(|row| row.service == "memory cap"));
    assert!(
        rows.last()
            .is_some_and(|row| row.label.contains("4 row(s) hidden"))
    );
}

#[test]
fn application_model_cap_retains_bounded_rows_with_explicit_overflow() {
    let row = AppRow {
        app: "row".into(),
        conns: "".into(),
        dests: "".into(),
        ports: "".into(),
        volume: "".into(),
        selected: false,
        icon: icons::letter_tile_icon("row"),
        is_child: false,
        expandable: false,
        expanded: false,
    };
    let mut rows = vec![row; APP_MODEL_ROWS + 3];
    let mut visible = vec!["row".to_string(); APP_MODEL_ROWS + 3];
    cap_app_model_rows(&mut rows, &mut visible);
    assert_eq!(rows.len(), APP_MODEL_ROWS);
    assert_eq!(visible.len(), APP_MODEL_ROWS);
    assert!(rows.last().is_some_and(|row| row.ports == "memory cap"));
    assert!(
        rows.last()
            .is_some_and(|row| row.app.contains("4 row(s) hidden"))
    );
    assert_eq!(
        visible.last().map(String::as_str),
        Some(APP_MODEL_OVERFLOW_ENTRY)
    );
}

#[test]
fn network_graph_manual_positions_are_pruned_with_device_retention() {
    let position = network::graph::GraphPosition { x: 10.0, y: 20.0 };
    let mut positions = BTreeMap::from([
        ("active".to_string(), position),
        ("stale".to_string(), position),
        (network::graph::INTERNET_NODE_ID.to_string(), position),
    ]);
    let devices = vec![network::NetworkDevice {
        id: "active".into(),
        ..Default::default()
    }];
    prune_network_graph_manual_positions(&mut positions, &devices);
    assert!(positions.contains_key("active"));
    assert!(positions.contains_key(network::graph::INTERNET_NODE_ID));
    assert!(!positions.contains_key("stale"));
}

#[test]
fn icon_settings_have_safe_defaults_and_persisted_values() {
    let db = Db::open_in_memory().expect("in-memory settings db");
    let defaults = icon_preferences_from_db(&db);
    assert!(!defaults.prefer_builtin);
    assert!(defaults.show_brand_logos);

    db.set_setting("prefer_builtin_icons", "1");
    db.set_setting("show_brand_logos", "0");
    let stored = icon_preferences_from_db(&db);
    assert!(stored.prefer_builtin);
    assert!(!stored.show_brand_logos);

    db.set_setting("prefer_builtin_icons", "0");
    db.set_setting("show_brand_logos", "1");
    let restored = icon_preferences_from_db(&db);
    assert!(!restored.prefer_builtin);
    assert!(restored.show_brand_logos);
}

#[test]
fn search_tokens_are_specific_and_composable() {
    let conn = test_connection();
    assert!(matches_filter(
        &conn,
        "app:firefox host:example port:443 proto:tcp"
    ));
    assert!(matches_filter(
        &conn,
        "service:https pid:1234 path:/usr/lib"
    ));
    assert!(!matches_filter(&conn, "app:firefox host:other"));
    assert!(matches_filter(&conn, "firefox example.com"));
    let mut keyed = conn.clone();
    keyed.app = "Firefox Web".into();
    keyed.exe = "/usr/lib/firefox/firefox-bin".into();
    assert!(matches_filter(&keyed, "app:firefox-bin"));
}

#[test]
fn host_filter_accepts_scorecard_network_keys() {
    let mut conn = test_connection();
    conn.remote_host = "-".into();
    conn.remote_ip = "203.0.113.44".into();
    assert!(matches_filter(&conn, "host:203.0.113.0/24"));
    assert!(!matches_filter(&conn, "host:203.0.114.0/24"));
    conn.remote_ip = "2001:db8:abcd::44".into();
    assert!(matches_filter(&conn, "host:2001:db8:abcd::/48"));
}

#[test]
fn csv_values_are_escaped() {
    assert_eq!(csv_escape("plain"), "plain");
    assert_eq!(csv_escape("a,b"), "\"a,b\"");
    assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
}
#[test]
fn tray_popover_is_above_bottom_anchor_and_below_top_anchor() {
    let (_, bottom_y) = tray_popover_position(tray::TrayAnchor::new(1000.0, 1048.0), 1.0);
    assert_eq!(bottom_y, 394);
    let (_, top_y) = tray_popover_position(tray::TrayAnchor::new(1000.0, 22.0), 1.0);
    assert_eq!(top_y, 36);
}

#[test]
fn tray_popover_is_clamped_to_work_area() {
    let mut anchor = tray::TrayAnchor::new(1880.0, 1056.0);
    anchor.screen = Some((0.0, 0.0, 1920.0, 1032.0));
    assert_eq!(tray_popover_position(anchor, 1.0), (1484, 386));

    anchor.y = 24.0;
    anchor.screen = Some((0.0, 48.0, 1920.0, 1032.0));
    assert_eq!(tray_popover_position(anchor, 1.0), (1484, 54));
}

#[test]
fn encrypted_dns_test_result_message_preserves_explicit_daemon_outcomes() {
    let skipped = Ok(
        "Encrypted DNS test not run: captive-portal mode is using plaintext network DNS"
            .to_string(),
    );
    assert_eq!(
        encrypted_dns_test_result_message(&skipped),
        skipped.as_ref().unwrap().as_str()
    );

    let fallback = Ok(
        "Encrypted DNS test used explicit plaintext fallback: plaintext fallback answered in 12 ms"
            .to_string(),
    );
    assert_eq!(
        encrypted_dns_test_result_message(&fallback),
        fallback.as_ref().unwrap().as_str()
    );

    let legacy_success = Ok("Cloudflare primary via tls in 31 ms".to_string());
    assert_eq!(
        encrypted_dns_test_result_message(&legacy_success),
        "Encrypted DNS test succeeded: Cloudflare primary via tls in 31 ms"
    );

    let failed = Err("encrypted DNS test timed out after 1800 ms".to_string());
    assert_eq!(
        encrypted_dns_test_result_message(&failed),
        "Encrypted DNS test failed: encrypted DNS test timed out after 1800 ms"
    );
}

#[test]
fn encrypted_dns_status_text_includes_server_protocol_latency_and_failure_state() {
    let config = EncryptedDnsConfig {
        enabled: true,
        protocol: EncryptedDnsProtocol::Https,
        ..Default::default()
    };
    let runtime = snm_core::EncryptedDnsRuntimeStatus {
        active: true,
        last_server: "Cloudflare primary".into(),
        last_protocol: "https".into(),
        last_latency_ms: 42,
        encrypted_failures_total: 2,
        plain_fallback_total: 1,
        ..Default::default()
    };
    assert_eq!(
        encrypted_dns_status_text(&encrypted_status_for_test(config, runtime)),
        "configured Cloudflare primary · DoH · +1 backup · last Cloudflare primary · DoH · 42 ms · 2 failures · 1 plaintext fallback"
    );
}

#[test]
fn encrypted_dns_status_text_reports_inactive_and_error_states_explicitly() {
    let config = EncryptedDnsConfig {
        enabled: true,
        ..Default::default()
    };
    let inactive = encrypted_dns_status_text(&encrypted_status_for_test(
        config.clone(),
        snm_core::EncryptedDnsRuntimeStatus::default(),
    ));
    assert_eq!(
        inactive,
        "Cloudflare primary · DoT · +1 backup configured · resolver not running"
    );

    let runtime = snm_core::EncryptedDnsRuntimeStatus {
        active: true,
        encrypted_failures_total: 1,
        last_error: "connect timeout".into(),
        ..Default::default()
    };
    let errored = encrypted_dns_status_text(&encrypted_status_for_test(config, runtime));
    assert!(errored.contains("no successful encrypted query yet"));
    assert!(errored.contains("1 failure"));
    assert!(errored.contains("error: connect timeout"));
}

#[test]
fn encrypted_dns_status_text_keeps_captive_portal_state_explicit() {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let config = EncryptedDnsConfig {
        enabled: true,
        captive_portal_until_unix_ms: now_ms + 61_000,
        ..Default::default()
    };
    let text = encrypted_dns_status_text(&encrypted_status_for_test(
        config,
        snm_core::EncryptedDnsRuntimeStatus::default(),
    ));
    assert!(text.contains("Captive-portal mode"));
    assert!(text.contains("plaintext network DNS"));
    assert!(text.contains("Cloudflare primary · DoT"));
    assert!(text.contains("bypassed"));
}

#[test]
fn encrypted_custom_servers_parse_and_preserve_custom_ports() {
    let servers = parse_encrypted_custom_servers(
        "Primary | dns.example.net | 192.0.2.10:4443 | /dns-query; Backup | backup.example.net | 192.0.2.11:8853",
    )
    .unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].address.port(), 4443);
    assert_eq!(servers[1].address.port(), 8853);
    assert_eq!(servers[1].path, "/dns-query");
    assert!(parse_encrypted_custom_servers("bad entry").is_err());
}

#[test]
fn encrypted_detail_text_validates_exceptions_and_timeout() {
    let mut config = EncryptedDnsConfig::default();
    apply_encrypted_detail_text(&mut config, "lan, corp.example", "1200").unwrap();
    assert_eq!(config.exceptions, vec!["lan", "corp.example"]);
    assert_eq!(config.failover_timeout_ms, 1200);
    assert!(apply_encrypted_detail_text(&mut config, "bad name", "1200").is_err());
    assert!(apply_encrypted_detail_text(&mut config, "lan", "50").is_err());
}

#[test]
fn bundled_default_feeds_contain_supported_indicators() {
    let mut bundled_count = 0;
    for feed in RECOMMENDED_BLOCKLISTS {
        let Some(compressed) = feed.bundled else {
            continue;
        };
        bundled_count += 1;
        let text = decode_embedded_feed(compressed).expect(feed.name);
        // Keep the unit test bounded in debug builds: validating a prefix
        // catches corruption/format regressions without parsing hundreds
        // of thousands of live feed rows on every test run.
        let mut prefix_len = text.len().min(256 * 1024);
        while !text.is_char_boundary(prefix_len) {
            prefix_len -= 1;
        }
        let prefix_end = text[..prefix_len].rfind('\n').unwrap_or(prefix_len);
        assert!(
            !parse_indicators(&text[..prefix_end]).is_empty(),
            "{} has no supported indicators in its first rows",
            feed.name
        );
    }
    assert_eq!(bundled_count, 1);
}

#[test]
fn automatic_feeds_use_only_permissively_licensed_sources() {
    // The automatic load is the first-run bundled seed plus the
    // Security-tab Recommended button (RECOMMENDED_BLOCKLISTS) and the
    // daemon adblock bundled defaults (ADBLOCK_DEFAULT_FEEDS). Every
    // entry must carry a license that permits redistribution/automatic
    // selection, and no audited restricted source may reappear.
    for feed in RECOMMENDED_BLOCKLISTS {
        assert!(
            PERMISSIVE_FEED_LICENSES.contains(&feed.license),
            "automatic threat feed {} carries non-permissive license {}",
            feed.name,
            feed.license
        );
        assert!(
            restricted_feed_marker(feed.url).is_none(),
            "automatic threat feed {} reintroduces a restricted source",
            feed.name
        );
    }
    for feed in ADBLOCK_DEFAULT_FEEDS {
        assert!(
            PERMISSIVE_FEED_LICENSES.contains(&feed.license),
            "bundled adblock default {} carries non-permissive license {}",
            feed.name,
            feed.license
        );
        assert!(
            restricted_feed_marker(feed.url).is_none(),
            "bundled adblock default {} reintroduces a restricted source",
            feed.name
        );
    }
    assert_eq!(
        restricted_feed_marker("https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
        Some("feodo")
    );
    // Every bundled snapshot must ship its upstream license text.
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/adblock-lists");
    for license_text in ["StevenBlack-LICENSE.txt", "Phishing.Database-LICENSE.txt"] {
        assert!(
            assets.join(license_text).is_file(),
            "{license_text} missing from bundled assets"
        );
    }
}

fn prompt_catalog_match(confidence: &str, category: &str) -> CatalogMatch {
    CatalogMatch {
        kind: "process".into(),
        platform: "linux".into(),
        name: "example-entry".into(),
        display_name: "Example Service".into(),
        summary: "example summary".into(),
        description: String::new(),
        publisher: "Example publisher".into(),
        category: category.into(),
        homepage_url: String::new(),
        os_versions: String::new(),
        default_startup: String::new(),
        recommendation: "review before allowing".into(),
        source_id: "SRC-TEST".into(),
        source_label: "Test source".into(),
        source_url: String::new(),
        attribution: String::new(),
        licence: "CC0".into(),
        icon: String::new(),
        confidence: confidence.into(),
        alternative_descriptions: 0,
        alternative_text: String::new(),
        user_overridden: false,
    }
}

#[test]
fn prompt_catalog_line_shows_name_only_confidence_warning() {
    let text = catalog_prompt_line(
        "Application",
        Some(prompt_catalog_match("probable", "application")),
    );
    assert!(text.contains("confidence: name only"));
    assert!(text.contains("can imitate"));
}

#[test]
fn prompt_catalog_line_describes_protected_path_without_signature_claim() {
    let text = catalog_prompt_line(
        "Application",
        Some(prompt_catalog_match("protected_path", "application")),
    );
    assert!(text.contains("matches the protected system file path"));
    assert!(text.contains("no signature check"));
    assert!(!text.contains("verified identity"));
}

#[test]
fn prompt_catalog_line_describes_service_match_without_signature_claim() {
    let text = catalog_prompt_line(
        "Application",
        Some(prompt_catalog_match("exact", "application")),
    );
    assert!(text.contains("exact service or catalog identifier"));
    assert!(text.contains("no signature check"));
    assert!(!text.contains("verified identity"));
}

#[test]
fn prompt_catalog_domain_line_is_associative_and_warns_about_shared_clouds() {
    let text = catalog_prompt_line(
        "Destination",
        Some(prompt_catalog_match("exact", "cloud service")),
    );
    assert!(text.contains("associated with Example Service"));
    assert!(text.contains("not a safety verdict"));
    assert!(text.contains("shared cloud/CDN infrastructure"));
}

/// CAT-14: display text never presents user-edited values as catalog
/// provenance; an explicit marker keeps the distinction visible.
#[test]
fn prompt_catalog_line_marks_user_overridden_provenance() {
    let mut found = prompt_catalog_match("exact", "application");
    let catalog_text = catalog_prompt_line("Application", Some(found.clone()));
    assert!(!catalog_text.contains("edited by you"));
    found.user_overridden = true;
    let overridden_text = catalog_prompt_line("Application", Some(found));
    assert!(overridden_text.contains("edited by you"));
    assert!(overridden_text.contains("Example Service"));
}

/// CAT-10: the asking-application cell shows catalog name plus category,
/// keeps the technical process name, and marks name-only matches.
#[test]
fn adblock_client_label_shows_name_category_and_confidence() {
    let found = prompt_catalog_match("exact", "application");
    assert_eq!(
        adblock_client_label_text(Some(&found), "examplesvc"),
        "Example Service (examplesvc) · application"
    );
    let probable = prompt_catalog_match("probable", "application");
    assert_eq!(
        adblock_client_label_text(Some(&probable), "examplesvc"),
        "Example Service (examplesvc) · application · name only"
    );
    // A match whose display equals the technical name stays unadorned,
    // and an unknown process shows its raw name.
    let mut same = prompt_catalog_match("exact", "");
    same.display_name = "examplesvc".into();
    assert_eq!(
        adblock_client_label_text(Some(&same), "examplesvc"),
        "examplesvc"
    );
    assert_eq!(adblock_client_label_text(None, "examplesvc"), "examplesvc");
}
#[test]
fn explicit_attention_review_overrides_environment_prompt_suppression() {
    assert!(firewall_prompt_suppressed(true, false));
    assert!(!firewall_prompt_suppressed(true, true));
    assert!(!firewall_prompt_suppressed(false, false));
}
#[test]
fn prompt_note_is_flattened_and_appended() {
    let text = catalog_prompt_line_with_note("Application", None, "mine\ntrusted tool");
    assert!(text.contains("your note: mine trusted tool"));
}
#[test]
fn catalog_match_prompt_keeps_match_text_when_note_is_appended() {
    let base = catalog_prompt_line(
        "Application",
        Some(prompt_catalog_match("exact", "application")),
    );
    let text = append_catalog_prompt_note(base, "approved for updates");
    assert!(text.contains("Application: Example Service"));
    assert!(text.contains("your note: approved for updates"));
}
#[test]
fn user_rule_text_is_flattened_and_bounded() {
    let text = truncate_user_text("alpha\n beta gamma", 12);
    assert_eq!(text, "alpha beta …");
}
#[test]
fn tray_protection_state_prioritizes_error_pause_off_and_normal() {
    let adblock = snm_core::AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 20_000,
        listen_port: 53,
        bound_addresses: Vec::new(),
        upstreams: Vec::new(),
        blocked_answer: String::new(),
        query_log_mode: String::new(),
        encrypted_dns: EncryptedDnsConfig::default(),
        encrypted_dns_status: Default::default(),
        domain_rule_count: 0,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists: Vec::new(),
        stats: Default::default(),
        recent_queries: Vec::new(),
        personal_allow_content: String::new(),
        personal_block_content: String::new(),
        lan_dns: Default::default(),
        last_error: None,
    };
    let firewall = snm_core::FirewallDaemonStatus {
        enabled: true,
        active: true,
        ..Default::default()
    };
    assert_eq!(
        tray_protection_state_for(Some(&adblock), Some(&firewall), 10_000),
        tray::TrayProtectionState::Paused
    );
    assert_eq!(
        tray_protection_state_for(Some(&adblock), Some(&firewall), 30_000),
        tray::TrayProtectionState::Normal
    );
    let mut off_adblock = adblock.clone();
    off_adblock.enabled = false;
    off_adblock.resolver_running = false;
    off_adblock.paused_until_unix_ms = 0;
    let off_firewall = snm_core::FirewallDaemonStatus::default();
    assert_eq!(
        tray_protection_state_for(Some(&off_adblock), Some(&off_firewall), 30_000),
        tray::TrayProtectionState::Off
    );
    assert_eq!(
        tray_protection_state_for(None, None, 30_000),
        tray::TrayProtectionState::Unknown
    );
}
#[test]
fn notification_text_never_contains_full_urls() {
    assert_eq!(
        strip_notification_urls("list failed https://example.com/private/path?x=1; retry"),
        "list failed [link] retry"
    );
    assert_eq!(
        strip_notification_urls(
            "wrapped (HTTPS://example.com/private/path) and plain host example.com"
        ),
        "wrapped [link] and plain host example.com"
    );
}

#[test]
fn notification_category_defaults_match_the_documented_switches() {
    let db = Db::open_in_memory().unwrap();
    for key in [
        "notify_favorites",
        "notify_malware",
        "notify_blacklist",
        "notify_adblock",
        "notify_firewall",
        "notify_connection_waiting",
        "notify_connection_timeouts",
        "notify_firewall_rollback",
        "notify_program_changed",
        "notify_dns",
        "notify_protection",
        "notify_list_update_failed",
        "notify_adblock_pause",
    ] {
        assert!(
            notification_pref_enabled(&db, key),
            "{key} should default on"
        );
        db.set_setting(key, "0");
        assert!(!notification_pref_enabled(&db, key));
    }
    for key in [
        "notify_ads_summary",
        "notify_forwarded_device",
        "notify_network_devices",
        "notify_inbound_blocked",
        "notify_hide_names",
        "sound_alerts",
    ] {
        assert!(
            !notification_pref_enabled(&db, key),
            "{key} should default off"
        );
        db.set_setting(key, "1");
        assert!(notification_pref_enabled(&db, key));
    }
    assert!(!notification_pref_enabled(&db, "notify_unknown_future_key"));
}

#[test]
fn network_device_notification_switches_are_default_off_compatible_aliases() {
    let db = Db::open_in_memory().unwrap();
    assert!(!network_device_notifications_enabled(&db));
    db.set_setting("notify_forwarded_device", "1");
    assert!(network_device_notifications_enabled(&db));
    db.set_setting("notify_forwarded_device", "0");
    db.set_setting(network::graph::GRAPH_NOTIFY_SETTING, "1");
    assert!(network_device_notifications_enabled(&db));

    set_network_device_notifications_enabled(&db, false);
    assert!(!network_device_notifications_enabled(&db));
    assert_eq!(db.get_setting("notify_forwarded_device", "missing"), "0");
    assert_eq!(
        db.get_setting(network::graph::GRAPH_NOTIFY_SETTING, "missing"),
        "0"
    );
    set_network_device_notifications_enabled(&db, true);
    assert!(network_device_notifications_enabled(&db));
    assert_eq!(db.get_setting("notify_forwarded_device", "missing"), "1");
    assert_eq!(
        db.get_setting(network::graph::GRAPH_NOTIFY_SETTING, "missing"),
        "1"
    );
}

#[test]
fn hidden_notification_body_is_generic_and_still_redacts_urls() {
    let db = Db::open_in_memory().unwrap();
    assert_eq!(
        notification_body(
            &db,
            "Blocked malware domain evil.example requested by browser",
            "A malware or phishing domain was blocked",
        ),
        "Blocked malware domain evil.example requested by browser"
    );
    db.set_setting("notify_hide_names", "1");
    assert_eq!(
        notification_body(
            &db,
            "Blocked malware domain evil.example requested by browser",
            "A malware or phishing domain was blocked: https://evil.example/path",
        ),
        "A malware or phishing domain was blocked: [link]"
    );
}

#[test]
fn notification_keys_encode_the_documented_grouping() {
    assert_eq!(
        harmful_domain_notification_key("evil.example"),
        "adblock-harmful-domain:evil.example"
    );
    assert_eq!(
        adblock_list_update_failed_key("phishing feed"),
        "adblock-list-update-failed:phishing feed"
    );
    assert_eq!(
        program_changed_notification_key("browser"),
        "program-changed:browser"
    );
    assert_eq!(
        firewall_timeout_notification_key("browser"),
        "firewall-timeout:browser"
    );
    assert_eq!(inbound_blocked_notification_key(22), "inbound-blocked:22");
}

#[test]
fn utc_time_formats_match_previous_chrono_layouts() {
    // 2024-06-15 08:44:07 UTC
    let ts = 1_718_441_047;
    assert_eq!(format_ts(ts), "2024-06-15 08:44:07 UTC");
    assert_eq!(format_short_ts(ts), "06-15 08:44");
    assert_eq!(format_unix_time(0), "—");
    assert_eq!(format_unix_time(-5), "—");
    assert_eq!(format_short_ts(i64::MAX), i64::MAX.to_string());
}

#[test]
fn local_day_start_is_a_midnight_boundary() {
    let day_start = local_day_start_unix_ms();
    assert!(day_start <= epoch_millis());
    assert!(day_start > epoch_millis().saturating_sub(24 * 60 * 60 * 1000));
    let Ok(now) = time::OffsetDateTime::now_local() else {
        return;
    };
    let expected = now
        .date()
        .midnight()
        .assume_offset(now.offset())
        .unix_timestamp_nanos()
        .div_euclid(1_000_000) as u64;
    assert_eq!(day_start, expected);
}

fn running_tls_status(config: snm_core::TlsInspectionConfig) -> TlsInspectionStatus {
    TlsInspectionStatus {
        implementation_available: true,
        enabled: config.enabled,
        proxy_running: true,
        config,
        ..Default::default()
    }
}

#[test]
fn connection_tls_text_reports_recorded_daemon_decisions() {
    let conn = test_connection();
    let mut status = running_tls_status(snm_core::TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    });
    status.recent_flows.push(snm_core::TlsFlowDecision {
        remote: "93.184.216.34:443".into(),
        host: "example.com".into(),
        port: 443,
        state: "inspected".into(),
        detail: "transparent redirect".into(),
        time_unix_ms: 1,
    });
    assert_eq!(
        connection_tls_text(&conn, Some(&status)),
        "Inspected by Space Net Monitor (transparent redirect)"
    );
    status.recent_flows[0].state = "blocked".into();
    status.recent_flows[0].detail = "TLS inspection scope block".into();
    assert_eq!(
        connection_tls_text(&conn, Some(&status)),
        "Blocked — TLS inspection scope block"
    );
    status.recent_flows[0].state = "passed-through".into();
    status.recent_flows[0].detail = "never-intercept list".into();
    assert_eq!(
        connection_tls_text(&conn, Some(&status)),
        "Passed through — never-intercept list"
    );
    // Host-keyed records (CONNECT flows without a resolved remote) match
    // through the row's resolved remote hostname.
    status.recent_flows[0].remote.clear();
    assert_eq!(
        connection_tls_text(&conn, Some(&status)),
        "Passed through — never-intercept list"
    );
    // A record for another destination does not leak onto this row.
    status.recent_flows[0].port = 8443;
    assert_eq!(
        connection_tls_text(&conn, Some(&status)),
        "Not in TLS inspection scope — pass-through"
    );
}

#[test]
fn connection_tls_text_is_explicit_about_unobserved_states() {
    let conn = test_connection();
    assert_eq!(
        connection_tls_text(&conn, None),
        "Unknown — TLS inspection status is unavailable"
    );
    assert_eq!(
        connection_tls_text(&conn, Some(&TlsInspectionStatus::default())),
        "Not inspected — TLS inspection is off"
    );
    let unavailable = TlsInspectionStatus {
        implementation_available: false,
        ..Default::default()
    };
    assert_eq!(
        connection_tls_text(&conn, Some(&unavailable)),
        "Unavailable — the connected daemon was built without TLS inspection"
    );
    let mut stopped = running_tls_status(snm_core::TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    });
    stopped.proxy_running = false;
    assert_eq!(
        connection_tls_text(&conn, Some(&stopped)),
        "Not inspected — TLS inspection is enabled but the proxy is not running"
    );
    // Enabled and running, no scope match and no recorded decision.
    let status = running_tls_status(snm_core::TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    });
    assert_eq!(
        connection_tls_text(&conn, Some(&status)),
        "Not in TLS inspection scope — pass-through"
    );
    // UDP rows are never decrypted; the scoped QUIC gate is Initial-only.
    let mut udp = test_connection();
    udp.proto = "UDP".into();
    udp.remote_ip.clear();
    udp.remote_port = 0;
    assert_eq!(
        connection_tls_text(&udp, Some(&status)),
        "Not inspected — TLS inspection applies to TCP only"
    );
    let mut quic = running_tls_status(snm_core::TlsInspectionConfig {
        enabled: true,
        quic_mode: snm_core::TlsQuicMode::Block,
        ..Default::default()
    });
    assert!(connection_tls_text(&udp, Some(&quic)).starts_with("Not decrypted"));
    // In-scope rows without a recorded decision stay honest.
    quic.config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "example".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ports: Vec::new(),
        note: String::new(),
        ..Default::default()
    });
    let text = connection_tls_text(&conn, Some(&quic));
    assert!(
        text.starts_with("In inspect scope — "),
        "unexpected scope text: {text}"
    );
    // Never-intercept rows are labeled as deliberate pass-through.
    quic.config.extra_never_intercept.push("example.com".into());
    assert_eq!(
        connection_tls_text(&conn, Some(&quic)),
        "Passed through — never-intercept list"
    );
}

#[test]
fn hidden_release_replaces_cached_row_model_allocation() {
    let key = "test_hidden_release_model_cache";
    let original = Rc::new(VecModel::<i32>::default());
    original.push(1);
    original.push(2);
    MODEL_CACHE.with(|cache| {
        cache.borrow_mut().insert(
            (std::any::TypeId::of::<i32>(), key),
            Rc::new(Rc::clone(&original)) as Rc<dyn std::any::Any>,
        );
    });
    assert_eq!(
        cached_vec_model::<i32>(key).map(|model| model.row_count()),
        Some(2)
    );
    let replacement = replace_cached_vec_model::<i32>(key);
    assert_eq!(replacement.row_count(), 0);
    assert!(!Rc::ptr_eq(&original, &replacement));
    assert!(Rc::ptr_eq(
        &cached_vec_model::<i32>(key).expect("replacement is cached"),
        &replacement
    ));
    assert_eq!(original.row_count(), 2);
    MODEL_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .remove(&(std::any::TypeId::of::<i32>(), key));
    });
}

#[test]
fn panel_domain_blocking_validation_keeps_existing_registrable_domain_rules() {
    let mut conn = Connection {
        remote_host: "WWW.Sub.Example.COM".into(),
        ..Default::default()
    };
    assert_eq!(
        adblock_domain_for_connection(&conn).as_deref(),
        Some("example.com")
    );
    conn.remote_host = "192.0.2.10".into();
    assert_eq!(adblock_domain_for_connection(&conn), None);
    conn.remote_host = "-".into();
    assert_eq!(adblock_domain_for_connection(&conn), None);
    conn.remote_host.clear();
    assert_eq!(adblock_domain_for_connection(&conn), None);
}

#[test]
fn metadata_fallback_prompt_and_detail_rows_have_explicit_non_trust_wording() {
    let metadata = app_metadata::AppMetadata {
        display_name: "Example Tool".into(),
        publisher: "Example Publisher".into(),
        version: "1.2".into(),
        description: "Local example description".into(),
        copyright: "Copyright Example".into(),
        category_hint: "development".into(),
        origin: app_metadata::AppMetadataOrigin::LinuxDesktop,
    };
    assert_eq!(
        firewall_prompt_metadata_line(&metadata),
        "Application: not in the offline catalog · from the app itself: Example Tool, Example Publisher"
    );
    let mut rows = Vec::new();
    append_metadata_detail_rows(&mut rows, &metadata);
    assert!(
        rows.iter()
            .any(|row| row.is_section && row.label == "About this app (from the app itself)")
    );
    for label in [
        "Name (not verified)",
        "Publisher (not verified)",
        "Version (not verified)",
        "Description (not verified)",
        "Copyright (not verified)",
        "Category hint (not verified)",
        "Source (not verified)",
    ] {
        assert!(rows.iter().any(|row| row.label == label), "missing {label}");
    }
    assert_eq!(
        detail_row_value(&rows, "Name (not verified)"),
        "Example Tool"
    );
    assert_eq!(
        detail_row_value(&rows, "Publisher (not verified)"),
        "Example Publisher"
    );
    assert_eq!(
        detail_row_value(&rows, "Category hint (not verified)"),
        "development"
    );
    assert_eq!(
        detail_row_value(&rows, "Source (not verified)"),
        "Linux desktop entry"
    );
}

#[test]
fn fw04_context_rule_creation_keeps_exact_destination_port_and_rejects_script_app_scope() {
    let mut conn = Connection {
        app: "tool".into(),
        exe: "/opt/tool.py".into(),
        pid: 0,
        proto: "TCP".into(),
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
        ..Default::default()
    };
    let rule = firewall_rule_from_connection_creation(
        &conn,
        FirewallRuleCreationSpec {
            allow: true,
            destination: Some(conn.remote_ip.clone()),
            any_port: false,
            lifetime: snm_core::RuleLifetime::Permanent,
            origin: "Connections".into(),
        },
        &HashSet::new(),
        1,
    )
    .unwrap();
    assert!(matches!(rule.action, snm_core::RuleAction::Allow));
    assert_eq!(rule.remote_host.as_deref(), Some("192.0.2.10"));
    assert_eq!(rule.remote_ports, vec![snm_core::PortRange::single(443)]);
    assert_eq!(rule.protocol.as_deref(), Some("tcp"));
    assert!(rule.program.is_none());
    assert!(rule.note.contains("destination-scoped"));

    conn.exe = "/usr/bin/example".into();
    let rule = firewall_rule_from_connection_creation(
        &conn,
        FirewallRuleCreationSpec {
            allow: false,
            destination: Some(conn.remote_ip.clone()),
            any_port: false,
            lifetime: snm_core::RuleLifetime::Permanent,
            origin: "Connections".into(),
        },
        &HashSet::new(),
        1,
    )
    .unwrap();
    assert!(matches!(rule.action, snm_core::RuleAction::Block));
    assert_eq!(rule.program.as_deref(), Some("/usr/bin/example"));
    assert!(rule.program_script.is_none());
}
#[test]
fn score_detail_history_models_cap_at_thirty_and_scale_heights() {
    let mut history = (0..30)
        .map(|day| scorecard::ScoreHistoryPoint {
            day,
            score: 0,
            band: scorecard::ScoreBand::Low,
        })
        .collect::<Vec<_>>();
    history.push(scorecard::ScoreHistoryPoint {
        day: 30,
        score: 100,
        band: scorecard::ScoreBand::HighAttention,
    });
    let rows = detail_rows_from_score(vec![scorecard::ScoreDetailRow {
        is_section: false,
        label: "Trend".into(),
        value: "Score 0 to 100. High attention since 2025-12-20.".into(),
        history,
    }]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].history_heights.row_count(), 30);
    assert_eq!(rows[0].history_bands.row_count(), 30);
    assert_eq!(rows[0].history_heights.row_data(0), Some(3));
    assert_eq!(rows[0].history_heights.row_data(29), Some(32));
    assert_eq!(rows[0].history_bands.row_data(0), Some(0));
    assert_eq!(rows[0].history_bands.row_data(29), Some(2));
}

#[test]
fn blacklist_snapshot_compile_produces_matcher_stats_and_hit_index() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    assert_eq!(
        db.add_blacklist_entries(
            &[
                ("domain".to_string(), "example.com".to_string()),
                ("ip".to_string(), "192.0.2.10".to_string()),
            ],
            "fixture"
        ),
        2
    );
    let shared: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
    let seed_in_progress = AtomicBool::new(false);
    let snapshot = compile_blacklist_snapshot(&db, &shared, &seed_in_progress);
    assert_eq!(snapshot.revision, db.blacklist_revision());
    let conn = Connection {
        remote_host: "example.com".into(),
        ..Default::default()
    };
    assert_eq!(
        snapshot.matcher.match_entry(&conn).map(|hit| hit.value),
        Some("example.com".to_string())
    );
    assert_eq!(snapshot.preview.len(), 2);
    assert_eq!(
        snapshot.feed_stats,
        vec![("fixture".to_string(), 2, 2, 0, 0)]
    );
    let indicator = snapshot
        .threat_indicator_sources
        .get(&("ip".to_string(), "192.0.2.10".to_string()))
        .expect("canonical ip hit row is indexed");
    assert_eq!(indicator.row_ids.len(), 1);
    assert_eq!(indicator.sources.len(), 1);
}

#[test]
fn pf09_chart_image_comparison_uses_pixels_not_allocation_identity() {
    let history = (0..5)
        .map(|_| chart::TrafficSample {
            rx: 0.0,
            tx: 0.0,
            at: std::time::Instant::now(),
        })
        .collect::<History>();
    let first = render_chart(&history, true);
    let second = render_chart(&history, true);
    assert!(chart_images_equal(&first, &second));

    let mut changed = history.clone();
    changed[2].rx = 10_000.0;
    assert!(!chart_images_equal(&first, &render_chart(&changed, true)));
}

#[test]
fn pf09_uniform_chart_input_has_length_independent_visual_signature() {
    fn history(len: usize, rx: f64) -> History {
        (0..len)
            .map(|_| chart::TrafficSample {
                rx,
                tx: 0.0,
                at: std::time::Instant::now(),
            })
            .collect()
    }

    assert_eq!(
        chart_visual_signature(&history(2, 0.0), true),
        chart_visual_signature(&history(20, 0.0), true)
    );
    assert_ne!(
        chart_visual_signature(&history(20, 0.0), true),
        chart_visual_signature(&history(20, 1.0), true)
    );
    assert_ne!(
        chart_visual_signature(&history(20, 0.0), true),
        chart_visual_signature(&history(20, 0.0), false)
    );

    let mut varied = history(20, 0.0);
    varied[10].rx = 20.0;
    assert_ne!(
        chart_visual_signature(&varied, true),
        chart_visual_signature(&history(20, 0.0), true)
    );
    assert_eq!(
        chart_visual_signature(&History::new(), true),
        chart_visual_signature(&history(1, 100.0), true)
    );
}

#[test]
fn blacklist_snapshot_worker_waits_for_seed_completion_before_compiling() {
    let db = Arc::new(Db::open_in_memory().expect("in-memory database opens"));
    let shared: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
    let seed_in_progress = Arc::new(AtomicBool::new(true));
    let (request_tx, result_rx) =
        start_blacklist_snapshot_worker(Arc::clone(&db), shared, Arc::clone(&seed_in_progress));
    request_tx.try_send(0).expect("snapshot request queues");
    assert!(matches!(
        result_rx.recv_timeout(Duration::from_millis(75)),
        Err(crossbeam_channel::RecvTimeoutError::Timeout)
    ));
    assert_eq!(
        db.add_blacklist_entries(
            &[("domain".to_string(), "deferred.example".to_string())],
            "fixture"
        ),
        1
    );
    seed_in_progress.store(false, Ordering::Relaxed);
    let snapshot = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("snapshot arrives after seed completion");
    let conn = Connection {
        remote_host: "deferred.example".into(),
        ..Default::default()
    };
    assert_eq!(
        snapshot.matcher.match_entry(&conn).map(|hit| hit.value),
        Some("deferred.example".to_string())
    );
    drop(request_tx);
}
