use crate::*;

pub(crate) fn local_offset() -> time::UtcOffset {
    time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC)
}

pub(crate) fn local_day_start_unix_ms() -> u64 {
    let Ok(now) = time::OffsetDateTime::now_local() else {
        return epoch_millis().saturating_sub(24 * 60 * 60 * 1000);
    };
    let ms = now
        .date()
        .midnight()
        .assume_offset(now.offset())
        .unix_timestamp_nanos()
        .div_euclid(1_000_000);
    ms.max(0) as u64
}

pub(crate) fn current_tray_menu_text_state() -> tray::TrayMenuTextState {
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.clone());
    let firewall = firewall_ui::last_firewall_status();
    let pending = LAST_FIREWALL_PROMPT_COUNT.load(Ordering::Relaxed);
    let now = epoch_millis();

    let adblock_active = adblock
        .as_ref()
        .is_some_and(|status| status.enabled && status.resolver_running);
    let firewall_active = firewall
        .as_ref()
        .is_some_and(|status| status.enabled && status.active);
    let protection_title = if adblock_active && firewall_active {
        "Space Net Monitor — Protected"
    } else if adblock_active || firewall_active {
        "Space Net Monitor — Partial protection"
    } else {
        "Space Net Monitor — Protection off"
    }
    .to_string();

    let adblock_paused = adblock.as_ref().is_some_and(|status| {
        status.paused_until_unix_ms != 0 && status.paused_until_unix_ms > now
    });
    let adblock_state = if adblock_active {
        "Adblock: On"
    } else {
        "Adblock: Off"
    }
    .to_string();
    let adblock_detail = adblock.as_ref().map_or_else(
        || "daemon unavailable".to_string(),
        |status| {
            if adblock_paused {
                "paused".to_string()
            } else {
                format!("{} blocked today", status.stats.blocked_total)
            }
        },
    );
    let pause_title = if adblock_paused {
        "Resume Adblock"
    } else {
        "Pause Adblock"
    }
    .to_string();

    let firewall_state = if firewall_active {
        "Firewall: On"
    } else {
        "Firewall: Off"
    }
    .to_string();
    let firewall_detail = firewall.as_ref().map_or_else(
        || "daemon unavailable".to_string(),
        |status| format!("{} rules", status.rule_count),
    );
    let mode = firewall
        .as_ref()
        .map_or("ask", |status| status.mode.as_str());
    let firewall_mode_detail = match mode {
        "silent_allow" => "Silent allow",
        "silent_deny" => "Silent deny",
        _ => "Ask",
    }
    .to_string();
    let input_policy_detail = match firewall
        .as_ref()
        .map_or("allow", |status| status.input_policy.as_str())
    {
        "drop" => "Block",
        "reject" => "Reject",
        _ => "Allow all",
    }
    .to_string();
    let pending_detail = pending.to_string();

    let encrypted_enabled = adblock
        .as_ref()
        .is_some_and(|status| status.encrypted_dns.enabled);
    let encrypted_dns_state = if encrypted_enabled {
        "Encrypted DNS: On"
    } else {
        "Encrypted DNS: Off"
    }
    .to_string();
    let encrypted_dns_detail = adblock.as_ref().map_or_else(
        || "daemon unavailable".to_string(),
        |status| {
            if status.encrypted_dns.enabled {
                let server = status.encrypted_dns_status.last_server.trim();
                if server.is_empty() {
                    "configured".to_string()
                } else {
                    server.to_string()
                }
            } else {
                "plain upstream".to_string()
            }
        },
    );

    let (scorecard_review_visible, scorecard_review_count) = tray::tray_scorecard_review_state();
    tray::TrayMenuTextState {
        protection_title,
        adblock_state,
        adblock_detail,
        pause_title,
        firewall_state,
        firewall_detail,
        firewall_mode_detail,
        input_policy_detail,
        pending_detail,
        encrypted_dns_state,
        encrypted_dns_detail,
        scorecard_review_visible,
        scorecard_review_detail: tray::scorecard_review_label(scorecard_review_count),
    }
}

pub(crate) fn sync_tray_menu_state(menu: &TrayMenu) {
    let text = current_tray_menu_text_state();
    menu.set_protection_title(text.protection_title.into());
    menu.set_adblock_state(text.adblock_state.into());
    menu.set_adblock_detail(text.adblock_detail.into());
    menu.set_pause_title(text.pause_title.into());
    menu.set_firewall_state(text.firewall_state.into());
    menu.set_firewall_detail(text.firewall_detail.into());
    menu.set_firewall_mode_detail(text.firewall_mode_detail.into());
    menu.set_input_policy_detail(text.input_policy_detail.into());
    menu.set_pending_detail(text.pending_detail.into());
    menu.set_encrypted_dns_state(text.encrypted_dns_state.into());
    menu.set_encrypted_dns_detail(text.encrypted_dns_detail.into());
    menu.set_scorecard_review_visible(text.scorecard_review_visible);
    menu.set_scorecard_review_text(text.scorecard_review_detail.into());
}

pub(crate) fn apply_scorecard_tray_review(
    panel: &TrayPanel,
    tray: &tray::AppTray,
    visible: bool,
    count: usize,
) {
    panel.set_scorecard_review_visible(visible);
    panel.set_scorecard_review_text(tray::scorecard_review_label(count).into());
    tray.set_scorecard_review(visible, count);
}

pub(crate) fn open_main_window_at_tab(app: &AppWindow, tab: i32) {
    app.set_current_tab(tab);
    let _ = app.show();
    app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
}

pub(crate) fn apply_tray_panel_protection(panel: &TrayPanel, state: &mut AppState) {
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.clone());
    let firewall = firewall_ui::last_firewall_status();
    let pending = LAST_FIREWALL_PROMPT_COUNT.load(Ordering::Relaxed);
    panel.set_protection_adblock_enabled(
        adblock
            .as_ref()
            .is_some_and(|status| status.enabled && status.resolver_running),
    );
    panel.set_protection_firewall_enabled(
        firewall
            .as_ref()
            .is_some_and(|status| status.enabled && status.active),
    );
    let adblock_text = adblock.as_ref().map_or_else(
        || "Adblock daemon unavailable".to_string(),
        |status| {
            let state = if status.paused_until_unix_ms != 0
                && status.paused_until_unix_ms > epoch_millis()
            {
                "paused"
            } else if status.enabled && status.resolver_running {
                "on"
            } else if status.enabled {
                "degraded"
            } else {
                "off"
            };
            format!(
                "Adblock {state} · {} blocked today",
                status.stats.blocked_total
            )
        },
    );
    let firewall_today = firewall.as_ref().map_or(0_u32, |status| {
        let day_start = local_day_start_unix_ms();
        status
            .blocked
            .iter()
            .filter(|event| event.time_unix_ms >= day_start)
            .map(|event| event.count)
            .sum()
    });
    let firewall_text = firewall.as_ref().map_or_else(
        || "firewall daemon unavailable".to_string(),
        |status| {
            format!(
                "firewall {} · {} mode · {} conn blocked today",
                if status.active { "enforcing" } else { "off" },
                status.mode.replace('_', " "),
                firewall_today
            )
        },
    );
    let tls_active = firewall_ui::tls_inspection_active();
    tray::set_tray_tls_active(tls_active);
    let tls_text = if tls_active {
        " · TLS inspection on (scoped)"
    } else {
        ""
    };
    panel.set_protection_detail_text(format!("{adblock_text} · {firewall_text}{tls_text}").into());
    panel.set_protection_pending_text(if pending == 0 {
        "".into()
    } else {
        format!("{pending} prompt(s)").into()
    });
    let mut blocks = Vec::<(u64, String)>::new();
    if let Some(status) = adblock.as_ref() {
        for query in status
            .recent_queries
            .iter()
            .filter(|query| query.result == "blocked")
        {
            // CAT-11: tray rows use the catalog display name where a local
            // match exists while keeping the queried name alongside.
            let label = cached_domain_lookup(state, &query.name)
                .map(|found| {
                    format!(
                        "{} ({})",
                        catalog_match_display_name(&found, &query.name),
                        query.name
                    )
                })
                .unwrap_or_else(|| query.name.clone());
            blocks.push((
                query.time_unix_ms,
                format!(
                    "{}  DNS {}",
                    format_unix_time((query.time_unix_ms / 1000) as i64),
                    label
                ),
            ));
        }
    }
    if let Some(status) = firewall.as_ref() {
        for event in &status.blocked {
            // CAT-11: tray text uses the catalog display name while keeping
            // the technical process name for disambiguation.
            let process_label = catalog_process_notification_label(
                state,
                event.pid.unwrap_or_default(),
                &event.process_name,
                event.process_path.as_deref().unwrap_or_default(),
            );
            blocks.push((
                event.time_unix_ms,
                format!(
                    "{}  FW {} → {}:{}",
                    format_unix_time((event.time_unix_ms / 1000) as i64),
                    process_label,
                    event.destination,
                    event.destination_port.unwrap_or(0)
                ),
            ));
        }
    }
    blocks.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    let rows = blocks
        .into_iter()
        .take(5)
        .map(|(_, text)| text.into())
        .collect::<Vec<SharedString>>();
    panel.set_protection_block_rows(ModelRc::new(VecModel::from(rows)));
}

pub(crate) fn tray_protection_state_for(
    adblock: Option<&snm_core::AdblockStatus>,
    firewall: Option<&snm_core::FirewallDaemonStatus>,
    now_ms: u64,
) -> tray::TrayProtectionState {
    if adblock.is_none() && firewall.is_none() {
        return tray::TrayProtectionState::Unknown;
    }
    let adblock_error = adblock.is_some_and(|status| {
        status.last_error.is_some() || (status.enabled && !status.resolver_running)
    });
    let firewall_error = firewall
        .is_some_and(|status| !status.last_error.is_empty() || (status.enabled && !status.active));
    let paused = adblock.is_some_and(|status| {
        status.paused_until_unix_ms != 0 && status.paused_until_unix_ms > now_ms
    });
    let adblock_protected = adblock.is_some_and(|status| status.enabled && status.resolver_running);
    let firewall_protected = firewall.is_some_and(|status| status.enabled && status.active);
    if adblock_error || firewall_error {
        tray::TrayProtectionState::Error
    } else if paused {
        tray::TrayProtectionState::Paused
    } else if !adblock_protected && !firewall_protected {
        tray::TrayProtectionState::Off
    } else {
        tray::TrayProtectionState::Normal
    }
}

pub(crate) fn refresh_tray_protection_state() {
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.clone());
    let firewall = firewall_ui::last_firewall_status();
    tray::set_tray_protection_state(tray_protection_state_for(
        adblock.as_ref(),
        firewall.as_ref(),
        epoch_millis(),
    ));
}

pub(crate) fn current_encrypted_dns_config() -> EncryptedDnsConfig {
    LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.as_ref().map(|status| status.encrypted_dns.clone()))
        .unwrap_or_default()
}

pub(crate) fn encrypted_dns_protocol_display(protocol: EncryptedDnsProtocol) -> &'static str {
    match protocol {
        EncryptedDnsProtocol::Tls => "DoT",
        EncryptedDnsProtocol::Https => "DoH",
    }
}

pub(crate) fn encrypted_dns_configured_summary(config: &EncryptedDnsConfig) -> String {
    let Some(primary) = config.servers.first() else {
        return format!(
            "no encrypted resolver · {}",
            encrypted_dns_protocol_display(config.protocol)
        );
    };
    let label = if primary.name.trim().is_empty() {
        primary.server_name.as_str()
    } else {
        primary.name.as_str()
    };
    let backups = match config.servers.len().saturating_sub(1) {
        0 => String::new(),
        1 => " · +1 backup".to_string(),
        count => format!(" · +{count} backups"),
    };
    format!(
        "{label} · {}{backups}",
        encrypted_dns_protocol_display(config.protocol)
    )
}

pub(crate) fn count_text(count: u64, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

pub(crate) fn encrypted_dns_test_result_message(result: &Result<String, String>) -> String {
    match result {
        Ok(message) if message.starts_with("Encrypted DNS test") => message.clone(),
        Ok(message) => format!("Encrypted DNS test succeeded: {message}"),
        Err(error) => format!("Encrypted DNS test failed: {error}"),
    }
}

pub(crate) fn encrypted_dns_status_text(status: &snm_core::AdblockStatus) -> String {
    let config = &status.encrypted_dns;
    if !config.enabled {
        return "Encrypted DNS off".into();
    }
    let configured = encrypted_dns_configured_summary(config);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    if config.captive_portal_until_unix_ms > now_ms {
        let remaining_seconds = (config.captive_portal_until_unix_ms - now_ms) / 1000;
        return format!(
            "Captive-portal mode: plaintext network DNS for another {}m{:02}s · configured {} bypassed",
            remaining_seconds / 60,
            remaining_seconds % 60,
            configured
        );
    }
    let runtime = &status.encrypted_dns_status;
    if !runtime.active {
        return format!("{configured} configured · resolver not running");
    }

    let mut parts = vec![format!("configured {configured}")];
    if runtime.last_server.is_empty() {
        parts.push("no successful encrypted query yet".into());
    } else {
        parts.push(format!(
            "last {} · {} · {} ms",
            runtime.last_server,
            if runtime.last_protocol == "https" {
                "DoH"
            } else {
                "DoT"
            },
            runtime.last_latency_ms
        ));
    }
    parts.push(count_text(
        runtime.encrypted_failures_total,
        "failure",
        "failures",
    ));
    if runtime.plain_fallback_total > 0 {
        parts.push(count_text(
            runtime.plain_fallback_total,
            "plaintext fallback",
            "plaintext fallbacks",
        ));
    }
    if !runtime.last_error.is_empty() {
        parts.push(format!("error: {}", runtime.last_error));
    }
    parts.join(" · ")
}
