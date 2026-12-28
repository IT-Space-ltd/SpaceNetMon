use crate::*;

fn catalog_port_metadata_for_review(
    state: &AppState,
    firewall_status: Option<&snm_core::FirewallDaemonStatus>,
    scorecard_items: Option<&[crate::scorecard::ScoredItem]>,
) -> Option<assistant::CatalogPortMetadataBatch> {
    if !state.catalog.is_available() {
        return None;
    }
    let mut ports = std::collections::BTreeSet::new();
    if let Some(status) = firewall_status {
        for rule in &status.rules {
            let (rule_ports, _) = assistant::facts::expanded_rule_ports(
                rule,
                assistant::facts::MAX_CATALOG_PORTS_PER_RULE,
            );
            ports.extend(rule_ports);
        }
    }
    if let Some(items) = scorecard_items {
        for item in items {
            ports.extend(item.ports.iter().copied());
        }
    }
    let relevant_port_count = ports.len();
    let mut rows = std::collections::BTreeMap::new();
    for port in ports
        .iter()
        .copied()
        .take(assistant::facts::MAX_COLLECTED_CATALOG_PORTS)
    {
        if let Some(metadata) = state.catalog.port_metadata_for_port(port) {
            rows.insert(port, metadata);
        }
    }
    Some(assistant::CatalogPortMetadataBatch {
        rows,
        omitted_port_count: relevant_port_count
            .saturating_sub(assistant::facts::MAX_COLLECTED_CATALOG_PORTS.min(relevant_port_count)),
    })
}

fn catalog_dns_metadata_for_review(
    state: &AppState,
    adblock_status: Option<&snm_core::AdblockStatus>,
) -> Option<assistant::facts::CatalogDnsMetadataBatch> {
    if !state.catalog.is_available() {
        return None;
    }
    let mut attributions = std::collections::BTreeMap::<String, (String, String)>::new();
    if let Some(status) = adblock_status {
        for entry in &status.recent_queries {
            let process = entry
                .client_process_name
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let exe = entry
                .client_exe
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let identity = if exe.is_empty() { process } else { exe };
            if identity.is_empty() {
                continue;
            }
            let app_key = assistant::mute::canonical_app_mute_key(identity);
            if app_key.is_empty() {
                continue;
            }
            attributions
                .entry(app_key)
                .or_insert_with(|| (process.to_string(), exe.to_string()));
        }
    }
    let relevant_app_count = attributions.len();
    let mut apps = std::collections::BTreeMap::new();
    for (app_key, (process, exe)) in attributions
        .into_iter()
        .take(assistant::facts::MAX_COLLECTED_DNS_CATALOG_APPS)
    {
        let found = state.catalog.lookup_process(&process, &exe);
        let additive = found
            .as_ref()
            .and_then(|found| state.catalog.additive_facts_for_entry(&found.name));
        let mut expected_domain_suffixes = additive
            .as_ref()
            .map(|facts| {
                facts
                    .expected_domains
                    .iter()
                    .map(|domain| {
                        domain
                            .domain_suffix
                            .trim()
                            .trim_end_matches('.')
                            .to_ascii_lowercase()
                    })
                    .filter(|domain| !domain.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        expected_domain_suffixes.sort();
        expected_domain_suffixes.dedup();
        let expected_domain_suffixes_truncated = expected_domain_suffixes.len()
            > assistant::facts::MAX_DNS_CATALOG_EXPECTED_DOMAINS_PER_APP;
        expected_domain_suffixes
            .truncate(assistant::facts::MAX_DNS_CATALOG_EXPECTED_DOMAINS_PER_APP);
        let display_name = found
            .as_ref()
            .map(|found| found.display_name.clone())
            .filter(|display| !display.trim().is_empty())
            .unwrap_or_else(|| {
                if process.is_empty() {
                    app_key.clone()
                } else {
                    process.clone()
                }
            });
        apps.insert(
            app_key.clone(),
            assistant::facts::CatalogDnsAppMetadata {
                app_key,
                process_name: process,
                exe,
                display_name,
                catalog_matched: found.is_some(),
                catalog_entry_name: found
                    .as_ref()
                    .map(|found| found.name.clone())
                    .unwrap_or_default(),
                catalog_category: found
                    .as_ref()
                    .map(|found| found.category.clone())
                    .unwrap_or_default(),
                catalog_background_class: additive
                    .as_ref()
                    .map(|facts| facts.background_class.clone())
                    .unwrap_or_default(),
                expected_domain_suffixes,
                expected_domain_suffixes_truncated,
            },
        );
    }
    Some(assistant::facts::CatalogDnsMetadataBatch {
        apps,
        omitted_app_count: relevant_app_count.saturating_sub(
            assistant::facts::MAX_COLLECTED_DNS_CATALOG_APPS.min(relevant_app_count),
        ),
        lookalike_services: std::sync::Arc::clone(&state.assistant_dns_lookalike_index),
    })
}

fn live_connection_review_batch(state: &AppState) -> assistant::facts::LiveConnectionReviewBatch {
    let mut rows = state
        .rows
        .values()
        .filter(|conn| {
            !conn.key.is_empty()
                && conn.remote_port != 0
                && !conn.state.eq_ignore_ascii_case("LISTEN")
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.key.cmp(&right.key));
    let total = rows.len();
    rows.truncate(assistant::facts::MAX_COLLECTED_LIVE_CONNECTIONS);
    assistant::facts::LiveConnectionReviewBatch {
        omitted_connection_count: total.saturating_sub(rows.len()),
        connections: rows
            .into_iter()
            .map(|conn| assistant::facts::LiveConnectionReviewRow {
                connection_key: conn.key.clone(),
                app_key: crate::scorecard::app_key(conn),
                app: conn.app.clone(),
                exe: conn.exe.clone(),
                proto: conn.proto.trim().to_ascii_lowercase(),
                destination: conn.remote_ip.clone(),
                port: conn.remote_port,
                exact_start_time_unix_ms: None,
            })
            .collect(),
    }
}

pub(crate) fn assistant_review_request(
    state: &AppState,
    trigger: assistant::ui_glue::AssistantReviewTrigger,
) -> assistant::ui_glue::AssistantReviewRequest {
    let adblock_status = LAST_ADBLOCK_STATUS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .filter(|_| state.assistant_adblock_status_available);
    let firewall_status = if state.assistant_firewall_status_available {
        firewall_ui::last_firewall_status()
    } else {
        None
    };
    let scorecard_items = state
        .scorecard_review_published
        .then(|| state.scorecard_items.clone());
    let catalog_port_metadata = catalog_port_metadata_for_review(
        state,
        firewall_status.as_ref(),
        scorecard_items.as_deref(),
    );
    let catalog_dns_metadata = catalog_dns_metadata_for_review(state, adblock_status.as_ref());
    let capture = {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assistant::facts::CaptureHealthEvidence {
            capture_available: capture.capture_active,
            kernel_dropped_packets: capture
                .kernel_stats_available
                .then_some(capture.kernel_dropped),
            interface_dropped_packets: capture
                .kernel_stats_available
                .then_some(capture.kernel_interface_dropped),
        }
    };
    let scan_in_progress = state.lan_discovery.status().running;
    assistant::ui_glue::AssistantReviewRequest {
        trigger,
        firewall_status,
        adblock_status,
        daemon_status: None,
        tls_status: firewall_ui::last_tls_status(),
        scorecard_items,
        network_inventory: state.network_inventory.clone(),
        network_history_port_reuse_observations: state
            .assistant_network_history_ingest
            .port_reuse_observations()
            .clone(),
        network_history_active_connections: state
            .assistant_network_history_ingest
            .active_connections(),
        network_history_device_transitions: state
            .assistant_network_history_ingest
            .device_transitions()
            .clone(),
        live_connections: Some(live_connection_review_batch(state)),
        rolling_windows: Some(state.assistant_rolling_windows.snapshot(
            crate::now_unix().saturating_mul(1000),
            assistant::thresholds::MANY_DESTINATIONS_WINDOW_MS,
        )),
        catalog_port_metadata,
        catalog_dns_metadata,
        app_health: Some(assistant::ui_glue::AssistantAppHealthRequest {
            capture,
            geoip_database_path: state
                .geo
                .country_database_path()
                .map(std::path::Path::to_path_buf)
                .or_else(crate::geo::default_country_database_path),
            scan_in_progress,
            scorecard_in_progress: state.scorecard_in_flight,
        }),
    }
}

pub(crate) fn send_assistant_review(
    state: &mut AppState,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    trigger: assistant::ui_glue::AssistantReviewTrigger,
) -> bool {
    if !state.assistant_review_enabled {
        state.assistant_throttle.clear_pending();
        return false;
    }
    let request = assistant_review_request(state, trigger);
    if tx.try_send(request).is_ok() {
        true
    } else {
        state.assistant_throttle.cancel_in_flight(trigger);
        false
    }
}

pub(crate) fn queue_assistant_review(
    state: &mut AppState,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    trigger: assistant::ui_glue::AssistantReviewTrigger,
) -> bool {
    if !state.assistant_review_enabled {
        state.assistant_throttle.clear_pending();
        return false;
    }
    state
        .assistant_throttle
        .request(std::time::Instant::now(), trigger)
        && send_assistant_review(state, tx, trigger)
}

pub(crate) fn assistant_adjust_runtime_unavailable(
    state: &AppState,
    adjust: &assistant::ui_glue::AssistantAdjustView,
) -> Option<String> {
    if let Some(reason) = adjust.unavailable_reason.as_ref() {
        return Some(reason.clone());
    }
    let plan = assistant::adjust::plan_adjustment(&adjust.target, &adjust.prefill, &adjust.actions);
    let plan = match plan {
        Ok(plan) => plan,
        Err(error) => return Some(error.user_message()),
    };
    match plan {
        assistant::adjust::AssistantAdjustPlan::FirewallRuleEditor(prefill) => {
            let Some(status) = firewall_ui::last_firewall_status() else {
                return Some("firewall status is unavailable".to_string());
            };
            if let Some(rule_id) = prefill.rule_id.as_deref()
                && !status.rules.iter().any(|rule| rule.id == rule_id)
            {
                return Some(format!("firewall rule {rule_id} is no longer present"));
            }
            None
        }
        assistant::adjust::AssistantAdjustPlan::AdblockListSettings { list_id, list_name } => {
            let Some(status) = LAST_ADBLOCK_STATUS.lock().ok().and_then(|cached| cached.clone()) else {
                return Some("adblock status is unavailable".to_string());
            };
            let found = list_id
                .as_deref()
                .and_then(|value| value.parse::<u32>().ok())
                .and_then(|list_id| status.lists.iter().find(|list| list.list_id == list_id))
                .or_else(|| {
                    list_name.as_deref().and_then(|name| {
                        status.lists.iter().find(|list| list.name == name)
                    })
                });
            (found.is_none()).then(|| {
                "the adblock list referenced by the finding is no longer installed".to_string()
            })
        }
        assistant::adjust::AssistantAdjustPlan::NetworkDeviceDetails(prefill)
        | assistant::adjust::AssistantAdjustPlan::NetworkGraphHighlightDevices(prefill) => {
            resolve_assistant_network_devices(state, &prefill).is_empty().then(|| {
                "the network device referenced by the finding is no longer in local inventory"
                    .to_string()
            })
        }
        assistant::adjust::AssistantAdjustPlan::ScorecardDetails { item_key } => {
            (!state.scorecard_items.iter().any(|item| item.item_key == item_key)).then(|| {
                "the scorecard item referenced by the finding is not in the current scorecard result"
                    .to_string()
            })
        }
        assistant::adjust::AssistantAdjustPlan::AppDetails { app } => {
            (!state.rows.values().any(|conn| conn.app == app)).then(|| {
                format!(
                    "application {app:?} has no currently observed connection, so app details are unavailable"
                )
            })
        }
        _ => None,
    }
}

pub(crate) fn current_assistant_protection_rows(
    state: &AppState,
) -> [assistant::ProtectionChecklistRow; assistant::PROTECTION_CHECKLIST_ROW_COUNT] {
    let firewall_status = if state.assistant_firewall_status_available {
        firewall_ui::last_firewall_status()
    } else {
        None
    };
    let adblock_status = if state.assistant_adblock_status_available {
        LAST_ADBLOCK_STATUS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    } else {
        None
    };
    let tls_status = firewall_ui::last_tls_status();
    assistant::evaluate_protection_checklist(
        firewall_status.as_ref(),
        adblock_status.as_ref(),
        tls_status.as_ref(),
    )
}

pub(crate) fn assistant_protection_ui_rows(
    rows: &[assistant::ProtectionChecklistRow; assistant::PROTECTION_CHECKLIST_ROW_COUNT],
) -> Vec<AssistantProtectionChecklistRow> {
    rows.iter()
        .map(|row| AssistantProtectionChecklistRow {
            row_key: row.row_key.into(),
            label_key: row.label_key.into(),
            label: row.label.into(),
            state_key: row.state_key.into(),
            state_label: row.state_label.into(),
            state_rank: row.state_rank,
            action_key: row.action_key.into(),
            action_label: row.action_label.into(),
            navigation_key: row.navigation_key.into(),
        })
        .collect()
}

pub(crate) fn publish_assistant_protection_checklist(
    app: &AppWindow,
    rows: &[assistant::ProtectionChecklistRow; assistant::PROTECTION_CHECKLIST_ROW_COUNT],
) {
    let title_key = assistant::protection_checklist::TITLE_KEY;
    app.set_assistant_protection_title_key(title_key.into());
    app.set_assistant_protection_title(
        assistant::checklist_text(title_key)
            .unwrap_or("Protection checklist")
            .into(),
    );
    app.set_assistant_protection_rows(ModelRc::new(VecModel::from(assistant_protection_ui_rows(
        rows,
    ))));
}

pub(crate) fn refresh_assistant_protection_checklist(app: &AppWindow, state: &mut AppState) {
    let rows = current_assistant_protection_rows(state);
    if state.assistant_protection_rows.as_ref() != Some(&rows) {
        publish_assistant_protection_checklist(app, &rows);
        state.assistant_protection_rows = Some(rows);
    }
}

pub(crate) fn handle_assistant_protection_open(app: &AppWindow, key: &str) {
    use assistant::protection_checklist::{
        TARGET_ADBLOCK_LIST_SETTINGS, TARGET_ENCRYPTED_DNS_SETTINGS,
        TARGET_FIREWALL_CONTROL_SETTINGS, TARGET_FIREWALL_DEFAULT_POLICY_SETTINGS,
        TARGET_THREAT_INTELLIGENCE_SETTINGS, TARGET_TLS_INSPECTION_SETTINGS,
    };

    app.set_assistant_review_visible(false);
    match key {
        TARGET_FIREWALL_CONTROL_SETTINGS | TARGET_FIREWALL_DEFAULT_POLICY_SETTINGS => {
            app.set_current_tab(7);
            app.set_firewall_section(0);
        }
        TARGET_THREAT_INTELLIGENCE_SETTINGS => {
            app.set_current_tab(9);
            app.set_settings_category(2);
        }
        TARGET_ADBLOCK_LIST_SETTINGS => {
            app.set_current_tab(9);
            app.set_settings_category(3);
        }
        TARGET_ENCRYPTED_DNS_SETTINGS => {
            app.set_current_tab(9);
            app.set_settings_category(3);
        }
        TARGET_TLS_INSPECTION_SETTINGS => {
            app.set_current_tab(7);
            app.set_firewall_section(7);
        }
        _ => {}
    }
}

/// Builds the StyledText model value for one glossary-decorated markdown
/// string. Generation is deterministic and validated by focused tests, so
/// parsing should never fail; if it ever does, the row degrades to the exact
/// plain text rather than dropping the finding content.
pub(crate) fn assistant_styled_text(markdown: &str, plain_fallback: &str) -> slint::StyledText {
    slint::StyledText::from_markdown(markdown)
        .unwrap_or_else(|_| slint::StyledText::from_plain_text(plain_fallback))
}

pub(crate) fn refresh_assistant_panel(app: &AppWindow, state: &mut AppState) {
    refresh_assistant_protection_checklist(app, state);
    // Row indices are rebuilt by every refresh, so a definition callout tied
    // to the previous row set is closed rather than left dangling.
    app.set_assistant_glossary_callout_visible(false);
    if !state.assistant_review_enabled {
        app.set_assistant_rerun_enabled(false);
        app.set_assistant_badge_text("".into());
        app.set_assistant_rows(ModelRc::new(VecModel::from(
            Vec::<AssistantFindingRow>::new(),
        )));
        app.set_assistant_last_review_text("Review is off".into());
        app.set_assistant_status_text(
            "Review is off; no new deterministic reviews are running.".into(),
        );
        app.set_assistant_empty_title_text("Review is off".into());
        app.set_assistant_empty_detail_text(
            "Enable Review in Settings > Assistant to evaluate local firewall, adblock, scorecard, TLS, and network facts. Stored results are hidden while Review is off."
                .into(),
        );
        app.set_assistant_show_more_visible(false);
        return;
    }
    app.set_assistant_rerun_enabled(!state.assistant_throttle.in_flight());
    let Some(result) = state.assistant_result.clone() else {
        app.set_assistant_badge_text("".into());
        app.set_assistant_rows(ModelRc::new(VecModel::from(
            Vec::<AssistantFindingRow>::new(),
        )));
        app.set_assistant_last_review_text("No review yet".into());
        app.set_assistant_status_text(
            if state.assistant_throttle.in_flight() {
                "Running the first deterministic review…"
            } else {
                "The first deterministic review has not completed yet."
            }
            .into(),
        );
        app.set_assistant_empty_title_text("No review yet".into());
        app.set_assistant_empty_detail_text(
            "The first deterministic review has not completed yet.".into(),
        );
        app.set_assistant_show_more_visible(false);
        return;
    };

    let finished = format_unix_time(result.finished_unix_ms / 1000);
    let last_review = format!("Last review: {finished}");
    let visible_count = state.assistant_visible_rows.min(result.findings.len());
    let expanded_keys = state.assistant_expanded_keys.clone();
    let rows = result
        .findings
        .iter()
        .take(visible_count)
        .map(|finding| {
            let adjust = |slot: usize| {
                finding
                    .adjusts
                    .get(slot)
                    .map(|adjust| {
                        let unavailable_reason =
                            assistant_adjust_runtime_unavailable(state, adjust);
                        let (instruction, instruction_styled) =
                            if let Some(reason) = unavailable_reason.as_ref() {
                                let mut styled = adjust.instruction_styled.clone();
                                styled.push_str(&assistant::glossary::markdown_escape_plain(
                                    &format!(" Unavailable: {reason}."),
                                ));
                                (
                                    format!("{} Unavailable: {reason}.", adjust.instruction),
                                    styled,
                                )
                            } else {
                                (
                                    adjust.instruction.clone(),
                                    adjust.instruction_styled.clone(),
                                )
                            };
                        (
                            SharedString::from(adjust.label.as_str()),
                            assistant_styled_text(&instruction_styled, &instruction),
                            unavailable_reason.is_none(),
                        )
                    })
                    .unwrap_or_else(|| {
                        (SharedString::default(), slint::StyledText::default(), false)
                    })
            };
            let suggestion = |slot: usize| {
                finding
                    .suggestions
                    .get(slot)
                    .map(|suggestion| {
                        let enabled = match &suggestion.action {
                            assistant::AssistantSuggestionAction::Adjust(adjust_index) => {
                                finding.adjusts.get(*adjust_index).is_some_and(|adjust| {
                                    assistant_adjust_runtime_unavailable(state, adjust).is_none()
                                })
                            }
                            assistant::AssistantSuggestionAction::KeepWatching
                            | assistant::AssistantSuggestionAction::MuteApp => true,
                        };
                        (
                            SharedString::from(suggestion.label.as_str()),
                            SharedString::from(suggestion.consequence_label.as_str()),
                            assistant_styled_text(
                                &suggestion.consequence_styled,
                                &suggestion.consequence,
                            ),
                            enabled,
                        )
                    })
                    .unwrap_or_else(|| {
                        (
                            SharedString::default(),
                            SharedString::default(),
                            slint::StyledText::default(),
                            false,
                        )
                    })
            };
            let (adjust1_label, adjust1_instruction, adjust1_enabled) = adjust(0);
            let (adjust2_label, adjust2_instruction, adjust2_enabled) = adjust(1);
            let (adjust3_label, adjust3_instruction, adjust3_enabled) = adjust(2);
            let (
                suggest1_label,
                suggest1_consequence_label,
                suggest1_consequence,
                suggest1_enabled,
            ) = suggestion(0);
            let (
                suggest2_label,
                suggest2_consequence_label,
                suggest2_consequence,
                suggest2_enabled,
            ) = suggestion(1);
            let (
                suggest3_label,
                suggest3_consequence_label,
                suggest3_consequence,
                suggest3_enabled,
            ) = suggestion(2);
            AssistantFindingRow {
                stable_key: finding.stable_key.as_str().into(),
                severity_rank: finding.severity_rank,
                severity_label: finding.severity_label.as_str().into(),
                confidence_label: finding.confidence_label.as_str().into(),
                title: finding.title.as_str().into(),
                context: finding.context.as_str().into(),
                plain_words: assistant_styled_text(
                    &finding.plain_words_styled,
                    &finding.plain_words,
                ),
                what_saw: finding.what_saw.as_str().into(),
                why: assistant_styled_text(&finding.why_styled, &finding.why),
                if_allowed_label: finding.if_allowed_label.as_str().into(),
                if_allowed: assistant_styled_text(&finding.if_allowed_styled, &finding.if_allowed),
                if_blocked_label: finding.if_blocked_label.as_str().into(),
                if_blocked: assistant_styled_text(&finding.if_blocked_styled, &finding.if_blocked),
                if_ignored_label: finding.if_ignored_label.as_str().into(),
                if_ignored: assistant_styled_text(&finding.if_ignored_styled, &finding.if_ignored),
                steps_text: assistant_styled_text(&finding.steps_text_styled, &finding.steps_text),
                has_glossary: !finding.glossary_term_ids.is_empty(),
                suggest_check_details_first: finding.check_details_first,
                suggest1_label,
                suggest1_consequence_label,
                suggest1_consequence,
                suggest1_enabled,
                suggest2_label,
                suggest2_consequence_label,
                suggest2_consequence,
                suggest2_enabled,
                suggest3_label,
                suggest3_consequence_label,
                suggest3_consequence,
                suggest3_enabled,
                adjust1_label,
                adjust1_instruction,
                adjust1_enabled,
                adjust2_label,
                adjust2_instruction,
                adjust2_enabled,
                adjust3_label,
                adjust3_instruction,
                adjust3_enabled,
                feedback_vote: match finding.feedback_vote {
                    Some(assistant::FeedbackVote::Up) => 1,
                    Some(assistant::FeedbackVote::Down) => 2,
                    None => 0,
                },
                feedback_mixed: finding.feedback_mixed,
                expanded: expanded_keys.contains(&finding.stable_key),
            }
        })
        .collect::<Vec<_>>();
    app.set_assistant_rows(ModelRc::new(VecModel::from(rows)));
    app.set_assistant_badge_text(result.badge_text().into());
    app.set_assistant_last_review_text(last_review.clone().into());
    let mut status_parts = vec![format!(
        "{} open finding(s), {} case(s); showing {} of the top {}",
        result.total_findings,
        result.total_cases,
        visible_count,
        result.findings.len()
    )];
    if result.dismissed_findings > 0 {
        status_parts.push(format!(
            "{} finding(s) hidden by local dismissals or app mutes",
            result.dismissed_findings
        ));
    }
    if result.retained_findings < result.active_findings {
        status_parts.push(format!(
            "storage capped at {} findings",
            result.retained_findings
        ));
    }
    if !result.unavailable_sources.is_empty() {
        let mut unavailable = result
            .unavailable_sources
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if result.unavailable_sources.len() > 3 {
            unavailable.push_str(&format!(" +{} more", result.unavailable_sources.len() - 3));
        }
        status_parts.push(format!("evidence unavailable: {unavailable}"));
    }
    if let Some(error) = result.errors.first() {
        status_parts.push(format!("review warning: {error}"));
    }
    let empty_detail = if result.errors.is_empty() && result.unavailable_sources.is_empty() {
        last_review
    } else {
        format!("{last_review} · {}", status_parts[1..].join(" · "))
    };
    app.set_assistant_empty_title_text("No issues found".into());
    app.set_assistant_empty_detail_text(empty_detail.into());
    app.set_assistant_status_text(status_parts.join(" · ").into());
    app.set_assistant_show_more_visible(visible_count < result.findings.len());
    app.set_assistant_show_more_text(
        format!("Show more ({} of {})", visible_count, result.findings.len()).into(),
    );
}

pub(crate) fn refresh_assistant_local_data_status(app: &AppWindow, db: &Db) {
    match assistant::store::assistant_local_data_summary(db) {
        Ok(summary) => {
            app.set_assistant_data_status_text(
                format!(
                    "{} used of {} · baseline apps: {} · baseline destinations: {} · baseline hours: {} · network apps: {} · network ports: {} · countries: {} · devices: {} · daily DNS rows: {} · daily threat rows: {} · dismissals: {} · app mutes: {} · legacy cache rows: {} · feedback rows: {} · coverage rows: {} · first-seen rows: {} · status-history rows: {}",
                    assistant::settings::format_bytes(summary.logical_size_bytes),
                    assistant::settings::format_bytes(summary.size_limit_bytes),
                    summary.baseline_apps,
                    summary.baseline_destinations,
                    summary.baseline_hourly_rows,
                    summary.network_apps,
                    summary.network_ports,
                    summary.network_countries,
                    summary.network_devices,
                    summary.daily_domain_rows,
                    summary.daily_threat_rows,
                    summary.dismissals,
                    summary.app_mutes,
                    summary.cache_entries,
                    summary.feedback_entries,
                    summary.coverage_entries,
                    summary.finding_states,
                    summary.status_history_rows,
                )
                .into(),
            );
            app.set_assistant_restore_dismissed_enabled(
                summary.dismissals > 0 || summary.app_mutes > 0,
            );
        }
        Err(error) => {
            app.set_assistant_data_status_text(
                format!("Assistant local data status is unavailable: {error}").into(),
            );
            app.set_assistant_restore_dismissed_enabled(false);
        }
    }
}

pub(crate) fn assistant_group_enabled_model(db: &Db) -> ModelRc<bool> {
    let values = assistant::settings::AssistantFindingGroup::ALL
        .iter()
        .map(|group| assistant::settings::finding_group_enabled(db, *group))
        .collect::<Vec<_>>();
    ModelRc::new(VecModel::from(values))
}

pub(crate) fn refresh_assistant_muted_list(app: &AppWindow, db: &Db) {
    match assistant::store::app_mutes(db) {
        Ok(mutes) => {
            let total = mutes.len();
            let mut rows = Vec::new();
            for mute in mutes.iter().take(ASSISTANT_MUTED_LIST_MAX_ROWS) {
                rows.push(AssistantMutedRow {
                    display: SharedString::from(if mute.display.trim().is_empty() {
                        mute.app_key.clone()
                    } else {
                        format!("{} ({})", mute.display, mute.app_key)
                    }),
                    app_key: SharedString::from(mute.app_key.clone()),
                });
            }
            if total > ASSISTANT_MUTED_LIST_MAX_ROWS {
                rows.push(AssistantMutedRow {
                    display: SharedString::from(format!(
                        "and {} more not shown; Restore dismissed clears every mute",
                        total - ASSISTANT_MUTED_LIST_MAX_ROWS
                    )),
                    app_key: SharedString::from(""),
                });
            }
            app.set_assistant_muted_rows(ModelRc::new(VecModel::from(rows)));
        }
        Err(error) => {
            app.set_assistant_muted_rows(ModelRc::new(VecModel::from(
                Vec::<AssistantMutedRow>::new(),
            )));
            app.set_assistant_settings_status_text(
                format!("Could not load the muted application list: {error}").into(),
            );
        }
    }
}

pub(crate) fn assistant_navigation_status(message: &str) -> String {
    format!("{message} Nothing was applied by the Assistant.")
}

pub(crate) fn executable_path_fact(value: &str) -> bool {
    let value = value.trim();
    value.starts_with('/')
        || value.starts_with('\\')
        || (value.len() > 2 && value.as_bytes()[1] == b':' && value.as_bytes()[2] == b'\\')
}

pub(crate) fn prefill_new_firewall_rule_form(
    app: &AppWindow,
    prefill: &assistant::adjust::FirewallRulePrefill,
) {
    app.invoke_firewall_clear_rule_form();
    if prefill.create_block_rule || prefill.create_inbound_block_rule {
        app.set_firewall_rule_action_index(1);
    } else if let Some(action) = prefill.action.as_deref() {
        app.set_firewall_rule_action_index(match action.trim().to_ascii_lowercase().as_str() {
            "allow" => 0,
            "reject" => 2,
            "prompt" | "ask" => 3,
            _ => 1,
        });
    }
    let direction = prefill
        .direction
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase);
    app.set_firewall_rule_direction_index(
        if prefill.create_inbound_block_rule || direction.as_deref() == Some("inbound") {
            1
        } else if direction.as_deref() == Some("both") {
            2
        } else {
            0
        },
    );
    if let Some(protocol) = prefill.protocol.as_deref() {
        app.set_firewall_rule_protocol_index(match protocol.trim().to_ascii_lowercase().as_str() {
            "tcp" => 1,
            "udp" => 2,
            "icmp" | "icmpv6" | "icmp6" => 3,
            _ => 0,
        });
    }
    if let Some(destination) = prefill.destination.as_deref() {
        app.set_firewall_rule_destination(destination.trim().into());
    }
    if let Some(port) = prefill.port.as_deref() {
        app.set_firewall_rule_ports(port.trim().into());
    }
    let mut note_parts = vec!["Prefilled from Assistant review".to_string()];
    if let Some(app_fact) = prefill
        .app
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if executable_path_fact(app_fact) {
            app.set_firewall_rule_program(app_fact.into());
        } else {
            note_parts.push(format!("application context: {app_fact}"));
        }
    }
    if let Some(interface) = prefill.interface.as_deref() {
        firewall_ui::prefill_firewall_rule_interface(app, interface);
    }
    app.set_firewall_rule_note(
        note_parts
            .join(" · ")
            .chars()
            .take(240)
            .collect::<String>()
            .into(),
    );
    app.set_firewall_rule_lifetime_index(0);
    app.set_firewall_rule_priority_high(false);
}

pub(crate) fn network_device_has_address(device: &network::NetworkDevice, address: &str) -> bool {
    let address = address.trim();
    !address.is_empty()
        && (device
            .ipv4_addresses
            .iter()
            .chain(device.ipv6_addresses.iter())
            .any(|candidate| candidate.eq_ignore_ascii_case(address))
            || device.mac.eq_ignore_ascii_case(address))
}

pub(crate) fn resolve_assistant_network_devices(
    state: &AppState,
    prefill: &assistant::adjust::NetworkDevicePrefill,
) -> Vec<network::NetworkDevice> {
    let mut devices = Vec::new();
    for id in [
        prefill.device_id.as_deref(),
        prefill.other_device_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(device) = state.network_devices.iter().find(|device| device.id == id)
            && !devices
                .iter()
                .any(|existing: &network::NetworkDevice| existing.id == device.id)
        {
            devices.push(device.clone());
        }
    }
    if devices.is_empty() {
        for address in [prefill.address.as_deref(), prefill.mac.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(device) = state
                .network_devices
                .iter()
                .find(|device| network_device_has_address(device, address))
            {
                devices.push(device.clone());
                break;
            }
        }
    }
    if devices.is_empty()
        && let Some(name) = prefill.device_name.as_deref()
    {
        let mut matches = state
            .network_devices
            .iter()
            .filter(|device| device.display_name() == name || device.user_label == name)
            .take(2);
        if let (Some(device), None) = (matches.next(), matches.next()) {
            devices.push(device.clone());
        }
    }
    devices
}

pub(crate) fn forwarded_device_ips(
    device: Option<&network::NetworkDevice>,
    fallback: &str,
) -> Vec<String> {
    let mut ips = device
        .map(|device| {
            device
                .ipv4_addresses
                .iter()
                .chain(device.ipv6_addresses.iter())
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if ips.is_empty() && !fallback.trim().is_empty() {
        ips.push(fallback.trim().to_string());
    }
    ips.sort();
    ips.dedup();
    ips
}

pub(crate) fn handle_assistant_adjust_request(
    app: &AppWindow,
    state: &mut AppState,
    row: i32,
    slot: i32,
) {
    handle_assistant_adjust_request_with_action(app, state, row, slot, None);
}

fn handle_assistant_adjust_request_with_action(
    app: &AppWindow,
    state: &mut AppState,
    row: i32,
    slot: i32,
    selected_action: Option<&str>,
) {
    let Some((target, prefill, actions, unavailable, finding_mute_key)) = state
        .assistant_result
        .as_ref()
        .and_then(|result| result.findings.get(row.max(0) as usize))
        .and_then(|finding| {
            finding.adjusts.get(slot.max(0) as usize).map(|adjust| {
                (
                    adjust.target.clone(),
                    adjust.prefill.clone(),
                    adjust.actions.clone(),
                    adjust.unavailable_reason.clone(),
                    finding.app_mute_key.clone(),
                )
            })
        })
    else {
        app.set_assistant_status_text(
            "That Assistant adjust action is no longer available; no editor was opened.".into(),
        );
        return;
    };
    if let Some(reason) = unavailable {
        app.set_assistant_status_text(format!("{reason}; no editor was opened.").into());
        return;
    }
    let planned_actions = if target == "assistant_settings" {
        let Some(actions) =
            assistant::adjust::assistant_settings_click_actions(&actions, selected_action)
        else {
            app.set_assistant_status_text(
                "Assistant settings action is not declared by this card; no setting or mute was changed."
                    .into(),
            );
            return;
        };
        actions
    } else {
        actions.clone()
    };
    let plan = match assistant::adjust::plan_adjustment(&target, &prefill, &planned_actions) {
        Ok(plan) => plan,
        Err(error) => {
            app.set_assistant_status_text(error.user_message().into());
            return;
        }
    };

    let outcome: Result<String, String> = (|| -> Result<String, String> {
        match plan {
            assistant::adjust::AssistantAdjustPlan::FirewallRuleEditor(prefill) => {
                app.set_current_tab(7);
                app.set_firewall_section(1);
                if let Some(rule_id) = prefill.rule_id.as_deref() {
                    let Some(status) = firewall_ui::last_firewall_status() else {
                        return Err(
                            "firewall status is unavailable, so the exact rule cannot be resolved"
                                .to_string(),
                        );
                    };
                    if !status.rules.iter().any(|rule| rule.id == rule_id) {
                        return Err(format!("firewall rule {rule_id} is no longer present"));
                    }
                    app.invoke_firewall_edit_rule(rule_id.into());
                    let mut message = format!("Firewall rule editor opened for {rule_id}");
                    if let Some(other) = prefill
                        .other_rule_id
                        .as_deref()
                        .or(prefill.shadow_rule_id.as_deref())
                    {
                        message.push_str(&format!("; compare it with {other} before saving"));
                    }
                    Ok(message)
                } else if prefill.is_empty_draft() {
                    app.invoke_firewall_clear_rule_form();
                    Ok("Firewall rule editor opened with no prefill".to_string())
                } else {
                    prefill_new_firewall_rule_form(app, &prefill);
                    Ok("Firewall rule editor opened with a deterministic draft".to_string())
                }
            }
            assistant::adjust::AssistantAdjustPlan::FirewallRuleGroupAssignment => {
                app.set_current_tab(7);
                app.set_firewall_section(1);
                app.set_firewall_rule_filter("".into());
                Ok(
                    "Firewall rules opened; edit each ungrouped rule and assign a group manually"
                        .to_string(),
                )
            }
            assistant::adjust::AssistantAdjustPlan::FirewallRuleListExpired => {
                app.set_current_tab(7);
                app.set_firewall_section(1);
                app.set_firewall_rule_filter("".into());
                Ok("Firewall rules opened. Expired rules are removed by the daemon, so there is no expired-only filter; inspect lifetimes manually".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::FirewallControlSettings => {
                app.set_current_tab(7);
                app.set_firewall_section(0);
                Ok(
                    "Firewall overview settings opened without changing the current controls"
                        .to_string(),
                )
            }
            assistant::adjust::AssistantAdjustPlan::FirewallDefaultPolicySettings { direction } => {
                app.set_current_tab(7);
                app.set_firewall_section(0);
                Ok(format!(
                    "Firewall policy controls opened for the {} direction without changing the current policy",
                    direction.as_deref().unwrap_or("relevant")
                ))
            }
            assistant::adjust::AssistantAdjustPlan::FirewallServiceStatusSettings => {
                app.set_current_tab(9);
                app.set_settings_category(0);
                Ok("General service settings opened without changing service state".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::ForwardedDeviceRuleEditor(prefill) => {
                let device_prefill = assistant::adjust::NetworkDevicePrefill {
                    device_id: prefill.device_id.clone(),
                    other_device_id: None,
                    address: Some(prefill.address.clone()),
                    device_name: prefill.device_name.clone(),
                    mac: prefill.mac.clone(),
                };
                let device = resolve_assistant_network_devices(state, &device_prefill)
                    .into_iter()
                    .next();
                let ips = forwarded_device_ips(device.as_ref(), &prefill.address);
                if ips.is_empty() && prefill.mac.as_deref().unwrap_or("").trim().is_empty() {
                    return Err("the finding no longer has an IP or MAC address suitable for a forwarded-device rule".to_string());
                }
                let device_ref = device
                    .as_ref()
                    .map(|device| device.id.clone())
                    .or_else(|| prefill.device_id.clone())
                    .unwrap_or_else(|| format!("forwarded:{}", prefill.address));
                let label = device
                    .as_ref()
                    .map(|device| device.display_name())
                    .or_else(|| prefill.device_name.clone())
                    .unwrap_or_else(|| prefill.address.clone());
                let mac = device
                    .as_ref()
                    .map(|device| device.mac.clone())
                    .or_else(|| prefill.mac.clone())
                    .unwrap_or_default();
                let interface = device
                    .as_ref()
                    .map(|device| device.interface.clone())
                    .or_else(|| prefill.interface.clone())
                    .unwrap_or_default();
                let mac_shared = device.as_ref().is_some_and(|device| {
                    !device.mac.trim().is_empty()
                        && state.network_devices.iter().any(|other| {
                            other.id != device.id
                                && !other.mac.trim().is_empty()
                                && other.mac.eq_ignore_ascii_case(device.mac.trim())
                        })
                });
                app.set_current_tab(7);
                app.set_firewall_section(6);
                firewall_ui::prepare_forwarded_device_rule_form(
                    app,
                    &device_ref,
                    &label,
                    &mac,
                    &ips,
                    &interface,
                    mac_shared,
                );
                if prefill.quarantine {
                    app.invoke_firewall_quarantine_device_rule();
                }
                Ok("Forwarded-device rule editor prefilled; inspect the exact preview and use Save only if it is correct".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::AdblockPersonalList(prefill) => {
                app.set_current_tab(9);
                app.set_settings_category(3);
                let existing = if prefill.allow_list {
                    app.get_adblock_allow_text().to_string()
                } else {
                    app.get_adblock_block_text().to_string()
                };
                let draft = assistant::adjust::prefill_personal_list_draft(
                    &existing,
                    &prefill.entry,
                    prefill.add_if_missing,
                )?;
                if prefill.allow_list {
                    app.set_adblock_allow_text(draft.into());
                } else {
                    app.set_adblock_block_text(draft.into());
                }
                Ok(format!(
                    "Adblock {}list opened with {:?} presented in the unsaved editor draft; use Save only after reviewing it",
                    if prefill.allow_list { "allow" } else { "block" },
                    prefill.entry
                ))
            }
            assistant::adjust::AssistantAdjustPlan::AdblockListSettings { list_id, list_name } => {
                let Some(status) = LAST_ADBLOCK_STATUS
                    .lock()
                    .ok()
                    .and_then(|cached| cached.clone())
                else {
                    return Err(
                        "adblock status is unavailable, so the exact list row cannot be resolved"
                            .to_string(),
                    );
                };
                let list = if let Some(list_id) = list_id
                    .as_deref()
                    .and_then(|value| value.parse::<u32>().ok())
                {
                    status.lists.iter().find(|list| list.list_id == list_id)
                } else {
                    list_name
                        .as_deref()
                        .and_then(|name| status.lists.iter().find(|list| list.name == name))
                };
                let Some(list) = list.cloned() else {
                    return Err(
                        "the adblock list referenced by the finding is no longer installed"
                            .to_string(),
                    );
                };
                if let Ok(mut focus) = ASSISTANT_ADBLOCK_LIST_FOCUS.lock() {
                    *focus = Some(list.list_id);
                }
                app.set_current_tab(9);
                app.set_settings_category(3);
                apply_adblock_status(app, &status, false, Some(state));
                Ok(format!(
                    "Adblock list settings opened with {:?} highlighted; use its existing Update/enable controls after reviewing it",
                    list.name
                ))
            }
            assistant::adjust::AssistantAdjustPlan::DnsSettings {
                target,
                resolver,
                app: app_name,
            } => {
                app.set_current_tab(9);
                app.set_settings_category(3);
                let label = match target {
                    assistant::adjust::DnsSettingsTarget::Bypass => "DNS bypass controls",
                    assistant::adjust::DnsSettingsTarget::Encrypted => "encrypted DNS controls",
                    assistant::adjust::DnsSettingsTarget::Resolver => "resolver controls",
                };
                let context = resolver
                    .as_deref()
                    .map(|value| format!(" for resolver {value:?}"))
                    .or_else(|| {
                        app_name
                            .as_deref()
                            .map(|value| format!(" for application {value:?}"))
                    })
                    .unwrap_or_default();
                Ok(format!(
                    "{label} opened{context}; immediate-apply controls were deliberately not prefilled or changed"
                ))
            }
            assistant::adjust::AssistantAdjustPlan::TlsInspectionExclusions { domain } => {
                app.set_current_tab(7);
                app.set_firewall_section(7);
                if let Some(domain) = domain.as_deref() {
                    let existing = app.get_tls_never_intercept_text().to_string();
                    let draft = assistant::adjust::prefill_comma_list_draft(&existing, domain)?;
                    app.set_tls_never_intercept_text(draft.into());
                    Ok(format!(
                        "TLS inspection exclusions opened with {domain:?} in the unsaved editor field; use Apply TLS settings only after review"
                    ))
                } else {
                    Ok("TLS inspection exclusions opened without changing the draft".to_string())
                }
            }
            assistant::adjust::AssistantAdjustPlan::TlsInspectionSettings => {
                app.set_current_tab(7);
                app.set_firewall_section(7);
                Ok("TLS inspection settings opened without changing consent, scope, or enforcement".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::NetworkDeviceDetails(prefill) => {
                let devices = resolve_assistant_network_devices(state, &prefill);
                let Some(device) = devices.first().cloned() else {
                    return Err("the network device referenced by the finding is no longer in local inventory".to_string());
                };
                app.set_current_tab(network::graph::NETWORK_GRAPH_TAB_ID);
                state.network_graph_selected_id = Some(device.id.clone());
                update_network_graph_model(app, state);
                show_network_device_details(app, state, &device);
                if actions.iter().any(|action| action == "name_device") {
                    app.set_network_device_edit_open(true);
                }
                Ok(format!(
                    "Network device details opened for {}",
                    device.display_name()
                ))
            }
            assistant::adjust::AssistantAdjustPlan::NetworkGraphHighlightDevices(prefill) => {
                let devices = resolve_assistant_network_devices(state, &prefill);
                if devices.is_empty() {
                    return Err("the network device referenced by the finding is no longer in local inventory".to_string());
                }
                state.network_graph_assistant_highlights.clear();
                for device in &devices {
                    state
                        .network_graph_assistant_highlights
                        .insert(device.id.clone());
                }
                state.network_graph_selected_id = devices.first().map(|device| device.id.clone());
                app.set_current_tab(network::graph::NETWORK_GRAPH_TAB_ID);
                update_network_graph_model(app, state);
                Ok(format!(
                    "Network graph opened with {} device(s) highlighted",
                    devices.len()
                ))
            }
            assistant::adjust::AssistantAdjustPlan::ScorecardDetails { item_key } => {
                let Some(item) = state
                    .scorecard_items
                    .iter()
                    .find(|item| item.item_key == item_key)
                    .cloned()
                else {
                    return Err("the scorecard item referenced by the finding is not in the current scorecard result".to_string());
                };
                app.set_current_tab(scorecard::SCORECARD_TAB_ID);
                state.scorecard_selected_key = Some(item.item_key.clone());
                refresh_scorecard_table(app, state);
                open_scorecard_item_details(app, state, &item);
                Ok("Scorecard details opened for the referenced item".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::AssistantSettings {
                focus,
                group,
                mute_app,
            } => {
                app.set_current_tab(9);
                app.set_settings_category(7);
                let mut message = match focus {
                    assistant::adjust::AssistantSettingsFocus::Sensitivity => {
                        app.set_assistant_settings_focus(1);
                        app.invoke_focus_assistant_sensitivity_control();
                        "Assistant settings opened with Sensitivity focused".to_string()
                    }
                    assistant::adjust::AssistantSettingsFocus::FindingGroups => {
                        app.set_assistant_settings_focus(2);
                        app.invoke_focus_assistant_group_controls();
                        format!(
                            "Assistant settings opened with the {} finding-group control focused",
                            group.as_deref().unwrap_or("referenced")
                        )
                    }
                    assistant::adjust::AssistantSettingsFocus::MutedApplications => {
                        app.set_assistant_settings_focus(3);
                        "Assistant settings opened at Muted applications".to_string()
                    }
                };
                if let Some(app_fact) = mute_app.as_deref() {
                    let Some(stored_key) = finding_mute_key
                        .as_deref()
                        .map(assistant::canonical_app_mute_key)
                        .filter(|key| !key.is_empty())
                    else {
                        return Err(format!(
                            "no deterministic application mute key is available for {app_fact:?}; nothing was muted"
                        ));
                    };
                    state.assistant_pending_mute_key = Some(stored_key.clone());
                    state.assistant_pending_mute_display = Some(stored_key.clone());
                    app.set_assistant_pending_mute_display(stored_key.clone().into());
                    app.set_assistant_pending_mute_detail(
                        format!(
                            "Mute Assistant findings for {stored_key} on this device? This hides exact normalized-key findings across destinations until you unmute it. It does not change firewall rules or application network access."
                        )
                        .into(),
                    );
                    app.set_assistant_pending_mute_visible(true);
                    message.push_str(
                        "; the application mute is staged as a draft and runs only after Confirm mute",
                    );
                } else {
                    clear_assistant_pending_mute(app, state);
                }
                message.push_str("; no setting was changed");
                Ok(message)
            }
            assistant::adjust::AssistantAdjustPlan::AppDetails { app: app_name } => {
                if !state.rows.values().any(|conn| conn.app == app_name) {
                    return Err(format!(
                        "application {app_name:?} has no currently observed connection, so its existing app details cannot be opened"
                    ));
                }
                state.selected_app = Some(app_name.clone());
                let icon = icon_for_named_app(state, &app_name);
                show_app_details(app, state, &app_name, icon);
                Ok("Application details opened for the referenced application".to_string())
            }
        }
    })();

    match outcome {
        Ok(message) => {
            let message = assistant_navigation_status(&message);
            app.set_assistant_review_visible(false);
            app.set_details_rule_choice_open(false);
            app.set_assistant_status_text(message.clone().into());
            app.set_status_text(message.into());
        }
        Err(error) => {
            app.set_assistant_status_text(
                format!("Assistant target unavailable: {error}; no change was applied.").into(),
            );
        }
    }
}

pub(crate) fn open_assistant_case(app: &AppWindow, state: &mut AppState, case_id: &str) {
    app.set_details_visible(false);
    app.set_details_rule_choice_open(false);
    app.set_assistant_review_visible(true);
    let target = state.assistant_result.as_ref().and_then(|result| {
        result
            .findings
            .iter()
            .position(|finding| finding.stable_key.as_str() == case_id)
            .map(|index| (index, result.findings.len()))
    });
    let Some((index, visible_case_count)) = target else {
        refresh_assistant_panel(app, state);
        if state.assistant_review_enabled && state.assistant_result.is_some() {
            app.set_assistant_status_text(scorecard::ASSISTANT_CASE_UNAVAILABLE_STATUS.into());
        }
        return;
    };
    state.assistant_visible_rows = state
        .assistant_visible_rows
        .max(index.saturating_add(1))
        .min(visible_case_count);
    state.assistant_expanded_keys.insert(case_id.to_string());
    refresh_assistant_panel(app, state);
}

pub(crate) fn assistant_followup_review_message(
    state: &mut AppState,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
) -> String {
    if !state.assistant_review_enabled {
        "Review is off, so no follow-up review was queued.".to_string()
    } else if queue_assistant_review(
        state,
        tx,
        assistant::ui_glue::AssistantReviewTrigger::Manual,
    ) {
        "A deterministic review is refreshing the remaining results.".to_string()
    } else if state.assistant_throttle.in_flight() {
        "A follow-up review is queued after the current review.".to_string()
    } else {
        "A follow-up review is queued behind the one-minute throttle.".to_string()
    }
}

pub(crate) fn handle_assistant_dismiss_request(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    row: i32,
    scope_index: i32,
) {
    let Some(finding) = state
        .assistant_result
        .as_ref()
        .and_then(|result| result.findings.get(row.max(0) as usize))
        .cloned()
    else {
        app.set_assistant_status_text(
            "The finding is no longer current; no dismissal was stored.".into(),
        );
        return;
    };
    let keys = finding
        .finding_keys
        .iter()
        .filter_map(|key| assistant::StableKey::from_canonical(key.clone()).ok())
        .collect::<Vec<_>>();
    if keys.is_empty() {
        app.set_assistant_status_text(
            "The finding key is invalid; no dismissal was stored.".into(),
        );
        return;
    }
    let (scope, until, label) = match scope_index {
        0 => (assistant::DismissalScope::Once, None, "this once"),
        1 => (
            assistant::DismissalScope::ThirtyDays,
            Some(now_unix().saturating_add(30 * 24 * 60 * 60)),
            "for 30 days",
        ),
        2 => (
            assistant::DismissalScope::AlwaysForItem,
            None,
            "always for this item",
        ),
        _ => {
            app.set_assistant_status_text(
                "Unknown dismissal choice; no dismissal was stored.".into(),
            );
            return;
        }
    };
    let dismissals = keys
        .iter()
        .map(|finding_key| assistant::AssistantDismissal {
            finding_key: finding_key.clone(),
            scope,
            until,
        })
        .collect::<Vec<_>>();
    if let Err(error) = assistant::store::save_dismissals(db, &dismissals) {
        app.set_assistant_status_text(
            format!("Could not store the local dismissal: {error}. Nothing was hidden.").into(),
        );
        return;
    }
    let hidden_count = dismissals.len().max(1);
    if let Some(result) = state.assistant_result.as_mut()
        && let Some(position) = result
            .findings
            .iter()
            .position(|candidate| candidate.stable_key == finding.stable_key)
    {
        result.findings.remove(position);
        assistant::review::prune_removed_cases_from_findings_indexes(
            &mut result.item_findings,
            &mut result.device_findings,
            &BTreeSet::from([finding.stable_key.clone()]),
        );
        result.total_findings = result.total_findings.saturating_sub(hidden_count);
        result.total_cases = result.total_cases.saturating_sub(1);
        result.dismissed_findings = result.dismissed_findings.saturating_add(hidden_count);
    }
    state.mark_scorecard_presentation_changed();
    state.assistant_expanded_keys.remove(&finding.stable_key);
    refresh_assistant_local_data_status(app, db);
    let review_message = assistant_followup_review_message(state, tx);
    refresh_assistant_panel(app, state);
    refresh_scorecard_table(app, state);
    refresh_open_details(app, state);
    refresh_network_graph_if_visible(app, state);
    app.set_assistant_status_text(
        format!(
            "Dismissed {hidden_count} finding(s) {label}; stored only on this device. Restore is available in Settings > Assistant. {review_message}"
        )
        .into(),
    );
}

pub(crate) fn handle_assistant_mute_request(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    finding: &assistant::ui_glue::AssistantFindingView,
) {
    let Some(stored_key) = finding
        .app_mute_key
        .as_deref()
        .map(assistant::canonical_app_mute_key)
        .filter(|key| !key.is_empty())
    else {
        app.set_assistant_status_text(
            "No deterministic application key is available for this case, so the app mute was not stored. Nothing was hidden."
                .into(),
        );
        return;
    };
    confirm_assistant_app_mute(app, state, db, tx, stored_key.clone(), stored_key);
}

fn clear_assistant_pending_mute(app: &AppWindow, state: &mut AppState) {
    state.assistant_pending_mute_key = None;
    state.assistant_pending_mute_display = None;
    app.set_assistant_pending_mute_visible(false);
    app.set_assistant_pending_mute_display("".into());
    app.set_assistant_pending_mute_detail("".into());
}

pub(crate) fn cancel_assistant_pending_mute(app: &AppWindow, state: &mut AppState) {
    let had_pending = state.assistant_pending_mute_key.is_some();
    clear_assistant_pending_mute(app, state);
    app.set_assistant_settings_status_text(
        if had_pending {
            "The staged application mute was cancelled. Nothing was hidden."
        } else {
            "There is no staged application mute to cancel."
        }
        .into(),
    );
}

pub(crate) fn handle_assistant_pending_mute_confirm(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
) {
    let Some(stored_key) = state.assistant_pending_mute_key.clone() else {
        app.set_assistant_settings_status_text(
            "There is no staged application mute to confirm; nothing was hidden.".into(),
        );
        return;
    };
    let display = state
        .assistant_pending_mute_display
        .clone()
        .unwrap_or_else(|| stored_key.clone());
    clear_assistant_pending_mute(app, state);
    confirm_assistant_app_mute(app, state, db, tx, stored_key, display);
}

fn confirm_assistant_app_mute(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    stored_key: String,
    display: String,
) {
    let mute = assistant::AssistantAppMute {
        app_key: stored_key.clone(),
        display: display.clone(),
        created: now_unix(),
    };
    if let Err(error) = assistant::store::save_app_mute(db, &mute) {
        app.set_assistant_status_text(
            format!("Could not store the local app mute: {error}. Nothing was hidden.").into(),
        );
        return;
    }

    let mut hidden_count = 0_usize;
    let mut removed_cases = 0_usize;
    if let Some(result) = state.assistant_result.as_mut() {
        let matches_mute = |candidate: &assistant::ui_glue::AssistantFindingView| {
            candidate
                .app_mute_keys
                .iter()
                .any(|key| assistant::canonical_app_mute_key(key) == stored_key)
        };
        let removed_stable_keys = result
            .findings
            .iter()
            .filter(|candidate| matches_mute(candidate))
            .map(|candidate| candidate.stable_key.clone())
            .collect::<Vec<_>>();
        result.findings.retain(|candidate| {
            let remove = matches_mute(candidate);
            if remove {
                hidden_count += candidate.finding_keys.len().max(1);
                removed_cases += 1;
            }
            !remove
        });
        let removed_stable_keys = removed_stable_keys.into_iter().collect::<BTreeSet<_>>();
        for stable_key in &removed_stable_keys {
            state.assistant_expanded_keys.remove(stable_key);
        }
        assistant::review::prune_removed_cases_from_findings_indexes(
            &mut result.item_findings,
            &mut result.device_findings,
            &removed_stable_keys,
        );
        result.total_findings = result.total_findings.saturating_sub(hidden_count);
        result.total_cases = result.total_cases.saturating_sub(removed_cases);
        result.dismissed_findings = result.dismissed_findings.saturating_add(hidden_count);
    }
    state.mark_scorecard_presentation_changed();
    refresh_assistant_local_data_status(app, db);
    refresh_assistant_muted_list(app, db);
    let review_message = assistant_followup_review_message(state, tx);
    refresh_assistant_panel(app, state);
    refresh_scorecard_table(app, state);
    refresh_open_details(app, state);
    refresh_network_graph_if_visible(app, state);
    let message = format!(
        "Muted Assistant findings for {display} on this device. Future findings with the same normalized basename key are hidden across destinations; this is not signature-proof identity. Unmute individual keys in Settings > Assistant under Muted applications; Restore dismissed there still clears every dismissal and app mute. {review_message}"
    );
    app.set_assistant_status_text(message.clone().into());
    app.set_assistant_settings_status_text(message.into());
}

pub(crate) fn handle_assistant_suggestion_request(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    row: i32,
    slot: i32,
) {
    let Some((finding, action, app_wide_mute, suggestion_id)) = state
        .assistant_result
        .as_ref()
        .and_then(|result| result.findings.get(row.max(0) as usize))
        .and_then(|finding| {
            finding
                .suggestions
                .get(slot.max(0) as usize)
                .map(|suggestion| {
                    (
                        finding.clone(),
                        suggestion.action.clone(),
                        suggestion.app_wide,
                        suggestion.id.clone(),
                    )
                })
        })
    else {
        app.set_assistant_status_text(
            "That suggested next step is no longer available; nothing was changed.".into(),
        );
        return;
    };
    match action {
        assistant::AssistantSuggestionAction::Adjust(adjust_index) => {
            handle_assistant_adjust_request_with_action(
                app,
                state,
                row,
                adjust_index as i32,
                Some(suggestion_id.as_str()),
            );
        }
        assistant::AssistantSuggestionAction::KeepWatching => {
            handle_assistant_dismiss_request(app, state, db, tx, row, 0);
        }
        assistant::AssistantSuggestionAction::MuteApp if app_wide_mute => {
            handle_assistant_mute_request(app, state, db, tx, &finding);
        }
        assistant::AssistantSuggestionAction::MuteApp => {
            handle_assistant_dismiss_request(app, state, db, tx, row, 2);
        }
    }
}
