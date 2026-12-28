use crate::*;

pub(crate) fn start_adblock_status_worker(tx: crossbeam_channel::Sender<AdblockUiMessage>) {
    spawn_named("snm-adblock-ui", move || {
        let mut published_service_install_state = None;
        let mut last_daemon_available = None;
        loop {
            let mut status = adblock_client::status();
            // The two permissively licensed defaults ship compressed with the
            // application so first-run filtering works offline. Install them
            // exactly once; later refresh jobs replace them from upstream.
            if !ADBLOCK_SEED_ATTEMPTED.swap(true, Ordering::SeqCst)
                && let Ok(existing) = &status
                && let Ok(inserted) = seed_missing_bundled_adblock_lists(existing)
                && inserted > 0
            {
                status = adblock_client::status();
            }
            let daemon_available = status.is_ok();
            if snm_app::service_install::should_probe_service_install_state(
                published_service_install_state,
                last_daemon_available,
                daemon_available,
            ) {
                let installed = snm_app::service_install::daemon_service_installed();
                if published_service_install_state != Some(installed) {
                    let _ = tx.send(AdblockUiMessage::ServiceInstallState(installed));
                    published_service_install_state = Some(installed);
                }
            }
            last_daemon_available = Some(daemon_available);
            let _ = tx.send(AdblockUiMessage::Status(status.map(Box::new)));
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

pub(crate) fn record_adblock_list_update_result(
    db: &Db,
    list_id: u32,
    result: &Result<bool, String>,
) {
    let (success, reason) = match result {
        Ok(_) => (
            true,
            snm_app::assistant::status_history::StatusReasonCode::Ok,
        ),
        Err(error) => (
            false,
            snm_app::assistant::status_history::classify_list_update_error(error),
        ),
    };
    let _ = snm_app::assistant::status_history::record_list_update_outcome(
        db,
        list_id,
        success,
        reason,
        snm_app::assistant::status_history::now_unix_ms(),
    );
}

pub(crate) fn update_all_adblock_lists(db: &Db) -> Result<(String, Vec<(String, String)>), String> {
    let status = adblock_client::status()?;
    struct Job {
        list_id: u32,
        name: String,
        license: String,
        category: String,
        url: String,
    }
    let mut jobs = Vec::new();
    for feed in ADBLOCK_DEFAULT_FEEDS {
        if !status.lists.iter().any(|list| list.list_id == feed.list_id) {
            jobs.push(Job {
                list_id: feed.list_id,
                name: feed.name.into(),
                license: feed.license.into(),
                category: default_adblock_category(feed.list_id).into(),
                url: feed.url.into(),
            });
        }
    }
    for list in status.lists {
        if let Some(url) = list.url {
            jobs.push(Job {
                list_id: list.list_id,
                name: list.name,
                license: list.license,
                category: list.category,
                url,
            });
        }
    }
    if jobs.is_empty() {
        return Ok(("No remote adblock lists are configured".into(), Vec::new()));
    }
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut errors = Vec::new();
    for job in jobs {
        let result = download_text_capped(&job.url, db).and_then(|content| {
            let Some(content) = content else {
                return Ok(false);
            };
            adblock_client::replace_list(
                job.list_id,
                &job.name,
                &job.license,
                &job.category,
                Some(job.url.clone()),
                content,
            )?;
            Ok(true)
        });
        record_adblock_list_update_result(db, job.list_id, &result);
        match result {
            Ok(true) => updated += 1,
            Ok(false) => unchanged += 1,
            Err(e) => errors.push((job.name.clone(), e)),
        }
    }
    let failure_text = errors
        .iter()
        .map(|(name, error)| format!("{name}: {error}"))
        .collect::<Vec<_>>()
        .join("; ");
    if errors.is_empty() {
        Ok((
            format!("Updated {updated} adblock lists; {unchanged} unchanged"),
            errors,
        ))
    } else if updated > 0 {
        Ok((
            format!("Updated {updated} adblock lists; {failure_text}"),
            errors,
        ))
    } else {
        Err(failure_text)
    }
}

pub(crate) fn start_adblock_list_updates(
    tx: crossbeam_channel::Sender<AdblockUiMessage>,
    db: Arc<Db>,
) -> bool {
    if ADBLOCK_UPDATE_RUNNING.swap(true, Ordering::SeqCst) {
        return false;
    }
    std::thread::spawn(move || {
        let (succeeded, message, failures) = match update_all_adblock_lists(&db) {
            Ok((message, failures)) => (failures.is_empty(), message, failures),
            Err(e) => (
                false,
                format!("Adblock list update failed: {e}"),
                vec![("adblock lists".into(), e)],
            ),
        };
        let _ = tx.send(AdblockUiMessage::ListUpdateSummary(message));
        for (name, error) in failures {
            let _ = tx.send(AdblockUiMessage::ListUpdateFailed(name, error));
        }
        let _ = tx.send(AdblockUiMessage::UpdatesFinished(succeeded));
        let _ = tx.send(AdblockUiMessage::Status(
            adblock_client::status().map(Box::new),
        ));
        ADBLOCK_UPDATE_RUNNING.store(false, Ordering::SeqCst);
    });
    true
}

pub(crate) fn maybe_schedule_adblock_updates(
    db: &Arc<Db>,
    tx: &crossbeam_channel::Sender<AdblockUiMessage>,
) {
    let index = db
        .get_setting("adblock_update_index", "1")
        .parse::<i32>()
        .unwrap_or(1);
    let interval = match index {
        1 => 24 * 60 * 60,
        2 => 7 * 24 * 60 * 60,
        _ => return,
    };
    let now = now_unix();
    let last = db
        .get_setting("last_adblock_update", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if now.saturating_sub(last) < interval {
        return;
    }
    // Spread update requests without coordinating with any remote service. The
    // first run uses a short delay; later daily/weekly runs use up to thirty
    // minutes, as required for feed operators.
    let maximum_jitter = if last == 0 { 120 } else { 30 * 60 };
    let not_before = db
        .get_setting("next_adblock_update", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if not_before == 0 {
        let jitter = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
            % (maximum_jitter as u32 + 1)) as i64;
        db.set_setting("next_adblock_update", &(now + jitter).to_string());
        return;
    }
    if now < not_before {
        return;
    }
    start_adblock_list_updates(tx.clone(), Arc::clone(db));
}

pub(crate) fn suggested_category_rank(category: &str) -> usize {
    match category {
        "Core & Privacy" => 0,
        "Security" => 1,
        "Multipurpose" => 2,
        "Annoyances" => 3,
        "Resource Abuse & Mining" => 4,
        "Regional" => 5,
        _ => 6,
    }
}

pub(crate) fn suggested_adblock_rows() -> Vec<SuggestedAdblockRow> {
    let installed_urls = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| {
            status.as_ref().map(|status| {
                status
                    .lists
                    .iter()
                    .filter_map(|list| list.url.clone())
                    .collect::<HashSet<_>>()
            })
        })
        .unwrap_or_default();
    let pending = PENDING_SUGGESTED_ADBLOCK
        .lock()
        .map(|pending| pending.clone())
        .unwrap_or_default();
    let mut rows = SUGGESTED_ADBLOCK_FEEDS
        .iter()
        .enumerate()
        .map(|(index, feed)| SuggestedAdblockRow {
            feed_index: index as i32,
            name: feed.name.into(),
            url: feed.url.into(),
            category: feed.category.into(),
            license: feed.license.into(),
            description: feed.description.into(),
            installed: installed_urls.contains(feed.url),
            pending: pending.contains(&index),
            is_header: false,
            collapsed: false,
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| suggested_category_rank(&row.category));
    let collapsed_groups = COLLAPSED_ADBLOCK_GROUPS
        .lock()
        .map(|groups| groups.clone())
        .unwrap_or_default();
    let mut grouped = Vec::with_capacity(rows.len() + 8);
    let mut index = 0usize;
    while index < rows.len() {
        let category = rows[index].category.clone();
        let end = rows[index..]
            .iter()
            .position(|row| row.category != category)
            .map(|offset| index + offset)
            .unwrap_or(rows.len());
        let collapsed = collapsed_groups.contains(category.as_str());
        grouped.push(SuggestedAdblockRow {
            feed_index: -1,
            name: category.clone(),
            url: "".into(),
            category: category.clone(),
            license: "".into(),
            description: format!("{} lists", end - index).into(),
            installed: false,
            pending: false,
            is_header: true,
            collapsed,
        });
        if !collapsed {
            grouped.extend(rows[index..end].iter().cloned());
        }
        index = end;
    }
    grouped
}

pub(crate) fn refresh_suggested_adblock_rows(app: &AppWindow) {
    app.set_suggested_adblock_rows(ModelRc::new(VecModel::from(suggested_adblock_rows())));
}

pub(crate) fn apply_adblock_status(
    app: &AppWindow,
    status: &snm_core::AdblockStatus,
    load_personal: bool,
    state: Option<&mut AppState>,
) {
    if let Ok(mut cached) = LAST_ADBLOCK_STATUS.lock() {
        *cached = Some(status.clone());
    }
    app.set_adblock_enabled(status.enabled);
    app.set_adblock_running(status.resolver_running);
    app.set_adblock_paused(status.paused_until_unix_ms != 0);
    app.set_adblock_error_text(status.last_error.clone().unwrap_or_default().into());
    app.set_adblock_encrypted_status_text(encrypted_dns_status_text(status).into());
    if load_personal {
        app.set_adblock_encrypted_dns_index(encrypted_dns_index(&status.encrypted_dns));
        app.set_adblock_encrypted_custom_text(
            encrypted_dns_custom_text(&status.encrypted_dns).into(),
        );
        app.set_adblock_encrypted_exceptions_text(
            status.encrypted_dns.exceptions.join(", ").into(),
        );
        app.set_adblock_encrypted_timeout_text(
            status.encrypted_dns.failover_timeout_ms.to_string().into(),
        );
        app.set_adblock_encrypted_fallback(status.encrypted_dns.allow_plain_fallback);
    }
    let blocked_percent = if status.stats.queries_total > 0 {
        (status.stats.blocked_total as f64 * 100.0) / status.stats.queries_total as f64
    } else {
        0.0
    };
    app.set_adblock_status_text(
        format!(
            "{} · {} domain + {} network rules",
            if status.paused_until_unix_ms != 0 {
                "paused"
            } else if status.resolver_running {
                "active"
            } else {
                "stopped"
            },
            status.domain_rule_count,
            status.network_rule_count,
        )
        .into(),
    );
    app.set_adblock_queries_text(status.stats.queries_total.to_string().into());
    app.set_adblock_blocked_text(status.stats.blocked_total.to_string().into());
    app.set_adblock_percent_text(format!("{blocked_percent:.1}%").into());
    app.set_adblock_rules_text(
        format!(
            "{} domain + {} network",
            status.domain_rule_count, status.network_rule_count
        )
        .into(),
    );
    app.set_adblock_listen_text(status.bound_addresses.join(", ").into());
    app.set_adblock_active_domains_text(status.stats.active_unique_domains.to_string().into());
    let mut blocked_counts = HashMap::<&str, u32>::new();
    for query in &status.recent_queries {
        if query.result == "blocked" {
            *blocked_counts.entry(query.name.as_str()).or_insert(0) += 1;
        }
    }
    let mut top_blocked = blocked_counts.into_iter().collect::<Vec<_>>();
    top_blocked.sort_by(|(name_a, count_a), (name_b, count_b)| {
        count_b.cmp(count_a).then_with(|| name_a.cmp(name_b))
    });
    app.set_adblock_top_blocked_text(if top_blocked.is_empty() {
        "none".into()
    } else {
        top_blocked
            .iter()
            .take(2)
            .map(|(name, count)| format!("{name} ×{count}"))
            .collect::<Vec<_>>()
            .join(", ")
            .into()
    });
    let last_update = status
        .lists
        .iter()
        .map(|list| list.updated_unix_ms)
        .max()
        .unwrap_or(0);
    app.set_adblock_last_update_text(
        if last_update == 0 {
            "never".into()
        } else {
            format_unix_time((last_update / 1000) as i64)
        }
        .into(),
    );
    app.set_adblock_block_answer_index(if status.blocked_answer == "Nxdomain" {
        1
    } else {
        0
    });
    app.set_adblock_query_log_index(match status.query_log_mode.as_str() {
        "Full" => 0,
        "Off" => 2,
        _ => 1,
    });
    if load_personal {
        app.set_adblock_allow_text(status.personal_allow_content.clone().into());
        app.set_adblock_block_text(status.personal_block_content.clone().into());
    }

    let lists = status
        .lists
        .iter()
        .map(|list| AdblockListRow {
            list_id: list.list_id as i32,
            name: list.name.clone().into(),
            url: list.url.clone().unwrap_or_else(|| "built in".into()).into(),
            category: if list.category.is_empty() {
                "Custom".into()
            } else {
                list.category.clone().into()
            },
            license: list.license.clone().into(),
            rules: (list.domain_rules + list.network_rules).to_string().into(),
            unsupported: list.unsupported_lines.to_string().into(),
            updated: {
                let updated = format_unix_time((list.updated_unix_ms / 1000) as i64);
                let age_ms =
                    ((now_unix().max(0) as u64) * 1000).saturating_sub(list.updated_unix_ms);
                if age_ms > 30 * 86_400_000 {
                    format!("{updated} · stale").into()
                } else {
                    updated.into()
                }
            },
            enabled: list.enabled,
            assistant_highlighted: ASSISTANT_ADBLOCK_LIST_FOCUS
                .lock()
                .ok()
                .and_then(|focus| *focus)
                == Some(list.list_id),
        })
        .collect::<Vec<_>>();
    app.set_adblock_list_rows(ModelRc::new(VecModel::from(lists)));

    refresh_suggested_adblock_rows(app);

    let filter = app.get_adblock_query_filter().trim().to_lowercase();
    let icon_preferences = state
        .as_deref()
        .map(|state| state.icon_preferences)
        .unwrap_or_default();
    let mut state = state;
    let queries = status
        .recent_queries
        .iter()
        .rev()
        .filter(|query| {
            filter.is_empty()
                || query.name.to_lowercase().contains(&filter)
                || query.query_type.to_lowercase().contains(&filter)
                || query.result.to_lowercase().contains(&filter)
                || query
                    .matched_pattern
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&filter)
                || query
                    .client_process_name
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&filter)
        })
        .map(|query| {
            // CAT-10/CAT-12: the "asking application" and the domain's catalog
            // name are resolved only at display time, from the GUI's own
            // catalog and session caches — the daemon records raw facts only.
            let client = state
                .as_deref()
                .map(|s| adblock_query_client_label(s, query))
                .unwrap_or_else(|| {
                    query
                        .client_process_name
                        .clone()
                        .unwrap_or_else(|| "—".into())
                });
            let catalog_match = state
                .as_deref_mut()
                .and_then(|s| cached_domain_lookup(s, &query.name));
            let list_category = query
                .list_id
                .and_then(|list_id| status.lists.iter().find(|list| list.list_id == list_id))
                .map(|list| list.category.as_str())
                .filter(|category| !category.trim().is_empty());
            let catalog_brand_icon = catalog_match
                .as_ref()
                .filter(|found| icon_preferences.show_brand_logos && !found.icon.trim().is_empty())
                .map(|found| {
                    icons::catalog_or_category_icon(&found.icon, &found.category, icon_preferences)
                });
            let catalog_icon = catalog_match
                .as_ref()
                .map(|found| icons::category_icon(&found.category));
            let icon = catalog_brand_icon
                .or_else(|| list_category.map(icons::category_icon))
                .or(catalog_icon)
                .unwrap_or_else(|| icons::category_icon("domain"));
            let catalog = catalog_match
                .map(|found| {
                    let display = catalog_match_display_name(&found, &query.name);
                    if found.category.is_empty() {
                        display
                    } else {
                        format!("{display} · {}", found.category)
                    }
                })
                .unwrap_or_else(|| "—".into());
            AdblockQueryRow {
                time: format_unix_time((query.time_unix_ms / 1000) as i64).into(),
                name: query.name.clone().into(),
                query_type: query.query_type.clone().into(),
                result: query.result.clone().into(),
                pattern: query
                    .matched_pattern
                    .clone()
                    .or_else(|| query.list_id.map(|id| format!("list {id}")))
                    .unwrap_or_else(|| "—".into())
                    .into(),
                client: client.into(),
                catalog: catalog.into(),
                icon,
            }
        })
        .collect::<Vec<_>>();
    app.set_adblock_query_rows(ModelRc::new(VecModel::from(queries)));
}
