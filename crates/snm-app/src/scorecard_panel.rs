use crate::*;

pub(crate) fn scorecard_sort_from_index(index: i32) -> scorecard::ScoreSort {
    match index {
        1 => scorecard::ScoreSort::Name,
        2 => scorecard::ScoreSort::LastSeen,
        3 => scorecard::ScoreSort::Newest,
        _ => scorecard::ScoreSort::Score,
    }
}

/// Resolve the scorecard rows exactly as the tab currently presents them. The
/// logical item list is already in the current stable/sorted order; rebuilding
/// the bounded presentation applies the live mode, query, band, review, and
/// New-this-week controls without cloning the underlying scored items.
pub(crate) fn scorecard_export_items<'a>(
    app: &AppWindow,
    state: &'a AppState,
) -> Vec<&'a scorecard::ScoredItem> {
    let mode = if app.get_scorecard_mode_index() == 0 {
        scorecard::PresentationMode::Applications
    } else {
        scorecard::PresentationMode::Destinations
    };
    let (rows, _) = scorecard::build_table_rows(
        &state.scorecard_items,
        &state.filter,
        app.get_scorecard_band_filter(),
        app.get_scorecard_needs_review_only(),
        app.get_scorecard_new_this_week_only(),
        now_unix(),
        mode,
    );
    let items_by_key = state
        .scorecard_items
        .iter()
        .map(|item| (item.item_key.as_str(), item))
        .collect::<HashMap<_, _>>();
    rows.iter()
        .filter_map(|row| items_by_key.get(row.item_key.as_str()).copied())
        .collect()
}

/// Queue a bounded worker-local resource warm-up without scoring or emitting
/// a Scorecard result. This preserves the explicit hidden-window scoring
/// boundary: the worker opens/validates its catalog and touches small read-only
/// scoring metadata tables, but no item is scored merely because the window is
/// hidden or notifications are disabled.
pub(crate) fn submit_scorecard_resource_warmup(tx: &Sender<scorecard::ScorecardRunRequest>) {
    let now = now_unix();
    let _ = tx.try_send(scorecard::ScorecardRunRequest {
        run_id: 0,
        cutoff_unix: now,
        now_unix: now,
        live_connections: Vec::new(),
        blacklist: Arc::new(Mutex::new(None)),
        geo: Arc::new(GeoResolver::empty()),
        resort: false,
        warmup_only: true,
    });
}

pub(crate) fn submit_scorecard_run(
    tx: &Sender<scorecard::ScorecardRunRequest>,
    state: &mut AppState,
    current_tab: i32,
    window_visible: bool,
    details_visible: bool,
    resort: bool,
) -> bool {
    if !scorecard::should_request_run_with_notifications(
        current_tab,
        window_visible,
        details_visible,
        state.scorecard_notifications_enabled,
    ) {
        return false;
    }
    state.scorecard_run_counter = state.scorecard_run_counter.wrapping_add(1);
    let now = now_unix();
    let retention = history_retention_secs_for_index(state.history_index);
    let live_connections = state
        .rows
        .values()
        .map(|conn| {
            let (first_seen, last_seen) = state
                .activity
                .peek(&conn.key)
                .map(|activity| {
                    (
                        instant_to_unix(activity.first_seen),
                        instant_to_unix(activity.last_seen),
                    )
                })
                .unwrap_or((now, now));
            scorecard::LiveScorecardConnection {
                conn: conn.clone(),
                first_seen,
                last_seen,
                outbound_initiation_observed: state.outbound_initiations.contains(&conn.key),
            }
        })
        .collect();
    let request = scorecard::ScorecardRunRequest {
        run_id: state.scorecard_run_counter,
        cutoff_unix: now.saturating_sub(retention),
        now_unix: now,
        live_connections,
        blacklist: Arc::clone(&state.shared_blacklist_matcher),
        geo: Arc::clone(&state.geo),
        resort,
        warmup_only: false,
    };
    if tx.try_send(request).is_ok() {
        state.scorecard_in_flight = true;
        state.scorecard_last_submitted_at = Some(std::time::Instant::now());
        true
    } else {
        false
    }
}

pub(crate) fn submit_scorecard_run_if_possible(
    state: &mut AppState,
    current_tab: i32,
    window_visible: bool,
    details_visible: bool,
    resort: bool,
) -> bool {
    let tx = SCORECARD_REQUEST_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(tx) = tx else { return false };
    submit_scorecard_run(
        &tx,
        state,
        current_tab,
        window_visible,
        details_visible,
        resort,
    )
}

pub(crate) fn detail_rows_from_score(rows: Vec<scorecard::ScoreDetailRow>) -> Vec<DetailRow> {
    rows.into_iter()
        .map(|row| {
            let mut detail = if row.is_section {
                detail_section(&row.label)
            } else {
                detail_row(&row.label, &row.value)
            };
            if !row.history.is_empty() {
                let skip = row
                    .history
                    .len()
                    .saturating_sub(scorecard::SCORECARD_HISTORY_DAYS as usize);
                let points = row.history.iter().skip(skip).collect::<Vec<_>>();
                detail.history_heights = ModelRc::new(VecModel::from(
                    points
                        .iter()
                        .map(|point| 3 + (point.score.clamp(0, 100) * 29 + 50) / 100)
                        .collect::<Vec<_>>(),
                ));
                detail.history_bands = ModelRc::new(VecModel::from(
                    points
                        .iter()
                        .map(|point| scorecard::band_index(point.band))
                        .collect::<Vec<_>>(),
                ));
            }
            detail
        })
        .collect()
}

pub(crate) fn score_details_for_conn(
    state: &mut AppState,
    conn: &Connection,
    current_tab: i32,
    window_visible: bool,
) -> ScoreDetailsPresentation {
    let key = scorecard::item_key_for_connection(conn);
    let item = key.as_deref().and_then(|key| {
        state
            .scorecard_items
            .iter()
            .find(|item| item.item_key == key)
    });
    let attention_first = item.is_some_and(|item| item.result.attention_score >= 25);
    let score_visible = item.is_some();
    let decision = item.map(|item| item.decision).unwrap_or(-1);
    let missing = item.is_none();
    let assistant_case_id = key
        .as_deref()
        .and_then(|item_key| {
            scorecard::badge_for_item(
                state
                    .assistant_result
                    .as_ref()
                    .map(|result| &result.item_findings),
                state.assistant_review_enabled,
                item_key,
            )
        })
        .map(|badge| badge.case_id)
        .unwrap_or_default();
    let rows = detail_rows_from_score(scorecard::score_detail_rows(
        item,
        state.scorecard_learning_enabled,
    ));
    if missing && key.is_some() && !state.scorecard_in_flight {
        submit_scorecard_run_if_possible(state, current_tab, window_visible, true, false);
    }
    ScoreDetailsPresentation {
        rows,
        attention_first,
        score_visible,
        decision,
        assistant_case_id,
    }
}

pub(crate) fn score_details_for_app(
    state: &mut AppState,
    conns: &[Connection],
    current_tab: i32,
    window_visible: bool,
) -> Vec<DetailRow> {
    let app_keys = conns
        .iter()
        .filter_map(scorecard::item_key_for_connection)
        .filter_map(|key| key.split_once('|').map(|(app, _)| app.to_string()))
        .collect::<HashSet<_>>();
    let items = state
        .scorecard_items
        .iter()
        .filter(|item| app_keys.contains(&item.app_key))
        .collect::<Vec<_>>();
    let missing = items.is_empty();
    let rows = detail_rows_from_score(scorecard::app_score_rows(
        &items,
        state.scorecard_learning_enabled,
        now_unix(),
    ));
    if missing && !app_keys.is_empty() && !state.scorecard_in_flight {
        submit_scorecard_run_if_possible(state, current_tab, window_visible, true, false);
    }
    rows
}

pub(crate) fn scorecard_item_for_connection(
    state: &AppState,
    conn: &Connection,
) -> Option<scorecard::ScoredItem> {
    let key = scorecard::item_key_for_connection(conn)?;
    state
        .scorecard_items
        .iter()
        .find(|item| item.item_key == key)
        .cloned()
}

pub(crate) fn details_show_scorecard_item(
    app: &AppWindow,
    state: &AppState,
    item: &scorecard::ScoredItem,
) -> bool {
    app.get_details_visible()
        && app.get_details_context_kind().as_str() == "connection"
        && state.selected_conn_key.as_deref() == Some(item.conn.key.as_str())
}

pub(crate) fn active_scorecard_marks(db: &Db) -> Vec<scorecard::ScorecardMark> {
    let now = now_unix();
    scorecard::load_marks(db)
        .into_iter()
        .filter(|mark| mark.is_active(now))
        .collect()
}

pub(crate) fn refresh_scorecard_marks(app: &AppWindow, db: &Db) {
    let rows = active_scorecard_marks(db)
        .into_iter()
        .map(|mark| ScoreMarkRow {
            scope: mark.scope.as_str().into(),
            key: mark.key.into(),
            decision: if mark.decision == 0 {
                "Looks fine".into()
            } else {
                "Suspicious".into()
            },
            expires: mark
                .expires_at
                .map(format_unix_time)
                .unwrap_or_else(|| "never".into())
                .into(),
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "scorecard_mark_rows",
        rows,
        AppWindow::set_scorecard_mark_rows,
    );
}

pub(crate) fn scorecard_mark_expiry_for_index(index: i32) -> scorecard::ScorecardMarkExpiry {
    match index {
        0 => scorecard::ScorecardMarkExpiry::ThirtyDays,
        1 => scorecard::ScorecardMarkExpiry::OneYear,
        _ => scorecard::ScorecardMarkExpiry::Never,
    }
}

pub(crate) fn open_scorecard_mark_choice(app: &AppWindow) {
    app.set_details_score_mark_scope_index(0);
    app.set_details_score_mark_expiry_index(0);
    app.set_details_score_mark_choice_open(true);
}

pub(crate) fn apply_scorecard_looks_fine_choice(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    item: &scorecard::ScoredItem,
) -> bool {
    app.set_details_score_mark_choice_open(false);
    let scope_index = app.get_details_score_mark_scope_index();
    if scope_index == 0 {
        return apply_scorecard_decision(app, state, db, item, 0);
    }
    let (scope, key) = if scope_index == 1 {
        (scorecard::ScorecardMarkScope::App, item.app_key.as_str())
    } else {
        (
            scorecard::ScorecardMarkScope::Destination,
            item.host_key.as_str(),
        )
    };
    if key.is_empty() {
        app.set_status_text("This scorecard item has no usable app or destination key".into());
        return false;
    }
    let expiry = scorecard_mark_expiry_for_index(app.get_details_score_mark_expiry_index());
    if !scorecard::save_mark(db, scope, key, 0, expiry, now_unix()) {
        app.set_status_text("Could not store the scorecard mark locally".into());
        return false;
    }
    refresh_scorecard_marks(app, db);
    app.set_status_text(
        format!(
            "Marked this {} as looking fine; rescore is running",
            scope.label()
        )
        .into(),
    );
    submit_scorecard_run_if_possible(
        state,
        app.get_current_tab(),
        app.window().is_visible(),
        app.get_details_visible(),
        false,
    );
    true
}

pub(crate) fn apply_scorecard_decision(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    item: &scorecard::ScoredItem,
    label: u8,
) -> bool {
    let changed = scorecard::save_decision(
        db,
        &item.item_key,
        &item.app_key,
        &item.host_key,
        label,
        &item.features,
        now_unix(),
    );
    if !changed {
        app.set_status_text("Could not store the scorecard decision locally".into());
        return false;
    }
    let new_decision = i32::from(label);
    if let Some(stored) = state
        .scorecard_items
        .iter_mut()
        .find(|stored| stored.item_key == item.item_key)
    {
        stored.decision = new_decision;
        stored.decision_source = Some(scorecard::ScorecardFeedbackSource::Item);
        stored.mark_not_applied_text.clear();
    }
    state.mark_scorecard_presentation_changed();
    if details_show_scorecard_item(app, state, item) {
        app.set_details_score_decision(new_decision);
    }
    let message = if label == 0 {
        "Marked item as looking fine; rescore is running"
    } else {
        "Marked item as suspicious; rescore is running"
    };
    app.set_status_text(message.into());
    submit_scorecard_run_if_possible(
        state,
        app.get_current_tab(),
        app.window().is_visible(),
        app.get_details_visible(),
        false,
    );
    true
}

pub(crate) fn undo_scorecard_decision(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    item: &scorecard::ScoredItem,
) -> bool {
    let removed = match item.decision_source {
        Some(scorecard::ScorecardFeedbackSource::App) => {
            scorecard::remove_mark(db, scorecard::ScorecardMarkScope::App, &item.app_key)
        }
        Some(scorecard::ScorecardFeedbackSource::Destination) => scorecard::remove_mark(
            db,
            scorecard::ScorecardMarkScope::Destination,
            &item.host_key,
        ),
        _ => scorecard::delete_decision(db, &item.item_key),
    };
    if !removed {
        app.set_status_text("Could not remove the scorecard decision".into());
        return false;
    }
    refresh_scorecard_marks(app, db);
    if let Some(stored) = state
        .scorecard_items
        .iter_mut()
        .find(|stored| stored.item_key == item.item_key)
    {
        stored.decision = -1;
        stored.decision_source = None;
        stored.mark_not_applied_text.clear();
    }
    state.mark_scorecard_presentation_changed();
    if details_show_scorecard_item(app, state, item) {
        app.set_details_score_decision(-1);
    }
    app.set_status_text("Removed the scorecard decision; rescore is running".into());
    submit_scorecard_run_if_possible(
        state,
        app.get_current_tab(),
        app.window().is_visible(),
        app.get_details_visible(),
        false,
    );
    true
}

pub(crate) fn scorecard_table_cache_key(
    app: &AppWindow,
    state: &AppState,
    now: i64,
    published_rows: usize,
    publication_rows: usize,
) -> ScorecardTableCacheKey {
    ScorecardTableCacheKey {
        presentation_revision: state.scorecard_presentation_revision,
        catalog_revision: state.userdb.catalog_revision(),
        filter: state.filter.clone(),
        selected_key: state.scorecard_selected_key.clone(),
        counts: state.scorecard_counts,
        mode_index: app.get_scorecard_mode_index(),
        band_filter: app.get_scorecard_band_filter(),
        needs_review_only: app.get_scorecard_needs_review_only(),
        new_this_week_only: app.get_scorecard_new_this_week_only(),
        assistant_review_enabled: state.assistant_review_enabled,
        background_icons_ready: state.background_icons_ready,
        icon_preferences: state.icon_preferences,
        new_item_flags: state
            .scorecard_items
            .iter()
            .map(|item| scorecard::is_new_within_days(item.first_seen, now))
            .collect(),
        published_rows,
        publication_rows,
    }
}

pub(crate) fn update_scorecard_selection_rows(state: &AppState) {
    let Some(model) = cached_vec_model::<ScoreRow>("scorecard_rows") else {
        return;
    };
    for index in 0..model.row_count() {
        let Some(mut row) = model.row_data(index) else {
            continue;
        };
        let selected = state.scorecard_selected_key.as_deref() == Some(row.item_key.as_str());
        if row.selected != selected {
            row.selected = selected;
            model.set_row_data(index, row);
        }
    }
}

pub(crate) fn reset_scorecard_publication_progress(state: &mut AppState) {
    state.scorecard_publication_active = false;
    state.scorecard_publication_next_row = 0;
    state.scorecard_publication_rows = 0;
    state.scorecard_publication_plan = None;
}

pub(crate) fn schedule_scorecard_publication_continuation(state: &mut AppState) {
    if state.scorecard_publication_timer_pending {
        return;
    }
    let context = SCORECARD_PUBLICATION_CONTEXT.with(|context| context.borrow().clone());
    let Some((app_weak, state_weak)) = context else {
        state.scorecard_publication_active = false;
        return;
    };
    state.scorecard_publication_timer_pending = true;
    Timer::single_shot(Duration::from_millis(1), move || {
        let (Some(app), Some(state)) = (app_weak.upgrade(), state_weak.upgrade()) else {
            return;
        };
        let mut state = state.borrow_mut();
        state.scorecard_publication_timer_pending = false;
        if state.scorecard_publication_active {
            refresh_scorecard_table(&app, &mut state);
        }
    });
}

/// Publish one contiguous slice of the current filtered/ordered/capped logical
/// table. Returning the capped publication total as well as the contiguous
/// published count lets the caller distinguish incomplete publication from the
/// unrelated "narrow the filter" row cap.
pub(crate) fn publish_scorecard_table_slice(
    app: &AppWindow,
    state: &mut AppState,
    row_start: usize,
    row_end: usize,
) -> (usize, usize) {
    let benchmark_started = snm_app::benchmark::timer();
    let now = now_unix();
    let mode = if app.get_scorecard_mode_index() == 0 {
        scorecard::PresentationMode::Applications
    } else {
        scorecard::PresentationMode::Destinations
    };
    let logical_rows_started = snm_app::benchmark::timer();
    let plan = if let Some(plan) = state.scorecard_publication_plan.as_ref().cloned() {
        plan
    } else {
        let plan = Rc::new(scorecard::plan_table_rows(
            &state.scorecard_items,
            &state.filter,
            app.get_scorecard_band_filter(),
            app.get_scorecard_needs_review_only(),
            app.get_scorecard_new_this_week_only(),
            now,
            mode,
        ));
        state.scorecard_publication_plan = Some(plan.clone());
        plan
    };
    let total = plan.total_rows();
    let publication_rows = plan.publication_rows();
    let rows =
        scorecard::build_table_rows_from_plan(&state.scorecard_items, &plan, row_start, row_end);
    snm_app::benchmark::log_elapsed(
        "scorecard_table_logical_rows",
        || format!("rows={} total={total} chunk_start={row_start}", rows.len()),
        logical_rows_started,
    );
    let chunk_row_count = rows.len();
    if row_start == 0 {
        state.scorecard_display_keys.clear();
    } else {
        state.scorecard_display_keys.truncate(row_start);
    }
    state
        .scorecard_display_keys
        .extend(rows.iter().map(|row| row.item_key.clone()));
    let selected_key = state.scorecard_selected_key.clone();
    let assistant_badges = {
        let assistant_item_findings = state
            .assistant_result
            .as_ref()
            .map(|result| &result.item_findings);
        rows.iter()
            .map(|row| {
                scorecard::badge_for_item(
                    assistant_item_findings,
                    state.assistant_review_enabled,
                    &row.item_key,
                )
            })
            .collect::<Vec<_>>()
    };
    let mut ui_rows = if row_start > 0 {
        cached_vec_model::<ScoreRow>("scorecard_rows")
            .map(|model| {
                (0..model.row_count())
                    .filter_map(|index| model.row_data(index))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    ui_rows.truncate(row_start);
    ui_rows.reserve(chunk_row_count);
    let ui_rows_started = snm_app::benchmark::timer();
    let mut icon_lookup_us = 0_u64;
    for (row, assistant_badge) in rows.into_iter().zip(assistant_badges) {
        let item = state
            .scorecard_items
            .get(row.source_item_index)
            .filter(|item| item.item_key == row.item_key);
        let icon_started = snm_app::benchmark::timer();
        let icon = match item {
            Some(item) => {
                let hints = process_icon_hints(state, item.conn.pid, &item.app_name, &item.exe);
                state.icon_cache.icon_for_process_with_hints(
                    &item.app_name,
                    &item.exe,
                    item.conn.pid,
                    &hints,
                )
            }
            None => icons::letter_tile_icon(&row.item_key),
        };
        icon_lookup_us =
            icon_lookup_us.saturating_add(snm_app::benchmark::micros_since(icon_started));
        ui_rows.push(ScoreRow {
            item_key: row.item_key.clone().into(),
            score: row.score,
            band: row.band,
            app: row.app.into(),
            destination: row.destination.into(),
            reason: row.reason.into(),
            unusual: row.unusual.into(),
            suggestion: row.suggestion.into(),
            icon,
            decided: row.decided,
            review_text: row.review_text.into(),
            findings_text: assistant_badge
                .as_ref()
                .map(|badge| badge.count_text.clone())
                .unwrap_or_default()
                .into(),
            findings_severity_text: assistant_badge
                .as_ref()
                .map(|badge| badge.severity_text.clone())
                .unwrap_or_default()
                .into(),
            findings_severity_rank: assistant_badge
                .as_ref()
                .map(|badge| badge.severity_rank)
                .unwrap_or_default(),
            is_new: row.is_new,
            selected: selected_key.as_deref() == Some(row.item_key.as_str()),
        });
    }
    let shown = chunk_row_count;
    let published_rows = row_start.saturating_add(shown);
    snm_app::benchmark::log_elapsed(
        "scorecard_table_ui_rows",
        || format!("chunk_rows={shown} chunk_start={row_start} icon_lookup_us={icon_lookup_us}"),
        ui_rows_started,
    );
    let model_publish_started = snm_app::benchmark::timer();
    set_model(
        app,
        "scorecard_rows",
        ui_rows,
        AppWindow::set_scorecard_rows,
    );
    snm_app::benchmark::log_elapsed(
        "scorecard_model_publish",
        || format!("rows={published_rows} chunk_rows={shown} chunk_start={row_start}"),
        model_publish_started,
    );
    state.scorecard_table_cache_key = Some(scorecard_table_cache_key(
        app,
        state,
        now,
        published_rows,
        publication_rows,
    ));
    app.set_scorecard_more_text(if published_rows < publication_rows {
        scorecard::publication_progress_text(published_rows, publication_rows).into()
    } else if total > publication_rows {
        format!("{} more, narrow the filter", total - publication_rows).into()
    } else {
        "".into()
    });
    let (low, review, high) = state.scorecard_counts;
    app.set_scorecard_low_count(low.to_string().into());
    app.set_scorecard_review_count(review.to_string().into());
    app.set_scorecard_high_count(high.to_string().into());
    snm_app::benchmark::log_elapsed(
        "scorecard_table_update",
        || {
            format!(
                "rows={published_rows} chunk_rows={shown} total={total} publication_rows={publication_rows} chunk_start={row_start} state=visible"
            )
        },
        benchmark_started,
    );
    (published_rows, publication_rows)
}

pub(crate) fn publish_next_scorecard_table_chunk(app: &AppWindow, state: &mut AppState) {
    let row_start = state.scorecard_publication_next_row;
    let Some((row_start, row_end)) =
        scorecard::next_publication_chunk(scorecard::MAX_SCORECARD_ROWS, row_start)
    else {
        state.scorecard_publication_active = false;
        return;
    };
    let (published_rows, publication_rows) =
        publish_scorecard_table_slice(app, state, row_start, row_end);
    state.scorecard_publication_next_row = published_rows;
    state.scorecard_publication_rows = publication_rows;
    if published_rows >= publication_rows {
        state.scorecard_publication_active = false;
        state.scorecard_publication_plan = None;
    } else {
        state.scorecard_publication_active = true;
        schedule_scorecard_publication_continuation(state);
    }
}

pub(crate) fn refresh_scorecard_table(app: &AppWindow, state: &mut AppState) {
    let benchmark_started = snm_app::benchmark::timer();
    // The bounded scorecard table is the only tab model the baseline profile
    // showed as material. Keep scorecard's logical result/cache state intact,
    // but do not retain a duplicate decoded UI row model while the tab/window
    // is not visible; rebuilding it from ScoredItem state is bounded and uses
    // the same deterministic first-chunk publication path on reopening.
    let scorecard_rows_visible =
        app.window().is_visible() && app.get_current_tab() == scorecard::SCORECARD_TAB_ID;
    if !scorecard_rows_visible {
        reset_scorecard_publication_progress(state);
        let had_visible_model = state.scorecard_table_cache_key.take().is_some();
        state.scorecard_display_keys.clear();
        clear_model(app, "scorecard_rows", AppWindow::set_scorecard_rows);
        app.set_scorecard_more_text("".into());
        let (low, review, high) = state.scorecard_counts;
        app.set_scorecard_low_count(low.to_string().into());
        app.set_scorecard_review_count(review.to_string().into());
        app.set_scorecard_high_count(high.to_string().into());
        if had_visible_model {
            snm_app::benchmark::log_elapsed(
                "scorecard_table_update",
                || "rows=0 total=0 state=hidden".to_string(),
                benchmark_started,
            );
        }
        return;
    }

    let now = now_unix();
    let probe_key = scorecard_table_cache_key(
        app,
        state,
        now,
        state.scorecard_publication_next_row,
        state.scorecard_publication_rows,
    );
    if !state.scorecard_publication_active
        && state.scorecard_table_cache_key.as_ref() == Some(&probe_key)
    {
        snm_app::benchmark::log_elapsed(
            "scorecard_table_cache",
            || {
                format!(
                    "state=hit rows={} publication_rows={}",
                    state.scorecard_publication_next_row, state.scorecard_publication_rows
                )
            },
            benchmark_started,
        );
        return;
    }
    if !state.scorecard_publication_active {
        let selection_only_change = state.scorecard_table_cache_key.as_ref().is_some_and(|key| {
            key.same_inputs(&probe_key)
                && key.published_rows == probe_key.published_rows
                && key.publication_rows == probe_key.publication_rows
        });
        if selection_only_change {
            update_scorecard_selection_rows(state);
            state.scorecard_table_cache_key = Some(probe_key);
            snm_app::benchmark::log_elapsed(
                "scorecard_table_cache",
                || "state=selection_update".to_string(),
                benchmark_started,
            );
            return;
        }
    }
    if state.scorecard_publication_active {
        let inputs_unchanged = state
            .scorecard_table_cache_key
            .as_ref()
            .is_some_and(|key| key.same_inputs(&probe_key));
        if inputs_unchanged {
            update_scorecard_selection_rows(state);
            // Collector-driven renders may happen while a one-millisecond
            // continuation is pending. They must not collapse all chunks back
            // into one event-loop burst; only the continuation advances rows.
            if !state.scorecard_publication_timer_pending {
                publish_next_scorecard_table_chunk(app, state);
            }
            return;
        }
    }
    snm_app::benchmark::log_elapsed(
        "scorecard_table_cache",
        || {
            if state.scorecard_publication_active {
                "state=input_changed".to_string()
            } else {
                "state=miss".to_string()
            }
        },
        benchmark_started,
    );
    reset_scorecard_publication_progress(state);
    publish_next_scorecard_table_chunk(app, state);
}

pub(crate) fn scorecard_item_for_index(
    state: &AppState,
    index: i32,
) -> Option<scorecard::ScoredItem> {
    let key = state.scorecard_display_keys.get(index as usize)?;
    state
        .scorecard_items
        .iter()
        .find(|item| &item.item_key == key)
        .cloned()
}

pub(crate) fn open_scorecard_item_details(
    app: &AppWindow,
    state: &mut AppState,
    item: &scorecard::ScoredItem,
) {
    let conn = item.conn.clone();
    state.selected_conn_key = Some(conn.key.clone());
    state.selected_app = Some(conn.app.clone());
    let icon = icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid);
    let geo = state.geo_lookup_profiled(&conn.remote_ip);
    let capture_bytes = lookup_connection_capture_bytes(state, &conn.key);
    let capture_metadata = lookup_connection_capture_metadata(state, &conn.key);
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let measurement = if capture.conn_bytes.contains_key(&conn.key) {
        "exact packet capture".to_string()
    } else if capture.status.starts_with("Capture disabled")
        || capture.status.starts_with("Capture unavailable")
        || capture.status.starts_with("Capture permission")
    {
        format!("socket table only — {}", capture.status)
    } else {
        "packet capture active; no packets attributed to this socket yet".to_string()
    };
    let active_minutes = capture
        .conn_minute_activity
        .peek(&conn.key)
        .map(|minutes| minutes.len())
        .unwrap_or(0);
    drop(capture);
    let observation = ConnectionObservation {
        first_seen: format_unix_time(item.first_seen),
        last_seen: format_unix_time(item.last_seen),
        active_minutes,
        measurement,
    };
    let score_details = score_details_for_conn(
        state,
        &conn,
        app.get_current_tab(),
        app.window().is_visible(),
    );
    show_connection_details(
        app,
        &conn,
        icon,
        geo,
        capture_bytes,
        capture_metadata,
        observation,
        catalog_detail_rows(
            state,
            &conn.app,
            &conn.exe,
            conn.pid,
            &conn.remote_host,
            &observed_hosts_for_conn(state, &conn),
            conn.remote_port,
            &conn.proto,
        ),
        state.blacklist_matcher.match_entry(&conn),
        score_details,
    );
}

pub(crate) fn refresh_open_details(app: &AppWindow, state: &mut AppState) {
    if !app.get_details_visible() {
        return;
    }
    if !app.window().is_visible() {
        state.scorecard_details_refresh_pending = true;
        return;
    }
    match app.get_details_context_kind().as_str() {
        "connection" => {
            let Some(key) = state.selected_conn_key.as_ref() else {
                return;
            };
            let Some(conn) = state.rows.get(key).cloned() else {
                return;
            };
            let icon = icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid);
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            let capture_bytes = lookup_connection_capture_bytes(state, &conn.key);
            let capture_metadata = lookup_connection_capture_metadata(state, &conn.key);
            show_connection_details(
                app,
                &conn,
                icon,
                geo,
                capture_bytes,
                capture_metadata,
                connection_observation(state, &conn),
                catalog_detail_rows(
                    state,
                    &conn.app,
                    &conn.exe,
                    conn.pid,
                    &conn.remote_host,
                    &observed_hosts_for_conn(state, &conn),
                    conn.remote_port,
                    &conn.proto,
                ),
                state.blacklist_matcher.match_entry(&conn),
                score_details_for_conn(
                    state,
                    &conn,
                    app.get_current_tab(),
                    app.window().is_visible(),
                ),
            );
        }
        "application" => {
            let Some(app_name) = state.selected_app.clone() else {
                return;
            };
            let icon = icon_for_named_app(state, &app_name);
            show_app_details(app, state, &app_name, icon);
        }
        "internet-node" => {
            show_internet_node_details(app, state);
        }
        "network-device" => {
            let Some(device) = detail_network_device(app, state) else {
                return;
            };
            show_network_device_details(app, state, &device);
        }
        _ => {}
    }
}

pub(crate) fn process_icon_hints(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> icons::IconLookupHints {
    let found = lookup_process_catalog_match(state, pid, app_name, exe);
    let (catalog_icon, category) = found
        .map(|found| {
            (
                Some(found.icon).filter(|icon| !icon.trim().is_empty()),
                Some(found.category).filter(|category| !category.trim().is_empty()),
            )
        })
        .unwrap_or((None, None));
    icons::IconLookupHints {
        catalog_icon,
        category,
        service_name: None,
        preferences: state.icon_preferences,
    }
}

pub(crate) fn icon_for_process_cataloged(
    state: &mut AppState,
    app_name: &str,
    exe: &str,
    pid: u32,
) -> slint::Image {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let hints = process_icon_hints(state, pid, app_name, exe);
    let result = state
        .icon_cache
        .icon_for_process_with_hints(app_name, exe, pid, &hints);
    add_profile_micros(&state.profile_icon_lookup_us, started);
    result
}

pub(crate) fn icon_for_named_app(state: &mut AppState, app_name: &str) -> slint::Image {
    let source = state
        .rows
        .values()
        .filter(|conn| conn.app == app_name)
        .max_by_key(|conn| u8::from(!conn.exe.is_empty()))
        .map(|conn| (conn.exe.clone(), conn.pid));
    let (exe, pid) = source.unwrap_or_default();
    icon_for_process_cataloged(state, app_name, &exe, pid)
}
