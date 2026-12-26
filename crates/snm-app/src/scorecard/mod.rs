mod assistant_links;
mod baseline;
mod context;
mod context_lines;
mod export;
mod factors;
mod history;
mod model;
mod publication;
mod rollup;
mod score;
mod score_changes;
mod store;
mod text;
mod ui_glue;

pub use assistant_links::{
    ASSISTANT_CASE_UNAVAILABLE_STATUS, ASSISTANT_LINK_HELP, ASSISTANT_LINK_HELP_LABEL,
    AssistantItemBadge, OPEN_IN_ASSISTANT_LABEL, badge_for_item,
};
pub use baseline::{Baseline, LEARNING_MIN_CONNECTIONS, LEARNING_MIN_DAYS};
pub use context::{
    BlacklistHit, CatalogConfidence, CatalogInfo, ConnectionObservation, ItemContext, ObservedPort,
    Prefetch, build_item_contexts,
};
pub use context_lines::{
    CONTEXT_LINES_NOTE, CONTEXT_SECTION_TITLE, ContextFacts, ContextLine, MAX_CONTEXT_LINES,
    NetworkOwnerType, context_lines, network_owner_type_fact, scorecard_context_text,
};
pub use export::{CSV_HEADER, to_csv, to_csv_iter, write_csv_file};
pub use factors::{FACTORS, FactorDef, FactorHit, FactorLink};
pub use history::{
    SCORECARD_HISTORY_DAYS, ScoreHistoryPoint, ScorecardHistoryWriter, TrendSummary,
    history_day_label, load_history, trend_summary, upsert_history_point,
};
pub use model::{
    PREFERENCE_FEATURE_COUNT, PREFERENCE_FEATURE_NAMES, PreferenceFeatures, PreferenceModel,
    PreferenceSample, UNUSUALNESS_FACTOR_ID, Unusualness, UnusualnessComponent,
    insufficient_suggestion, preference_features, preference_samples_fingerprint, suggestion_text,
    train_preference_model, unusualness,
};
pub use publication::{
    SCORECARD_FIRST_PUBLICATION_ROWS, SCORECARD_PUBLICATION_CHUNK_ROWS, next_publication_chunk,
    publication_progress_text,
};
pub use rollup::{
    AppRollup, AppRollupInput, NEW_ITEM_DAYS, NEW_TAG_LABEL, NEW_THIS_WEEK_FILTER_LABEL,
    NEWEST_SORT_LABEL, ROLLUP_HELP_TEXT, ROLLUP_HELP_TITLE, app_rollups, is_new_within_days,
};
pub use score::{ScoreBand, ScoreResult, band, score_item};
pub use score_changes::{
    SCORE_CHANGES_SECTION_TITLE, SCORE_CHANGES_SECTION_TITLE_KEY, ScoreChangeLine,
    listed_points_sum, score_change_lines, score_change_text,
};
pub use store::app_key;
pub use store::{
    ClearLearnedMode, PreferenceModelState, ScorecardFeedbackDecision, ScorecardFeedbackResolution,
    ScorecardFeedbackSource, ScorecardIngestor, ScorecardMark, ScorecardMarkExpiry,
    ScorecardMarkScope, clear_learned, delete_decision, flush_if_due, flush_on_exit, ingest,
    learning_enabled, load_baselines, load_baselines_before_day, load_feedback,
    load_feedback_decisions, load_feedback_samples, load_marks, load_or_train_preference_model,
    maintain, remove_mark, reset_suggestions, resolve_feedback, resolve_feedback_detailed,
    retention_days, save_decision, save_mark, set_learning_enabled, set_retention_days,
    try_load_feedback_decisions, try_load_feedback_decisions_for_items, try_load_marks,
    try_load_marks_for_keys,
};
pub(crate) use store::{destination_key, has_destination_key};
pub use text::LEARNING_STORAGE_DISCLOSURE;

pub use ui_glue::{
    LiveScorecardConnection, MAX_SCORECARD_ROWS, PresentationMode, SCORECARD_NOTIFICATION_TITLE,
    SCORECARD_TAB_ID, ScoreDetailRow, ScoreRowData, ScoreSort, ScorecardRunRequest,
    ScorecardRunResult, ScorecardTablePlan, ScoredItem, SharedBlacklistMatcher, app_score_rows,
    attention_escalated, band_index, build_table_rows, build_table_rows_from_plan,
    build_table_rows_range, is_stale_run, item_key_for_connection, item_matches_filter,
    merge_stable_order, needs_review_count, plan_table_rows, refresh_outbound_initiation_evidence,
    score_detail_rows, scorecard_help_rows, scorecard_notification_message, settings_subtitle,
    settings_title, should_request_run, should_request_run_with_notifications, start_worker,
};
