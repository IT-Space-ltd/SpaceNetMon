mod baseline;
mod context;
mod factors;
mod model;
mod score;
mod store;
mod text;
mod ui_glue;

pub use baseline::{Baseline, LEARNING_MIN_CONNECTIONS, LEARNING_MIN_DAYS};
pub use context::{
    BlacklistHit, CatalogConfidence, CatalogInfo, ConnectionObservation, ItemContext, ObservedPort,
    Prefetch, build_item_contexts,
};
pub use factors::{FACTORS, FactorDef, FactorHit, FactorLink};
pub use model::{UNUSUALNESS_FACTOR_ID, Unusualness, unusualness};
pub use score::{ScoreBand, ScoreResult, band, score_item};
pub(crate) use store::app_key;
pub use store::{
    ClearLearnedMode, ScorecardIngestor, clear_learned, flush_if_due, flush_on_exit, ingest,
    learning_enabled, load_baselines, load_baselines_before_day, load_feedback, maintain,
    reset_suggestions, retention_days, set_learning_enabled, set_retention_days,
};
pub use text::LEARNING_STORAGE_DISCLOSURE;

pub use ui_glue::{
    LiveScorecardConnection, MAX_SCORECARD_ROWS, PresentationMode, SCORECARD_TAB_ID,
    ScoreDetailRow, ScoreSort, ScorecardRunRequest, ScorecardRunResult, ScoredItem, app_score_rows,
    band_index, build_table_rows, is_stale_run, item_key_for_connection, item_matches_filter,
    merge_stable_order, score_detail_rows, scorecard_help_rows, settings_subtitle, settings_title,
    should_request_run, start_worker,
};
