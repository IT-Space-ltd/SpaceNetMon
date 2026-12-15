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
pub use score::{ScoreBand, ScoreResult, band, score_item};
pub use store::{
    ClearLearnedMode, ScorecardIngestor, clear_learned, flush_if_due, flush_on_exit, ingest,
    learning_enabled, maintain, retention_days, set_learning_enabled, set_retention_days,
};
pub use text::LEARNING_STORAGE_DISCLOSURE;
