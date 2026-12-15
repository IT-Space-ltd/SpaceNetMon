mod baseline;
mod context;
mod factors;
mod model;
mod score;
mod store;
mod text;
mod ui_glue;

pub use store::{
    ClearLearnedMode, ScorecardIngestor, clear_learned, flush_if_due, flush_on_exit, ingest,
    learning_enabled, maintain, retention_days, set_learning_enabled, set_retention_days,
};
pub use text::LEARNING_STORAGE_DISCLOSURE;
