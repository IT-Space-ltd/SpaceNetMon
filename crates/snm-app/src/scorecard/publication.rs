//! Deterministic bounded Scorecard row-publication chunking.
//!
//! The scoring worker still produces one complete deterministic result. This
//! module only splits UI-row materialization/publication so the first useful
//! rows can appear without decoding every row icon in one event-loop turn.

pub const SCORECARD_FIRST_PUBLICATION_ROWS: usize = 50;
pub const SCORECARD_PUBLICATION_CHUNK_ROWS: usize = 100;

/// Return the next half-open `[start, end)` publication chunk for a logical
/// row list containing `total_rows` rows, or `None` when publication is
/// complete. The first chunk is intentionally smaller because it is the
/// user-visible cold-open slice; later chunks are larger but still bounded.
pub fn next_publication_chunk(total_rows: usize, next_index: usize) -> Option<(usize, usize)> {
    if next_index >= total_rows {
        return None;
    }
    let end = if next_index == 0 {
        total_rows.min(SCORECARD_FIRST_PUBLICATION_ROWS)
    } else {
        total_rows.min(next_index.saturating_add(SCORECARD_PUBLICATION_CHUNK_ROWS))
    };
    (end > next_index).then_some((next_index, end))
}

pub fn publication_progress_text(published_rows: usize, publication_rows: usize) -> String {
    format!("Loading rows {published_rows} of {publication_rows} — partial view")
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/publication.rs"]
mod tests;
