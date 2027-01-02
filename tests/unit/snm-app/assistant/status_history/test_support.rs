use super::{StatusHistoryMemoryState, StatusHistoryRow, StatusHistorySnapshot, memory};
use crate::db::Db;

pub(crate) fn reset_status_history_memory(db: &Db) {
    *memory(db).lock() = StatusHistoryMemoryState::default();
}

pub(crate) fn status_history_snapshot_for_test(
    rows: Vec<StatusHistoryRow>,
) -> StatusHistorySnapshot {
    StatusHistorySnapshot { rows }
}

pub(crate) fn pending_status_history_rows(db: &Db) -> usize {
    memory(db).lock().pending.len()
}
