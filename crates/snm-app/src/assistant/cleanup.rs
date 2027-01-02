use crate::db::Db;
use rusqlite::params;
use std::path::{Path, PathBuf};

pub const STARTUP_CLEANUP_SETTING: &str = "assistant_deterministic_cleanup_v1";
pub const REMOVED_MODEL_DIRECTORY_NAME: &str = "flan-t5-small-v1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssistantStartupCleanupStats {
    pub already_completed: bool,
    pub cache_rows_removed: usize,
    pub model_directory_removed: bool,
    pub non_directory_model_path_preserved: bool,
}

impl AssistantStartupCleanupStats {
    pub fn has_notice(self) -> bool {
        self.cache_rows_removed > 0
            || self.model_directory_removed
            || self.non_directory_model_path_preserved
    }

    pub fn event_text(self) -> String {
        let mut parts = Vec::new();
        if self.cache_rows_removed > 0 {
            parts.push(format!(
                "removed {} obsolete generated-text cache row(s)",
                self.cache_rows_removed
            ));
        }
        if self.model_directory_removed {
            parts.push("removed the app-owned FLAN-T5 model package directory".to_string());
        }
        if self.non_directory_model_path_preserved {
            parts.push(
                "left the model package path untouched because it is not an app-owned directory"
                    .to_string(),
            );
        }
        format!("Assistant first-start cleanup: {}", parts.join("; "))
    }
}

pub fn removed_model_directory(data_dir: &Path) -> PathBuf {
    data_dir.join("models").join(REMOVED_MODEL_DIRECTORY_NAME)
}

pub fn run_startup_cleanup(
    db: &Db,
    data_dir: &Path,
) -> Result<AssistantStartupCleanupStats, String> {
    if db.get_setting(STARTUP_CLEANUP_SETTING, "") == "1" {
        return Ok(AssistantStartupCleanupStats {
            already_completed: true,
            ..AssistantStartupCleanupStats::default()
        });
    }

    let cache_rows_removed = db
        .with_connection(|conn| conn.execute("DELETE FROM assistant_cache", []))
        .map_err(|error| format!("could not remove obsolete assistant cache rows: {error}"))?;

    let mut stats = AssistantStartupCleanupStats {
        cache_rows_removed,
        ..AssistantStartupCleanupStats::default()
    };
    let model_directory = removed_model_directory(data_dir);
    match std::fs::symlink_metadata(&model_directory) {
        Ok(metadata) if metadata.file_type().is_dir() => {
            std::fs::remove_dir_all(&model_directory).map_err(|error| {
                format!(
                    "could not remove app-owned model directory {}: {error}",
                    model_directory.display()
                )
            })?;
            stats.model_directory_removed = true;
        }
        Ok(_) => {
            stats.non_directory_model_path_preserved = true;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "could not inspect app-owned model directory {}: {error}",
                model_directory.display()
            ));
        }
    }

    db.with_connection(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES (?1,?2)",
            params![STARTUP_CLEANUP_SETTING, "1"],
        )
    })
    .map_err(|error| format!("could not record assistant startup cleanup: {error}"))?;
    Ok(stats)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/cleanup.rs"]
mod tests;
