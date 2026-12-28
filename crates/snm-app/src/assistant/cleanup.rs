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
mod tests {
    use super::*;
    use crate::assistant::playbooks::PlaybookReference;
    use crate::assistant::settings::{review_enabled, set_review_enabled};
    use crate::assistant::store::{
        self, AssistantCoverage, AssistantDismissal, AssistantFeedback, AssistantFindingState,
        DismissalScope, FeedbackVote,
    };
    use crate::assistant::{
        FactMap, Finding, FindingKind, Severity, Subject, SubjectKind, UnixMillis,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let unique = format!(
                "snm-assistant-cleanup-test-{}-{}-{name}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("system time")
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).expect("temporary directory is created");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn stable_key(text: &str) -> crate::assistant::StableKey {
        Finding::new(
            FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            Subject::new(SubjectKind::Rule, text).expect("valid subject"),
            FactMap::new(),
            UnixMillis(0),
            PlaybookReference::new("PB-R01").expect("valid playbook"),
        )
        .stable_key()
    }

    fn insert_cache_row(db: &Db, key: &str) {
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_cache (cache_key,text,created) VALUES (?1,?2,?3)",
                params![key, "masked rewrite", 10],
            )
        })
        .expect("cache row inserts");
    }

    fn table_count(db: &Db, table: &str) -> usize {
        let sql = match table {
            "assistant_cache" => "SELECT COUNT(*) FROM assistant_cache",
            "assistant_dismissals" => "SELECT COUNT(*) FROM assistant_dismissals",
            "assistant_app_mutes" => "SELECT COUNT(*) FROM assistant_app_mutes",
            "assistant_feedback" => "SELECT COUNT(*) FROM assistant_feedback",
            "assistant_coverage" => "SELECT COUNT(*) FROM assistant_coverage",
            "assistant_finding_state" => "SELECT COUNT(*) FROM assistant_finding_state",
            _ => unreachable!("test table"),
        };
        db.with_connection(|conn| conn.query_row(sql, [], |row| row.get::<_, i64>(0)))
            .expect("table count loads") as usize
    }

    fn populate_valid_assistant_data(db: &Db) {
        let key = stable_key("cleanup-preserved");
        store::save_dismissal(
            db,
            &AssistantDismissal {
                finding_key: key.clone(),
                scope: DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        store::save_app_mute(
            db,
            &store::AssistantAppMute {
                app_key: "risky.app".to_string(),
                display: "Risky App".to_string(),
                created: 10,
            },
        )
        .expect("app mute saves");
        store::record_feedback(
            db,
            &AssistantFeedback {
                finding_key: key.clone(),
                vote: FeedbackVote::Up,
                created: 10,
            },
        )
        .expect("feedback saves");
        store::save_coverage(
            db,
            &AssistantCoverage {
                finding_kind: FindingKind::new("PB-R01").expect("valid kind"),
                count: 1,
                last_seen: 10,
            },
        )
        .expect("coverage saves");
        store::replace_finding_states(
            db,
            &[AssistantFindingState {
                finding_key: key,
                first_seen: UnixMillis(1),
                last_seen: UnixMillis(2),
            }],
        )
        .expect("finding state saves");
    }

    #[test]
    fn first_start_cleanup_removes_only_cache_rows_and_exact_model_directory() {
        let temp = TempDir::new("exact-boundary");
        let data_dir = temp.path();
        let model_dir = removed_model_directory(data_dir);
        std::fs::create_dir_all(model_dir.join("nested")).expect("model directory is created");
        std::fs::write(model_dir.join("model.gguf"), "model").expect("model file is written");
        std::fs::write(
            model_dir.join("nested/user-note.txt"),
            "inside exact directory",
        )
        .expect("nested file is written");
        let sibling_model = data_dir.join("models/other-model");
        std::fs::create_dir_all(&sibling_model).expect("sibling model directory is created");
        std::fs::write(sibling_model.join("keep.txt"), "keep").expect("sibling file is written");
        let staging_dir = data_dir.join("models/.flan-t5-small-v1.download");
        std::fs::create_dir_all(&staging_dir).expect("staging directory is created");
        std::fs::write(staging_dir.join("model.gguf.part"), "partial")
            .expect("staging file is written");
        let copy_dir = data_dir.join("models/flan-t5-small-v1-copy");
        std::fs::create_dir_all(&copy_dir).expect("copy directory is created");
        std::fs::write(data_dir.join("unrelated.txt"), "keep").expect("data file is written");

        let db = Db::open_in_memory().expect("in-memory database opens");
        populate_valid_assistant_data(&db);
        insert_cache_row(&db, "rewrite-a");
        insert_cache_row(&db, "rewrite-b");
        set_review_enabled(&db, false);
        db.set_setting("assistant_model_enabled", "1");
        db.set_setting("assistant_model_threads", "8");
        db.set_setting("unknown_future_setting", "keep");

        let stats = run_startup_cleanup(&db, data_dir).expect("startup cleanup succeeds");
        assert_eq!(
            stats,
            AssistantStartupCleanupStats {
                already_completed: false,
                cache_rows_removed: 2,
                model_directory_removed: true,
                non_directory_model_path_preserved: false,
            }
        );
        assert_eq!(table_count(&db, "assistant_cache"), 0);
        assert_eq!(table_count(&db, "assistant_dismissals"), 1);
        assert_eq!(table_count(&db, "assistant_app_mutes"), 1);
        assert_eq!(table_count(&db, "assistant_feedback"), 1);
        assert_eq!(table_count(&db, "assistant_coverage"), 1);
        assert_eq!(table_count(&db, "assistant_finding_state"), 1);
        assert!(!model_dir.exists());
        assert_eq!(
            std::fs::read_to_string(sibling_model.join("keep.txt")).expect("sibling remains"),
            "keep"
        );
        assert!(
            staging_dir.join("model.gguf.part").exists(),
            "the exact-directory migration must not remove staging or backup paths"
        );
        assert!(copy_dir.exists());
        assert_eq!(
            std::fs::read_to_string(data_dir.join("unrelated.txt")).expect("data file remains"),
            "keep"
        );
        assert!(!review_enabled(&db));
        assert_eq!(db.get_setting("assistant_model_enabled", ""), "1");
        assert_eq!(db.get_setting("assistant_model_threads", ""), "8");
        assert_eq!(db.get_setting("unknown_future_setting", ""), "keep");
        assert_eq!(db.get_setting(STARTUP_CLEANUP_SETTING, ""), "1");

        insert_cache_row(&db, "post-migration-row");
        std::fs::create_dir_all(&model_dir).expect("post-migration exact directory is created");
        let second = run_startup_cleanup(&db, data_dir).expect("second startup cleanup succeeds");
        assert_eq!(
            second,
            AssistantStartupCleanupStats {
                already_completed: true,
                ..AssistantStartupCleanupStats::default()
            }
        );
        assert_eq!(
            table_count(&db, "assistant_cache"),
            1,
            "the one-time migration must not delete rows created after its completion"
        );
        assert!(
            model_dir.exists(),
            "the one-time migration must not delete the exact path again after completion"
        );
    }

    #[test]
    fn non_directory_at_model_path_is_preserved_without_blocking_cleanup() {
        let temp = TempDir::new("non-directory");
        let data_dir = temp.path();
        let models_dir = data_dir.join("models");
        std::fs::create_dir_all(&models_dir).expect("models directory is created");
        let exact_path = removed_model_directory(data_dir);
        std::fs::write(&exact_path, "not the app-owned directory").expect("file is written");
        let db = Db::open_in_memory().expect("in-memory database opens");
        insert_cache_row(&db, "rewrite");

        let stats = run_startup_cleanup(&db, data_dir).expect("startup cleanup succeeds");
        assert_eq!(
            stats,
            AssistantStartupCleanupStats {
                already_completed: false,
                cache_rows_removed: 1,
                model_directory_removed: false,
                non_directory_model_path_preserved: true,
            }
        );
        assert_eq!(
            std::fs::read_to_string(&exact_path).expect("non-directory path remains"),
            "not the app-owned directory"
        );
        assert_eq!(table_count(&db, "assistant_cache"), 0);
        assert_eq!(db.get_setting(STARTUP_CLEANUP_SETTING, ""), "1");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_at_model_path_is_not_followed_or_removed() {
        let temp = TempDir::new("symlink");
        let data_dir = temp.path().join("data");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(data_dir.join("models")).expect("models directory is created");
        std::fs::create_dir_all(&outside).expect("outside directory is created");
        std::fs::write(outside.join("keep.txt"), "keep").expect("outside file is written");
        std::os::unix::fs::symlink(&outside, removed_model_directory(&data_dir))
            .expect("model-path symlink is created");
        let db = Db::open_in_memory().expect("in-memory database opens");

        let stats = run_startup_cleanup(&db, &data_dir).expect("startup cleanup succeeds");
        assert!(stats.non_directory_model_path_preserved);
        assert!(!stats.model_directory_removed);
        assert!(
            std::fs::symlink_metadata(removed_model_directory(&data_dir))
                .expect("symlink metadata loads")
                .file_type()
                .is_symlink(),
            "the symlink itself must remain rather than being treated as the app-owned directory"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("keep.txt")).expect("outside target remains"),
            "keep"
        );
    }

    #[test]
    fn event_text_describes_only_actual_cleanup_notices() {
        assert!(!AssistantStartupCleanupStats::default().has_notice());
        let text = AssistantStartupCleanupStats {
            cache_rows_removed: 2,
            model_directory_removed: true,
            ..AssistantStartupCleanupStats::default()
        }
        .event_text();
        assert!(text.contains("removed 2 obsolete generated-text cache row(s)"));
        assert!(text.contains("app-owned FLAN-T5 model package directory"));
        assert!(!text.contains("not an app-owned directory"));
    }
}
