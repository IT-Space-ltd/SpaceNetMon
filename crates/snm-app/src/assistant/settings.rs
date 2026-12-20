use crate::db::Db;

pub const REVIEW_ENABLED_SETTING: &str = "assistant_review_enabled";
pub const MODEL_ENABLED_SETTING: &str = "assistant_model_enabled";
pub const MODEL_THREADS_SETTING: &str = "assistant_model_threads";
pub const IDLE_UNLOAD_SECONDS_SETTING: &str = "assistant_idle_unload_seconds";
pub const MODEL_QUALITY_NOTE_SETTING: &str = "assistant_model_quality_note";
pub const REWRITE_QUALITY_WINDOW_SETTING: &str = "assistant_rewrite_quality_window";
pub const MODEL_QUALITY_DISABLED_MESSAGE: &str =
    "Model disabled because output quality was low. Re-enable to try again.";

pub const DEFAULT_MODEL_THREADS: usize = 1;
pub const DEFAULT_IDLE_UNLOAD_SECONDS: u64 = 60;
pub const MAX_IDLE_UNLOAD_SECONDS: u64 = 24 * 60 * 60;

pub fn available_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

/// Keep one logical CPU of headroom for the GUI and system whenever the host
/// has more than one. This mirrors the owner requirement rather than exposing
/// the full hardware parallelism as a valid helper setting.
pub fn max_configurable_model_threads() -> usize {
    available_thread_count().saturating_sub(1).max(1)
}

pub fn parse_threads(value: &str, maximum: usize) -> Option<usize> {
    let maximum = maximum.max(1);
    let threads = value.trim().parse::<usize>().ok()?;
    (1..=maximum).contains(&threads).then_some(threads)
}

pub fn parse_idle_unload_seconds(value: &str) -> Option<u64> {
    let seconds = value.trim().parse::<u64>().ok()?;
    (1..=MAX_IDLE_UNLOAD_SECONDS)
        .contains(&seconds)
        .then_some(seconds)
}

fn bool_setting(db: &Db, key: &str, default: bool) -> bool {
    let value = db.get_setting(key, if default { "1" } else { "0" });
    if default { value != "0" } else { value == "1" }
}

pub fn review_enabled(db: &Db) -> bool {
    bool_setting(db, REVIEW_ENABLED_SETTING, true)
}

pub fn set_review_enabled(db: &Db, enabled: bool) {
    db.set_setting(REVIEW_ENABLED_SETTING, if enabled { "1" } else { "0" });
}

pub fn model_enabled(db: &Db) -> bool {
    bool_setting(db, MODEL_ENABLED_SETTING, false)
}

pub fn set_model_enabled(db: &Db, enabled: bool) {
    db.set_setting(MODEL_ENABLED_SETTING, if enabled { "1" } else { "0" });
    if enabled {
        // Re-enable is the explicit owner-required retry path: the quality
        // note disappears and the rolling validation window starts over.
        db.set_setting(MODEL_QUALITY_NOTE_SETTING, "");
        db.set_setting(REWRITE_QUALITY_WINDOW_SETTING, "");
    }
}

pub fn model_quality_disabled_note(db: &Db) -> Option<String> {
    let note = db.get_setting(MODEL_QUALITY_NOTE_SETTING, "");
    (!note.is_empty() && !model_enabled(db)).then_some(note)
}

pub fn model_threads(db: &Db) -> usize {
    parse_threads(
        &db.get_setting(MODEL_THREADS_SETTING, ""),
        max_configurable_model_threads(),
    )
    .unwrap_or(DEFAULT_MODEL_THREADS)
}

pub fn set_model_threads(db: &Db, threads: usize) {
    db.set_setting(
        MODEL_THREADS_SETTING,
        &threads
            .clamp(1, max_configurable_model_threads())
            .to_string(),
    );
}

pub fn idle_unload_seconds(db: &Db) -> u64 {
    parse_idle_unload_seconds(&db.get_setting(IDLE_UNLOAD_SECONDS_SETTING, ""))
        .unwrap_or(DEFAULT_IDLE_UNLOAD_SECONDS)
}

pub fn set_idle_unload_seconds(db: &Db, seconds: u64) {
    db.set_setting(
        IDLE_UNLOAD_SECONDS_SETTING,
        &seconds.clamp(1, MAX_IDLE_UNLOAD_SECONDS).to_string(),
    );
}

pub fn model_state_status_text(
    model_enabled: bool,
    state: &crate::assistant::model_package::ModelPackageState,
) -> String {
    use crate::assistant::model_package::ModelPackageState;
    let prefix = if model_enabled { "Enabled" } else { "Disabled" };
    match state {
        ModelPackageState::Installed { size_bytes } => format!(
            "{prefix} — model package is installed and hash-verified ({}) locally; validated cached rewrites are used when possible, with deterministic card text as the fallback",
            format_bytes(*size_bytes)
        ),
        ModelPackageState::Missing => format!(
            "{prefix} — no local model is installed; deterministic card text is used and the optional helper remains stopped"
        ),
        ModelPackageState::Incomplete { resumed_bytes } => format!(
            "{prefix} — download is incomplete ({} reusable locally); choose Download model to resume or restart it, while deterministic card text remains in use",
            format_bytes(*resumed_bytes)
        ),
        ModelPackageState::Corrupt { reason } => format!(
            "{prefix} — the local model package failed hash/manifest verification and is treated as missing: {reason}. Download it again or remove it; deterministic card text remains in use"
        ),
    }
}

pub fn model_status_text(model_enabled: bool) -> String {
    model_state_status_text(
        model_enabled,
        &crate::assistant::model_package::ModelPackageState::Missing,
    )
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults_and_persistence_are_explicit() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert!(review_enabled(&db));
        assert!(!model_enabled(&db));
        assert_eq!(model_threads(&db), DEFAULT_MODEL_THREADS);
        assert_eq!(idle_unload_seconds(&db), DEFAULT_IDLE_UNLOAD_SECONDS);

        set_review_enabled(&db, false);
        set_model_enabled(&db, true);
        let desired_threads = 2.min(max_configurable_model_threads());
        set_model_threads(&db, desired_threads);
        set_idle_unload_seconds(&db, 120);
        assert!(!review_enabled(&db));
        assert!(model_enabled(&db));
        assert_eq!(model_threads(&db), desired_threads);
        assert_eq!(idle_unload_seconds(&db), 120);
        assert_eq!(db.get_setting(REVIEW_ENABLED_SETTING, ""), "0");
        assert_eq!(db.get_setting(MODEL_ENABLED_SETTING, ""), "1");
        set_model_threads(&db, usize::MAX);
        assert_eq!(model_threads(&db), max_configurable_model_threads());
        set_model_threads(&db, desired_threads);
    }

    #[test]
    fn numeric_settings_validate_required_ranges() {
        let maximum = max_configurable_model_threads().max(2);
        assert_eq!(parse_threads("1", maximum), Some(1));
        assert_eq!(parse_threads(" 2 ", maximum), Some(2));
        assert_eq!(parse_threads("0", maximum), None);
        assert_eq!(parse_threads("-1", maximum), None);
        assert_eq!(parse_threads("abc", maximum), None);
        assert_eq!(parse_threads(&(maximum + 1).to_string(), maximum), None);

        assert_eq!(parse_idle_unload_seconds("1"), Some(1));
        assert_eq!(parse_idle_unload_seconds("60"), Some(60));
        assert_eq!(
            parse_idle_unload_seconds(&MAX_IDLE_UNLOAD_SECONDS.to_string()),
            Some(MAX_IDLE_UNLOAD_SECONDS)
        );
        assert_eq!(parse_idle_unload_seconds("0"), None);
        assert_eq!(
            parse_idle_unload_seconds(&(MAX_IDLE_UNLOAD_SECONDS + 1).to_string()),
            None
        );
        assert_eq!(parse_idle_unload_seconds("1.5"), None);
    }

    #[test]
    fn missing_or_invalid_numeric_values_fall_back_to_defaults() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        db.set_setting(MODEL_THREADS_SETTING, "not-a-number");
        db.set_setting(IDLE_UNLOAD_SECONDS_SETTING, "0");
        db.set_setting(MODEL_ENABLED_SETTING, "not-a-boolean");
        assert!(!model_enabled(&db));
        assert_eq!(model_threads(&db), DEFAULT_MODEL_THREADS);
        assert_eq!(idle_unload_seconds(&db), DEFAULT_IDLE_UNLOAD_SECONDS);
        assert!(model_status_text(true).contains("no local model is installed"));
        assert!(model_status_text(false).contains("Disabled"));
    }
}
