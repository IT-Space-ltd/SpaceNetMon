use crate::db::Db;

pub const REVIEW_ENABLED_SETTING: &str = "assistant_review_enabled";
pub const LEARN_NORMAL_SETTING: &str = "assistant_learn_normal";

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

pub fn learn_normal_enabled(db: &Db) -> bool {
    bool_setting(db, LEARN_NORMAL_SETTING, true)
}

pub fn set_learn_normal_enabled(db: &Db, enabled: bool) {
    db.set_setting(LEARN_NORMAL_SETTING, if enabled { "1" } else { "0" });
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
    fn review_setting_defaults_on_and_persists_explicitly() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert!(review_enabled(&db));
        set_review_enabled(&db, false);
        assert!(!review_enabled(&db));
        assert_eq!(db.get_setting(REVIEW_ENABLED_SETTING, ""), "0");
        set_review_enabled(&db, true);
        assert!(review_enabled(&db));
        assert_eq!(db.get_setting(REVIEW_ENABLED_SETTING, ""), "1");
    }

    #[test]
    fn invalid_review_value_keeps_default_on() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        db.set_setting(REVIEW_ENABLED_SETTING, "not-a-boolean");
        assert!(review_enabled(&db));
    }

    #[test]
    fn learn_normal_defaults_on_persists_and_invalid_values_fail_to_default() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert!(learn_normal_enabled(&db));
        set_learn_normal_enabled(&db, false);
        assert!(!learn_normal_enabled(&db));
        assert_eq!(db.get_setting(LEARN_NORMAL_SETTING, ""), "0");
        set_learn_normal_enabled(&db, true);
        assert!(learn_normal_enabled(&db));
        assert_eq!(db.get_setting(LEARN_NORMAL_SETTING, ""), "1");
        db.set_setting(LEARN_NORMAL_SETTING, "not-a-boolean");
        assert!(learn_normal_enabled(&db));
    }

    #[test]
    fn byte_formatting_is_compact_and_deterministic() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MiB");
    }
}
