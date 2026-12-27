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

pub const SENSITIVITY_SETTING: &str = "assistant_sensitivity";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AssistantSensitivity {
    Low,
    #[default]
    Normal,
    High,
}

impl AssistantSensitivity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Normal => "Normal",
            Self::High => "High",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "low" => Some(Self::Low),
            "normal" => Some(Self::Normal),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    pub fn index(self) -> i32 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::High => 2,
        }
    }

    pub fn from_index(index: i32) -> Self {
        match index {
            0 => Self::Low,
            2 => Self::High,
            _ => Self::Normal,
        }
    }
}

pub fn sensitivity(db: &Db) -> AssistantSensitivity {
    AssistantSensitivity::parse(&db.get_setting(SENSITIVITY_SETTING, "normal"))
        .unwrap_or(AssistantSensitivity::Normal)
}

pub fn set_sensitivity(db: &Db, value: AssistantSensitivity) {
    db.set_setting(SENSITIVITY_SETTING, value.as_str());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssistantFindingGroup {
    Rules,
    Threats,
    Dns,
    Network,
    Tls,
    Catalog,
    Protocol,
    Baseline,
    Purpose,
    Hygiene,
}

impl AssistantFindingGroup {
    pub const ALL: [Self; 10] = [
        Self::Rules,
        Self::Threats,
        Self::Dns,
        Self::Network,
        Self::Tls,
        Self::Catalog,
        Self::Protocol,
        Self::Baseline,
        Self::Purpose,
        Self::Hygiene,
    ];

    pub fn setting_key(self) -> &'static str {
        match self {
            Self::Rules => "assistant_group_rules",
            Self::Threats => "assistant_group_threats",
            Self::Dns => "assistant_group_dns",
            Self::Network => "assistant_group_network",
            Self::Tls => "assistant_group_tls",
            Self::Catalog => "assistant_group_catalog",
            Self::Protocol => "assistant_group_protocol",
            Self::Baseline => "assistant_group_baseline",
            Self::Purpose => "assistant_group_purpose",
            Self::Hygiene => "assistant_group_hygiene",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Rules => "Rules",
            Self::Threats => "Threats",
            Self::Dns => "DNS",
            Self::Network => "Network",
            Self::Tls => "TLS",
            Self::Catalog => "Catalog",
            Self::Protocol => "Protocol",
            Self::Baseline => "Baseline",
            Self::Purpose => "Purpose",
            Self::Hygiene => "Hygiene",
        }
    }

    pub fn index(self) -> i32 {
        match self {
            Self::Rules => 0,
            Self::Threats => 1,
            Self::Dns => 2,
            Self::Network => 3,
            Self::Tls => 4,
            Self::Catalog => 5,
            Self::Protocol => 6,
            Self::Baseline => 7,
            Self::Purpose => 8,
            Self::Hygiene => 9,
        }
    }

    pub fn from_index(index: i32) -> Self {
        Self::ALL
            .get(usize::try_from(index).unwrap_or(0))
            .copied()
            .unwrap_or(Self::Rules)
    }

    pub fn for_playbook_id(id: &str) -> Option<Self> {
        if id == "PB-N27" {
            return Some(Self::Rules);
        }
        let letter = id.strip_prefix("PB-")?.as_bytes().first().copied()?;
        match letter {
            b'R' => Some(Self::Rules),
            b'T' => Some(Self::Threats),
            b'D' => Some(Self::Dns),
            b'N' => Some(Self::Network),
            b'L' => Some(Self::Tls),
            b'C' => Some(Self::Catalog),
            b'P' => Some(Self::Protocol),
            b'B' => Some(Self::Baseline),
            b'U' => Some(Self::Purpose),
            b'Y' => Some(Self::Dns),
            b'K' => Some(Self::Network),
            b'H' | b'S' => Some(Self::Hygiene),
            _ => None,
        }
    }
}

pub fn finding_group_enabled(db: &Db, group: AssistantFindingGroup) -> bool {
    bool_setting(db, group.setting_key(), true)
}

pub fn set_finding_group_enabled(db: &Db, group: AssistantFindingGroup, enabled: bool) {
    db.set_setting(group.setting_key(), if enabled { "1" } else { "0" });
}

/// The approved informational cards (the PB-U series plus PB-C04 and PB-C05)
/// carry severity Low and are hidden when Sensitivity is Low. Groups whose
/// cards are not implemented yet still map deterministically so their
/// checkboxes are honest no-ops rather than dead settings.
pub fn informational_hidden_at_low_sensitivity(kind: &str) -> bool {
    kind.starts_with("PB-U") || kind == "PB-C04" || kind == "PB-C05"
}

/// Pure emission decision for one finding kind: the finding group must be
/// enabled, and Low sensitivity hides the approved informational cards. The
/// owner-approved PB-H01/PB-H05/PB-H06 cards explicitly say they are always
/// shown whatever the Hygiene setting is, so they bypass only that group gate;
/// sensitivity, dismissal, mute, enforcement, facts, ordering, and card wording
/// are unchanged. This filters evaluator emission/display only.
pub fn emission_allows_kind(
    sensitivity_value: AssistantSensitivity,
    group_enabled: impl Fn(AssistantFindingGroup) -> bool,
    kind: &str,
) -> bool {
    if sensitivity_value == AssistantSensitivity::Low
        && informational_hidden_at_low_sensitivity(kind)
    {
        return false;
    }
    if matches!(kind, "PB-H01" | "PB-H05" | "PB-H06") {
        return true;
    }
    match AssistantFindingGroup::for_playbook_id(kind) {
        Some(group) => group_enabled(group),
        None => true,
    }
}

pub fn db_emission_allows_kind(db: &Db, kind: &str) -> bool {
    let sensitivity_value = sensitivity(db);
    emission_allows_kind(
        sensitivity_value,
        |group| finding_group_enabled(db, group),
        kind,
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
    fn sensitivity_defaults_normal_persists_and_invalid_fails_to_normal() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert_eq!(sensitivity(&db), AssistantSensitivity::Normal);
        set_sensitivity(&db, AssistantSensitivity::Low);
        assert_eq!(sensitivity(&db), AssistantSensitivity::Low);
        assert_eq!(db.get_setting(SENSITIVITY_SETTING, ""), "low");
        set_sensitivity(&db, AssistantSensitivity::High);
        assert_eq!(sensitivity(&db), AssistantSensitivity::High);
        assert_eq!(db.get_setting(SENSITIVITY_SETTING, ""), "high");
        set_sensitivity(&db, AssistantSensitivity::Normal);
        assert_eq!(db.get_setting(SENSITIVITY_SETTING, ""), "normal");
        db.set_setting(SENSITIVITY_SETTING, "loud");
        assert_eq!(sensitivity(&db), AssistantSensitivity::Normal);
    }

    #[test]
    fn sensitivity_index_round_trips() {
        assert_eq!(AssistantSensitivity::Low.index(), 0);
        assert_eq!(AssistantSensitivity::Normal.index(), 1);
        assert_eq!(AssistantSensitivity::High.index(), 2);
        for value in [
            AssistantSensitivity::Low,
            AssistantSensitivity::Normal,
            AssistantSensitivity::High,
        ] {
            assert_eq!(AssistantSensitivity::from_index(value.index()), value);
        }
        assert_eq!(
            AssistantSensitivity::from_index(99),
            AssistantSensitivity::Normal
        );
    }

    #[test]
    fn finding_groups_default_on_and_persist_per_group() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        for group in AssistantFindingGroup::ALL {
            assert!(finding_group_enabled(&db, group), "{group:?} defaults on");
            set_finding_group_enabled(&db, group, false);
            assert!(!finding_group_enabled(&db, group));
            assert_eq!(db.get_setting(group.setting_key(), ""), "0");
            set_finding_group_enabled(&db, group, true);
            assert!(finding_group_enabled(&db, group));
            db.set_setting(group.setting_key(), "not-a-boolean");
            assert!(
                finding_group_enabled(&db, group),
                "invalid values fail to the default-on migration behavior"
            );
        }
    }

    #[test]
    fn playbook_id_group_mapping_covers_every_group() {
        let cases = [
            ("PB-R01", AssistantFindingGroup::Rules),
            ("PB-T08", AssistantFindingGroup::Threats),
            ("PB-D23", AssistantFindingGroup::Dns),
            ("PB-N16", AssistantFindingGroup::Network),
            ("PB-N27", AssistantFindingGroup::Rules),
            ("PB-L08", AssistantFindingGroup::Tls),
            ("PB-C04", AssistantFindingGroup::Catalog),
            ("PB-P02", AssistantFindingGroup::Protocol),
            ("PB-B03", AssistantFindingGroup::Baseline),
            ("PB-U01", AssistantFindingGroup::Purpose),
            ("PB-S01", AssistantFindingGroup::Hygiene),
            ("PB-Y01", AssistantFindingGroup::Dns),
            ("PB-K01", AssistantFindingGroup::Network),
            ("PB-H01", AssistantFindingGroup::Hygiene),
        ];
        for (id, group) in cases {
            assert_eq!(AssistantFindingGroup::for_playbook_id(id), Some(group));
        }
        assert_eq!(AssistantFindingGroup::for_playbook_id("PB-X01"), None);
        assert_eq!(AssistantFindingGroup::for_playbook_id("other"), None);
    }

    #[test]
    fn emission_filtering_hides_disabled_groups_and_low_sensitivity_informationals() {
        let all_on = |_: AssistantFindingGroup| true;
        assert!(emission_allows_kind(
            AssistantSensitivity::Normal,
            all_on,
            "PB-R01"
        ));
        assert!(!emission_allows_kind(
            AssistantSensitivity::Normal,
            |group| { group != AssistantFindingGroup::Rules },
            "PB-R01"
        ));
        assert!(emission_allows_kind(
            AssistantSensitivity::High,
            all_on,
            "PB-U01"
        ));
        assert!(emission_allows_kind(
            AssistantSensitivity::Normal,
            all_on,
            "PB-U01"
        ));
        for kind in ["PB-U01", "PB-U02", "PB-U03", "PB-C04", "PB-C05"] {
            assert!(
                !emission_allows_kind(AssistantSensitivity::Low, all_on, kind),
                "{kind} is hidden at Low sensitivity"
            );
        }
        assert!(emission_allows_kind(
            AssistantSensitivity::Low,
            all_on,
            "PB-T08"
        ));
        assert!(emission_allows_kind(
            AssistantSensitivity::Low,
            all_on,
            "PB-C03"
        ));
        let hygiene_off = |group: AssistantFindingGroup| group != AssistantFindingGroup::Hygiene;
        for always_shown in ["PB-H01", "PB-H05", "PB-H06"] {
            assert!(
                emission_allows_kind(AssistantSensitivity::Normal, hygiene_off, always_shown),
                "{always_shown} bypasses only the Hygiene group gate"
            );
        }
        for grouped in ["PB-H02", "PB-H03", "PB-H04"] {
            assert!(
                !emission_allows_kind(AssistantSensitivity::Normal, hygiene_off, grouped),
                "{grouped} remains controlled by the Hygiene setting"
            );
        }
    }

    #[test]
    fn db_emission_uses_persisted_group_and_sensitivity_settings() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert!(db_emission_allows_kind(&db, "PB-D23"));
        set_finding_group_enabled(&db, AssistantFindingGroup::Dns, false);
        assert!(!db_emission_allows_kind(&db, "PB-D23"));
        assert!(db_emission_allows_kind(&db, "PB-T08"));
        set_sensitivity(&db, AssistantSensitivity::Low);
        assert!(!db_emission_allows_kind(&db, "PB-U02"));
        assert!(db_emission_allows_kind(&db, "PB-T08"));
    }

    #[test]
    fn byte_formatting_is_compact_and_deterministic() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MiB");
    }
}
