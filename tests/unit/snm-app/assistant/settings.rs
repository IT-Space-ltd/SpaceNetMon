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
    assert_eq!(AssistantSensitivity::Low.label(), "Low");
    assert_eq!(AssistantSensitivity::Normal.label(), "Normal");
    assert_eq!(AssistantSensitivity::High.label(), "High");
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
    for (group, index, label) in [
        (AssistantFindingGroup::Rules, 0, "Rules"),
        (AssistantFindingGroup::Threats, 1, "Threats"),
        (AssistantFindingGroup::Dns, 2, "DNS"),
        (AssistantFindingGroup::Network, 3, "Network"),
        (AssistantFindingGroup::Tls, 4, "TLS"),
        (AssistantFindingGroup::Catalog, 5, "Catalog"),
        (AssistantFindingGroup::Protocol, 6, "Protocol"),
        (AssistantFindingGroup::Baseline, 7, "Baseline"),
        (AssistantFindingGroup::Purpose, 8, "Purpose"),
        (AssistantFindingGroup::Hygiene, 9, "Hygiene"),
    ] {
        assert_eq!(group.index(), index);
        assert_eq!(AssistantFindingGroup::from_index(index), group);
        assert_eq!(group.label(), label);
    }
    assert_eq!(
        AssistantFindingGroup::from_index(-1),
        AssistantFindingGroup::Rules
    );
    assert_eq!(
        AssistantFindingGroup::from_index(99),
        AssistantFindingGroup::Rules
    );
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
