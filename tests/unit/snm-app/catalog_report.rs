use super::*;
use crate::models::Connection;

fn group(app: &str, exe: &str, count: u64, last_seen: i64) -> CatalogActivityGroup {
    CatalogActivityGroup {
        app_name: app.into(),
        executable_path: exe.into(),
        connection_count: count,
        last_seen,
    }
}

#[test]
fn empty_report_is_header_only() {
    let report = build_catalog_report(Vec::new(), "linux", |_, _, _| false);
    assert_eq!(report.total_apps, 0);
    assert_eq!(report.missing_apps(), 0);
    assert_eq!(
        render_catalog_report_tsv(&report, false, None),
        format!("{CATALOG_REPORT_HEADER}\n")
    );
}

#[test]
fn empty_database_produces_header_only_report() {
    let db = crate::db::Db::open_in_memory().expect("memory database");
    let catalog = Catalog::empty_for_test();
    let userdb = crate::userdb::UserDb::open_in_memory().expect("memory userdb");
    let report = generate_catalog_report(&db, &catalog, &userdb);
    assert_eq!(report.total_apps, 0);
    assert_eq!(report.missing_apps(), 0);
    assert_eq!(
        render_catalog_report_tsv(&report, false, None),
        format!("{CATALOG_REPORT_HEADER}\n")
    );
}

#[test]
fn report_sorts_filters_and_keeps_exact_tsv_shape() {
    let report = build_catalog_report(
        vec![
            group("zulu", "/opt/zulu", 2, 100),
            group("bravo", "/home/alice/bin/bravo", 3, 300),
            group("alpha\tprocess", "/home/alice/bin/alpha", 3, 200),
            group("known", "/usr/bin/firefox", 9, 400),
        ],
        "linux",
        |app, _, _| app == "known",
    );
    assert_eq!(report.total_apps, 4);
    assert_eq!(report.missing_apps(), 3);
    assert_eq!(
        report
            .rows
            .iter()
            .map(|row| row.app_name.as_str())
            .collect::<Vec<_>>(),
        vec!["alpha\tprocess", "bravo", "zulu"]
    );
    let tsv = render_catalog_report_tsv(&report, false, None);
    let lines = tsv.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], CATALOG_REPORT_HEADER);
    for line in lines.iter().skip(1) {
        assert_eq!(line.split('\t').count(), 8, "{line}");
    }
    assert!(!tsv.contains("/home/alice"));
    assert!(lines[1].starts_with("alpha process\talpha\tlinux\t\t\t\t3\t"));
}

#[test]
fn include_paths_redacts_only_the_home_prefix() {
    let report = build_catalog_report(
        vec![
            group("alpha", "/home/alice/bin/alpha", 1, 1_700_000_000),
            group("boundary", "/home/alice2/bin/boundary", 1, 1_700_000_000),
        ],
        "linux",
        |_, _, _| false,
    );
    let tsv = render_catalog_report_tsv(&report, true, Some(Path::new("/home/alice")));
    let lines = tsv.lines().collect::<Vec<_>>();
    assert_eq!(
        lines[0],
        format!("{CATALOG_REPORT_HEADER}\t{CATALOG_REPORT_PATH_COLUMN}")
    );
    assert!(lines[1].ends_with("\t~/bin/alpha"), "{}", lines[1]);
    assert!(
        lines[2].ends_with("\t/home/alice2/bin/boundary"),
        "{}",
        lines[2]
    );
    assert!(lines[1].contains("2023-11-14 22:13:20 UTC"));

    let unredacted = render_catalog_report_tsv(&report, true, None);
    assert!(unredacted.contains("/home/alice/bin/alpha"));
    assert_eq!(
        redact_home_prefix(r"C:\Users\Alice\bin\alpha", r"c:\users\alice"),
        r"~\bin\alpha"
    );
    assert_eq!(format_report_timestamp(i64::MAX), i64::MAX.to_string());
}

#[test]
fn database_groups_connection_rows_by_application_and_executable() {
    let db = crate::db::Db::open_in_memory().expect("memory database");
    let connection = |key: &str, app: &str, exe: &str| Connection {
        key: key.into(),
        app: app.into(),
        exe: exe.into(),
        pid: 10,
        proto: "TCP".into(),
        local_ip: "192.0.2.1".into(),
        local_port: 40000,
        remote_ip: "198.51.100.1".into(),
        remote_port: 443,
        remote_host: "example.test".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "network".into(),
    };
    db.record_connection_activity(&[connection("one", "alpha", "/usr/bin/alpha")], 100, 86_400);
    db.record_connection_activity(
        &[
            connection("one", "alpha", "/usr/bin/alpha"),
            connection("two", "alpha", "/usr/bin/alpha"),
            connection("three", "beta", "/usr/bin/beta"),
        ],
        200,
        86_400,
    );
    let groups = db.connection_activity_app_groups();
    assert_eq!(groups.len(), 2);
    let alpha = groups
        .iter()
        .find(|item| item.app_name == "alpha")
        .expect("alpha group");
    assert_eq!(alpha.connection_count, 2);
    assert_eq!(alpha.last_seen, 200);
}

#[test]
fn user_entries_count_as_catalog_information_but_plain_overrides_do_not() {
    let catalog = Catalog::empty_for_test();
    let userdb = crate::userdb::UserDb::open_in_memory().expect("memory userdb");
    assert!(!process_has_catalog_information(
        &catalog,
        &userdb,
        "customtool",
        "/opt/customtool"
    ));
    userdb.set_override("exe_path:/opt/customtool", "display_name", "Edited");
    assert!(!process_has_catalog_information(
        &catalog,
        &userdb,
        "customtool",
        "/opt/customtool"
    ));
    userdb.upsert_entry(
        &crate::userdb::UserEntry {
            item_key: "exe_path:/opt/customtool".into(),
            kind: "process".into(),
            platform: "any".into(),
            name: "customtool".into(),
            display_name: "Custom Tool".into(),
            ..Default::default()
        },
        &[crate::userdb::UserIdentifier {
            item_key: "exe_path:/opt/customtool".into(),
            id_type: "exe_path".into(),
            value: "/opt/customtool".into(),
            ..Default::default()
        }],
    );
    assert!(process_has_catalog_information(
        &catalog,
        &userdb,
        "customtool",
        "/opt/customtool"
    ));
}

#[test]
fn metadata_columns_are_display_only_and_do_not_change_missing_rows() {
    let mut report = build_catalog_report(
        vec![group("unknown", "/opt/unknown", 2, 10)],
        "linux",
        |_, _, _| false,
    );
    populate_catalog_report_metadata(&mut report, |_| {
        Some(AppMetadata {
            display_name: "Metadata Fallback Name".into(),
            publisher: "Metadata Publisher".into(),
            version: String::new(),
            description: String::new(),
            copyright: String::new(),
            category_hint: "other".into(),
            origin: crate::app_metadata::AppMetadataOrigin::LinuxDesktop,
        })
    });
    assert_eq!(report.missing_apps(), 1);
    assert_eq!(report.rows[0].metadata_name, "Metadata Fallback Name");
    assert_eq!(report.rows[0].metadata_publisher, "Metadata Publisher");
    let tsv = render_catalog_report_tsv(&report, false, None);
    let first = tsv.lines().nth(1).expect("metadata row");
    assert_eq!(first.split('\t').count(), 8);
    assert!(
        first.starts_with(
            "unknown\tunknown\tlinux\t\tMetadata Fallback Name\tMetadata Publisher\t2\t"
        )
    );
}

#[test]
fn plain_user_override_is_detected_for_metadata_suppression() {
    let userdb = crate::userdb::UserDb::open_in_memory().expect("memory userdb");
    assert!(!process_has_user_override(
        &userdb,
        "customtool",
        "/opt/customtool"
    ));
    userdb.set_override("exe_path:/opt/customtool", "display_name", "Edited");
    assert!(process_has_user_override(
        &userdb,
        "customtool",
        "/opt/customtool"
    ));
}

#[test]
fn macos_bundle_id_is_reported_when_bundle_metadata_exists() {
    let unique = format!(
        "snm-cb04-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    let contents = root.join("Example.app").join("Contents");
    std::fs::create_dir_all(&contents).expect("create fixture bundle");
    std::fs::write(
            contents.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>com.example.cb04</string></dict></plist>",
        )
        .expect("write fixture plist");
    let exe = contents
        .join("MacOS")
        .join("Example")
        .to_string_lossy()
        .into_owned();
    let report = build_catalog_report(vec![group("Example", &exe, 1, 10)], "macos", |_, _, _| {
        false
    });
    assert_eq!(report.rows[0].macos_bundle_id, "com.example.cb04");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn report_sorting_breaks_executable_and_timestamp_ties_deterministically() {
    let report = build_catalog_report(
        vec![
            group("same", "/opt/z-last", 2, 200),
            group("same", "/opt/a-first", 2, 200),
            group("same", "/opt/a-first", 2, 100),
        ],
        "linux",
        |_, _, _| false,
    );
    assert_eq!(
        report
            .rows
            .iter()
            .map(|row| (row.executable_path.as_str(), row.last_seen))
            .collect::<Vec<_>>(),
        vec![
            ("/opt/a-first", 100),
            ("/opt/a-first", 200),
            ("/opt/z-last", 200)
        ]
    );
}

#[test]
fn nonempty_database_report_uses_catalog_and_metadata_callbacks() {
    let db = crate::db::Db::open_in_memory().expect("memory database");
    let connection = |key: &str, exe: &str| Connection {
        key: key.into(),
        app: "alpha".into(),
        exe: exe.into(),
        pid: 10,
        proto: "TCP".into(),
        local_ip: "192.0.2.1".into(),
        local_port: 40000,
        remote_ip: "198.51.100.1".into(),
        remote_port: 443,
        remote_host: "example.test".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "network".into(),
    };
    db.record_connection_activity(
        &[
            connection("report-one", "/usr/bin/definitely-missing-alpha"),
            connection("report-two", "/usr/bin/definitely-missing-ALPHA"),
        ],
        100,
        86_400,
    );
    let catalog = Catalog::empty_for_test();
    let userdb = crate::userdb::UserDb::open_in_memory().expect("memory userdb");
    let report = generate_catalog_report(&db, &catalog, &userdb);
    assert_eq!(report.total_apps, 2);
    assert_eq!(report.missing_apps(), 2);
    assert_eq!(report.rows[0].app_name, "alpha");
    assert!(report.rows.iter().all(|row| row.metadata_name.is_empty()));
}
