use crate::app_metadata::{self, AppMetadata};
use crate::catalog::Catalog;
use crate::db::Db;
use crate::userdb::UserDb;
use std::path::Path;

pub const CATALOG_REPORT_HEADER: &str = "app_name\texecutable_file_name\tplatform\tmacos_bundle_id\tmetadata_name\tmetadata_publisher\tconnection_count\tlast_seen";
pub const CATALOG_REPORT_PATH_COLUMN: &str = "executable_path";

const REPORT_TIME_FORMAT: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogActivityGroup {
    pub app_name: String,
    pub executable_path: String,
    pub connection_count: u64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogCoverageRow {
    pub app_name: String,
    pub executable_file_name: String,
    pub executable_path: String,
    pub platform: String,
    pub macos_bundle_id: String,
    pub metadata_name: String,
    pub metadata_publisher: String,
    pub connection_count: u64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogCoverageReport {
    pub total_apps: usize,
    pub rows: Vec<CatalogCoverageRow>,
}

impl CatalogCoverageReport {
    pub fn missing_apps(&self) -> usize {
        self.rows.len()
    }
}

pub fn current_platform() -> &'static str {
    std::env::consts::OS
}

pub fn process_has_catalog_information(
    catalog: &Catalog,
    userdb: &UserDb,
    app_name: &str,
    exe: &str,
) -> bool {
    let identity = crate::identify::collect_identity_fast(0, app_name, exe);
    crate::catalog::lookup_process_catalog_with_user(catalog, userdb, &identity, app_name, exe)
        .is_some()
}

pub fn local_catalog_report_tsv(include_paths: bool) -> Result<String, String> {
    let db = Db::open().map_err(|err| format!("could not open local database: {err}"))?;
    let userdb =
        UserDb::open().map_err(|err| format!("could not open user catalog database: {err}"))?;
    let catalog = Catalog::load();
    let report = generate_catalog_report(&db, &catalog, &userdb);
    Ok(render_catalog_report_tsv(
        &report,
        include_paths,
        dirs::home_dir().as_deref(),
    ))
}

pub fn process_has_user_override(userdb: &UserDb, app_name: &str, exe: &str) -> bool {
    let identity = crate::identify::collect_identity_fast(0, app_name, exe);
    !userdb.overrides(&identity.strongest_key()).is_empty()
}

pub fn generate_catalog_report(
    db: &Db,
    catalog: &Catalog,
    userdb: &UserDb,
) -> CatalogCoverageReport {
    let groups = db.connection_activity_app_groups();
    let mut report =
        build_catalog_report(groups, current_platform(), |app_name, exe, _bundle_id| {
            process_has_catalog_information(catalog, userdb, app_name, exe)
        });
    populate_catalog_report_metadata(&mut report, |row| {
        if process_has_user_override(userdb, &row.app_name, &row.executable_path) {
            None
        } else {
            app_metadata::read_app_metadata_cached(&row.executable_path)
        }
    });
    report
}

/// Fill informational fallback columns without changing which rows are
/// classified as missing catalog coverage. The callback is injectable so the
/// fixed TSV behavior can be tested with hostile platform fixture data.
pub fn populate_catalog_report_metadata(
    report: &mut CatalogCoverageReport,
    mut reader: impl FnMut(&CatalogCoverageRow) -> Option<AppMetadata>,
) {
    for row in &mut report.rows {
        if let Some(metadata) = reader(row) {
            row.metadata_name = metadata.display_name;
            row.metadata_publisher = metadata.publisher;
        }
    }
}

pub fn build_catalog_report(
    mut groups: Vec<CatalogActivityGroup>,
    platform: &str,
    mut has_catalog_information: impl FnMut(&str, &str, Option<&str>) -> bool,
) -> CatalogCoverageReport {
    groups.sort_by(|left, right| {
        right
            .connection_count
            .cmp(&left.connection_count)
            .then_with(|| {
                left.app_name
                    .to_lowercase()
                    .cmp(&right.app_name.to_lowercase())
            })
            .then_with(|| {
                left.executable_path
                    .to_lowercase()
                    .cmp(&right.executable_path.to_lowercase())
            })
            .then_with(|| left.last_seen.cmp(&right.last_seen))
    });
    let total_apps = groups.len();
    let mut rows = Vec::new();
    for group in groups {
        let bundle_id = if platform == "macos" {
            crate::identify::macos_bundle_identity(&group.executable_path)
        } else {
            None
        };
        if has_catalog_information(
            &group.app_name,
            &group.executable_path,
            bundle_id.as_deref(),
        ) {
            continue;
        }
        rows.push(CatalogCoverageRow {
            app_name: group.app_name,
            executable_file_name: executable_file_name(&group.executable_path),
            executable_path: group.executable_path,
            platform: platform.to_string(),
            macos_bundle_id: bundle_id.unwrap_or_default(),
            metadata_name: String::new(),
            metadata_publisher: String::new(),
            connection_count: group.connection_count,
            last_seen: group.last_seen,
        });
    }
    CatalogCoverageReport { total_apps, rows }
}

pub fn render_catalog_report_tsv(
    report: &CatalogCoverageReport,
    include_paths: bool,
    home_dir: Option<&Path>,
) -> String {
    let mut output = String::from(CATALOG_REPORT_HEADER);
    if include_paths {
        output.push('\t');
        output.push_str(CATALOG_REPORT_PATH_COLUMN);
    }
    output.push('\n');
    for row in &report.rows {
        let fields = [
            row.app_name.as_str(),
            row.executable_file_name.as_str(),
            row.platform.as_str(),
            row.macos_bundle_id.as_str(),
            row.metadata_name.as_str(),
            row.metadata_publisher.as_str(),
        ];
        for field in fields {
            output.push_str(&tsv_value(field));
            output.push('\t');
        }
        output.push_str(&row.connection_count.to_string());
        output.push('\t');
        output.push_str(&format_report_timestamp(row.last_seen));
        if include_paths {
            output.push('\t');
            let path = home_dir.map_or_else(
                || row.executable_path.clone(),
                |home| redact_home_path(&row.executable_path, home),
            );
            output.push_str(&tsv_value(&path));
        }
        output.push('\n');
    }
    output
}

pub fn format_report_timestamp(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|value| value.format(REPORT_TIME_FORMAT).ok())
        .unwrap_or_else(|| ts.to_string())
}

pub fn redact_home_path(path: &str, home_dir: &Path) -> String {
    let home = home_dir.to_string_lossy();
    redact_home_prefix(path, &home)
}

fn redact_home_prefix(path: &str, home: &str) -> String {
    if home.is_empty() {
        return path.to_string();
    }
    let trimmed = home.trim_end_matches(|ch| ch == '/' || ch == '\\');
    let prefix = if trimmed.is_empty() { home } else { trimmed };
    if prefix.is_empty() {
        return path.to_string();
    }
    let case_insensitive = cfg!(windows)
        || prefix.contains('\\')
        || path.contains('\\')
        || prefix.as_bytes().get(1) == Some(&b':')
        || path.as_bytes().get(1) == Some(&b':');
    let matches_prefix = if case_insensitive {
        path.len() >= prefix.len()
            && path
                .get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    } else {
        path.starts_with(prefix)
    };
    if !matches_prefix {
        return path.to_string();
    }
    if path.len() == prefix.len() {
        return "~".to_string();
    }
    let Some(suffix) = path.get(prefix.len()..) else {
        return path.to_string();
    };
    if suffix.starts_with('/') || suffix.starts_with('\\') {
        format!("~{suffix}")
    } else {
        path.to_string()
    }
}

fn executable_file_name(path: &str) -> String {
    path.trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_string()
}

fn tsv_value(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch == '\t' || ch == '\r' || ch == '\n' || ch.is_control() {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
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
        assert!(first.starts_with(
            "unknown\tunknown\tlinux\t\tMetadata Fallback Name\tMetadata Publisher\t2\t"
        ));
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
        let report =
            build_catalog_report(vec![group("Example", &exe, 1, 10)], "macos", |_, _, _| {
                false
            });
        assert_eq!(report.rows[0].macos_bundle_id, "com.example.cb04");
        let _ = std::fs::remove_dir_all(root);
    }
}
