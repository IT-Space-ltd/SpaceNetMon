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
    let trimmed = home.trim_end_matches(['/', '\\']);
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
#[path = "../../../tests/unit/snm-app/catalog_report.rs"]
mod tests;
