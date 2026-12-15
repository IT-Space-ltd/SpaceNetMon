use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct CatalogServiceEntry {
    pub name: String,
    pub display_name: String,
    pub category: String,
    pub summary: String,
    /// `(domain, is_domain_suffix)` pairs. Suffix identifiers cover the named
    /// domain and subdomains; exact domain identifiers cover only that name.
    pub domains: Vec<(String, bool)>,
}

#[derive(Clone, Debug)]
pub struct CatalogMatch {
    pub kind: String,
    pub platform: String,
    pub name: String,
    pub display_name: String,
    pub summary: String,
    pub description: String,
    pub publisher: String,
    pub category: String,
    pub homepage_url: String,
    pub os_versions: String,
    pub default_startup: String,
    pub recommendation: String,
    pub source_id: String,
    pub source_label: String,
    pub source_url: String,
    pub attribution: String,
    pub licence: String,
    pub confidence: String,
    pub alternative_descriptions: usize,
    pub alternative_text: String,
    /// True when `display_name`/`summary`/`description`/`category` came from
    /// the user's own overrides rather than the verified catalog source.
    /// UI text must not present overridden values as catalog provenance.
    pub user_overridden: bool,
}

pub struct Catalog {
    conn: Option<Connection>,
    ccbysa_conn: Option<Connection>,
    pub status: String,
}

impl Catalog {
    pub fn load() -> Self {
        let main_path = catalog_path("catalog.sqlite");
        let ccbysa_path = catalog_path("catalog-ccbysa.sqlite");
        let conn = main_path.as_deref().and_then(open_valid_catalog);
        let ccbysa_conn = ccbysa_path.as_deref().and_then(open_valid_catalog);
        let status = match (main_path.is_some(), conn.is_some(), ccbysa_conn.is_some()) {
            (false, _, true) => "ready without primary catalog".into(),
            (false, _, false) => "catalog not installed".into(),
            (true, true, true) => "ready".into(),
            (true, true, false) => "ready; CC BY-SA catalog unavailable".into(),
            (true, false, true) => "primary catalog checksum failed; using CC BY-SA catalog".into(),
            (true, false, false) => "catalog checksum failed".into(),
        };
        Self {
            conn,
            ccbysa_conn,
            status,
        }
    }

    pub fn is_available(&self) -> bool {
        self.conn.is_some() || self.ccbysa_conn.is_some()
    }

    fn lookup_both(
        &self,
        id_type: &str,
        value: &str,
        protocol: &str,
        confidence: &str,
    ) -> Option<CatalogMatch> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(found) = lookup_identifier(conn, id_type, value, protocol, confidence) {
                return Some(found);
            }
        }
        None
    }

    pub fn sources(&self) -> Vec<(String, String, String, String, usize)> {
        let mut merged: std::collections::BTreeMap<(String, String, String, String), usize> =
            Default::default();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT source_id, licence, attribution, source_url, COUNT(*) FROM entry GROUP BY source_id, licence, attribution, source_url ORDER BY source_id",
            )
                && let Ok(rows) = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, i64>(4)? as usize)))
            {
                for row in rows.flatten() {
                    *merged.entry((row.0, row.1, row.2, row.3)).or_default() += row.4;
                }
            }
        }
        merged
            .into_iter()
            .map(|((a, b, c, d), count)| (a, b, c, d, count))
            .collect()
    }

    pub fn lookup_service_identifier(&self, id_type: &str, value: &str) -> Option<CatalogMatch> {
        self.lookup_both(id_type, &value.to_lowercase(), "", "exact")
    }

    pub fn lookup_exe_path(&self, path: &str) -> Option<CatalogMatch> {
        let normalized = if cfg!(windows) {
            path.to_lowercase()
        } else {
            path.to_string()
        };
        self.lookup_both("exe_path", &normalized, "", "exact")
    }

    pub fn lookup_process(&self, app: &str, exe: &str) -> Option<CatalogMatch> {
        let exe_name = Path::new(exe)
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or(app)
            .to_lowercase();
        let exe_file = Path::new(exe)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_lowercase();
        for value in [app.to_lowercase(), exe_name, exe_file] {
            if value.is_empty() {
                continue;
            }
            if let Some(found) = self.lookup_both("exe_name", &value, "", "probable") {
                return Some(found);
            }
        }
        None
    }

    pub fn lookup_service_identifier_all(&self, id_type: &str, value: &str) -> Vec<CatalogMatch> {
        let mut output = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            output.extend(lookup_identifier_all(conn, id_type, &value.to_lowercase()));
        }
        output
    }

    pub fn related_names(&self, entry_name: &str, relation: &str) -> Vec<String> {
        let mut output = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT DISTINCT e2.display_name,e2.name FROM related r
                 JOIN entry e ON e.id=r.entry_id JOIN entry e2 ON e2.id=r.related_entry_id
                 WHERE e.name=?1 AND r.relation=?2",
            ) && let Ok(rows) = stmt.query_map(rusqlite::params![entry_name, relation], |row| {
                let display = row.get::<_, String>(0).unwrap_or_default();
                let name = row.get::<_, String>(1).unwrap_or_default();
                Ok(if display.is_empty() { name } else { display })
            }) {
                for value in rows.flatten() {
                    if !value.is_empty() && !output.contains(&value) {
                        output.push(value);
                    }
                }
            }
        }
        output
    }

    /// Fetch a catalog entry by its stable entry name (the `name` column,
    /// not an identifier lookup) with its display fields and domain
    /// identifiers. Used to show which domains a catalog service covers.
    pub fn service_entry(&self, entry_name: &str) -> Option<CatalogServiceEntry> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let mut stmt = match conn
                .prepare("SELECT display_name,category,summary FROM entry WHERE name=?1 LIMIT 1")
            {
                Ok(stmt) => stmt,
                Err(_) => continue,
            };
            let Some((display, category, summary)) = stmt
                .query_row([entry_name], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .optional()
                .ok()
                .flatten()
            else {
                continue;
            };
            let mut domains = Vec::new();
            if let Ok(mut domain_stmt) = conn.prepare(
                "SELECT DISTINCT i.value,i.id_type FROM identifier i
                 JOIN entry e ON e.id=i.entry_id
                 WHERE e.name=?1 AND i.id_type IN ('domain','domain_suffix')
                 ORDER BY i.value",
            ) && let Ok(rows) = domain_stmt.query_map([entry_name], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            }) {
                for row in rows.flatten() {
                    if !domains
                        .iter()
                        .any(|(value, _): &(String, _)| *value == row.0)
                    {
                        domains.push((row.0, row.1 == "domain_suffix"));
                    }
                }
            }
            return Some(CatalogServiceEntry {
                name: entry_name.to_string(),
                display_name: if display.is_empty() {
                    entry_name.to_string()
                } else {
                    display
                },
                category,
                summary,
                domains,
            });
        }
        None
    }

    pub fn domains_for_entry(&self, entry_name: &str) -> Vec<String> {
        let Some(conn) = self.conn.as_ref() else {
            return Vec::new();
        };
        let mut stmt = match conn.prepare(
            "SELECT DISTINCT i.value FROM identifier i JOIN entry e ON e.id=i.entry_id
             WHERE e.name=?1 AND i.id_type IN ('domain','domain_suffix') ORDER BY length(i.value), i.value",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([entry_name], |row| row.get::<_, String>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn service_entries_with_domains(&self) -> Vec<CatalogServiceEntry> {
        let mut entries: Vec<CatalogServiceEntry> = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let Ok(mut stmt) = conn.prepare(
                "SELECT e.name,e.display_name,e.category,e.summary,
                        group_concat(i.value || char(31) || i.id_type, char(30))
                 FROM entry e JOIN identifier i ON i.entry_id=e.id
                 WHERE i.id_type IN ('domain','domain_suffix')
                 GROUP BY e.id,e.name,e.display_name,e.category,e.summary
                 ORDER BY CASE e.source_id WHEN 'SRC-PROJECT' THEN 0 WHEN 'SRC-MSDOCS' THEN 1 ELSE 2 END, e.display_name, e.name",
            ) else {
                continue;
            };
            let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            }) else {
                continue;
            };
            for (name, display, category, summary, packed) in rows.flatten() {
                if entries.iter().any(|entry| entry.name == name) {
                    continue;
                }
                let mut domains = Vec::new();
                for record in packed.split('\u{1e}') {
                    let Some((domain, id_type)) = record.split_once('\u{1f}') else {
                        continue;
                    };
                    if !domain.is_empty()
                        && !domains
                            .iter()
                            .any(|(existing, _): &(String, bool)| existing == domain)
                    {
                        domains.push((domain.to_string(), id_type == "domain_suffix"));
                    }
                }
                if !domains.is_empty() {
                    entries.push(CatalogServiceEntry {
                        display_name: if display.is_empty() {
                            name.clone()
                        } else {
                            display
                        },
                        name,
                        category,
                        summary,
                        domains,
                    });
                }
            }
        }
        entries
    }

    pub fn lookup_domain(&self, domain: &str) -> Option<CatalogMatch> {
        let domain = domain.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() {
            return None;
        }
        let mut exact_host_matches = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            exact_host_matches.extend(lookup_identifier_all(conn, "domain", &domain));
            exact_host_matches.extend(lookup_identifier_all(conn, "domain_suffix", &domain));
        }
        if !exact_host_matches.is_empty() {
            exact_host_matches.sort_by_key(|found| catalog_source_rank(&found.source_id));
            return exact_host_matches.into_iter().next();
        }
        let labels = domain
            .split('.')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        for start in 1..labels.len() {
            let candidate = labels[start..].join(".");
            if let Some(found) = self.lookup_both("domain_suffix", &candidate, "", "exact") {
                return Some(found);
            }
        }
        None
    }

    pub fn lookup_port(&self, port: u16, protocol: &str) -> Option<CatalogMatch> {
        self.lookup_both(
            "port",
            &port.to_string(),
            &protocol.to_lowercase(),
            "port_only",
        )
    }
}

fn lookup_identifier(
    conn: &Connection,
    id_type: &str,
    value: &str,
    protocol: &str,
    confidence: &str,
) -> Option<CatalogMatch> {
    if protocol.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence
             FROM identifier i JOIN entry e ON e.id=i.entry_id
             WHERE i.id_type=?1 AND i.value=?2 ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 ELSE 3 END, e.id LIMIT 1",
        ).ok()?;
        let mut rows = stmt.query(rusqlite::params![id_type, value]).ok()?;
        let row = rows.next().ok()??;
        Some(catalog_match(row, confidence))
    } else {
        let mut stmt = conn.prepare(
            "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence
             FROM identifier i JOIN entry e ON e.id=i.entry_id
             WHERE i.id_type=?1 AND i.value=?2 AND i.protocol=?3 ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 ELSE 3 END, e.id LIMIT 1",
        ).ok()?;
        let mut rows = stmt
            .query(rusqlite::params![id_type, value, protocol])
            .ok()?;
        let row = rows.next().ok()??;
        Some(catalog_match(row, confidence))
    }
}

fn lookup_identifier_all(conn: &Connection, id_type: &str, value: &str) -> Vec<CatalogMatch> {
    let mut stmt = match conn.prepare(
        "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence
         FROM identifier i JOIN entry e ON e.id=i.entry_id
         WHERE i.id_type=?1 AND i.value=?2 ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 ELSE 3 END, e.id",
    ) {
        Ok(stmt) => stmt,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(rusqlite::params![id_type, value], |row| {
        Ok(catalog_match(row, "exact"))
    })
    .map(|rows| rows.flatten().collect())
    .unwrap_or_default()
}

fn catalog_source_rank(source_id: &str) -> usize {
    match source_id {
        "SRC-MSDOCS" | "SRC-WIN-LOCAL" | "SRC-MAC-LOCAL" | "SRC-LINUX-LOCAL" => 0,
        "SRC-PROJECT" => 1,
        "SRC-V2FLY" => 2,
        "SRC-WIKI" => 3,
        "SRC-IANA" => 4,
        _ => 2,
    }
}

fn catalog_match(row: &rusqlite::Row<'_>, confidence: &str) -> CatalogMatch {
    let get = |index: usize| row.get::<_, String>(index).unwrap_or_default();
    let source_id = get(12);
    let source_url = get(13);
    let attribution = get(14);
    let licence = get(15);
    CatalogMatch {
        kind: get(0),
        platform: get(1),
        name: get(2),
        display_name: get(3),
        summary: get(4),
        description: get(5),
        publisher: get(6),
        category: get(7),
        homepage_url: get(8),
        os_versions: get(9),
        default_startup: get(10),
        recommendation: get(11),
        source_id: source_id.clone(),
        source_label: if source_id.is_empty() {
            licence.clone()
        } else {
            let source_name = match source_id.as_str() {
                "SRC-IANA" => "IANA",
                "SRC-MSDOCS" => "Microsoft Learn",
                "SRC-V2FLY" => "v2fly domain-list-community",
                "SRC-WIN-LOCAL" => "Collected Windows service data",
                "SRC-MAC-LOCAL" => "Collected macOS service data",
                "SRC-LINUX-LOCAL" => "This system",
                "SRC-WIKI" => "Wikipedia",
                "SRC-PROJECT" => "Space Net Monitor catalog",
                _ => source_id.as_str(),
            };
            format!("{source_name}, {licence}")
        },
        source_url,
        attribution,
        licence,
        confidence: confidence.to_string(),
        alternative_descriptions: 0,
        alternative_text: String::new(),
        user_overridden: false,
    }
}

fn checksum_valid(conn: &Connection) -> bool {
    let expected = conn
        .query_row("SELECT value FROM meta WHERE key='sha256'", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap_or_default();
    if expected.is_empty() {
        return false;
    }
    catalog_content_checksum(conn)
        .map(|actual| actual == expected)
        .unwrap_or(false)
}

fn catalog_content_checksum(conn: &Connection) -> Option<String> {
    let mut hasher = Sha256::new();
    for sql in [
        "SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution FROM entry ORDER BY id",
        "SELECT CAST(entry_id AS TEXT),id_type,value,COALESCE(protocol,''),COALESCE(platform,'') FROM identifier ORDER BY entry_id,id_type,value,COALESCE(protocol,'')",
        "SELECT CAST(entry_id AS TEXT),CAST(related_entry_id AS TEXT),relation FROM related ORDER BY entry_id,related_entry_id,relation",
    ] {
        let mut stmt = conn.prepare(sql).ok()?;
        let column_count = stmt.column_count();
        let rows = stmt
            .query_map([], |row| {
                Ok((0..column_count)
                    .map(|index| row.get::<_, String>(index).unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .ok()?;
        for row in rows.flatten() {
            hasher.update(row.as_bytes());
            hasher.update(b"\n");
        }
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn open_valid_catalog(path: &Path) -> Option<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let schema = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap_or_default();
    if schema != "1" || !checksum_valid(&conn) {
        return None;
    }
    Some(conn)
}

fn catalog_path(file_name: &str) -> Option<PathBuf> {
    if file_name == "catalog.sqlite"
        && let Some(path) = std::env::var_os("SPACENETMON_CATALOG")
    {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let mut candidates = Vec::new();
    if file_name == "catalog.sqlite" {
        candidates.push(imported_catalog_path());
    }
    candidates.push(PathBuf::from("assets").join(file_name));
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join(file_name),
    );
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("assets").join(file_name));
        candidates.push(dir.join("../assets").join(file_name));
        candidates.push(dir.join("../../assets").join(file_name));
    }
    candidates.into_iter().find(|path| path.exists())
}

pub fn imported_catalog_path() -> PathBuf {
    crate::userdb::user_db_path()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("imported-catalog.sqlite")
}

pub fn validate_catalog_file(path: &Path) -> Result<(), String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| err.to_string())?;
    let schema = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|err| err.to_string())?;
    if schema != "1" {
        return Err(format!("unsupported catalog schema version {schema}"));
    }
    if !checksum_valid(&conn) {
        return Err("catalog checksum verification failed".into());
    }
    Ok(())
}

pub fn import_catalog_file(path: &Path) -> Result<PathBuf, String> {
    validate_catalog_file(path)?;
    let destination = imported_catalog_path();
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    std::fs::copy(path, &destination).map_err(|err| err.to_string())?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_firewall_rule_seeds_resolve_to_catalog_domains() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        for os in ["linux", "windows", "macos"] {
            let seeds = snm_core::builtin_service_rule_seeds(os);
            assert!(!seeds.is_empty(), "no built-in service seeds for {os}");
            for seed in seeds {
                let entry = catalog
                    .service_entry(seed.catalog_entry)
                    .unwrap_or_else(|| {
                        panic!(
                            "{}: catalog entry '{}' missing",
                            seed.id, seed.catalog_entry
                        )
                    });
                let bare = seed.domain.trim_start_matches("*.");
                assert!(
                    entry
                        .domains
                        .iter()
                        .any(|(value, _)| value == bare || value == seed.domain),
                    "{}: domain {} not among catalog identifiers of {}",
                    seed.id,
                    seed.domain,
                    entry.name
                );
            }
        }
    }

    #[test]
    fn bundled_catalog_reads_core_and_port_entries() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            // Some CI invocations do not have the generated asset yet.
            return;
        }
        assert!(catalog.lookup_port(443, "tcp").is_some());
        assert!(catalog.lookup_domain("www.netflix.com").is_some());
        let dnscache_matches = catalog.lookup_service_identifier_all("win_service", "dnscache");
        assert!(dnscache_matches.len() > 1);
        assert!(
            dnscache_matches
                .iter()
                .any(|item| item.source_label.contains("Wikipedia"))
        );
        assert!(!catalog.related_names("dnscache", "hosted_by").is_empty());
    }

    #[test]
    fn project_additions_are_lookupable_by_platform_identifier_type() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }

        let defender = catalog
            .lookup_process("msmpeng", "MsMpEng.exe")
            .expect("Defender process");
        assert_eq!(defender.name, "msmpeng");
        assert_eq!(defender.confidence, "probable");
        assert_eq!(defender.source_id, "SRC-PROJECT");

        let safari = catalog
            .lookup_service_identifier("bundle_id", "com.apple.Safari")
            .expect("Safari bundle");
        assert_eq!(safari.name, "safari");
        assert_eq!(safari.confidence, "exact");
        assert_eq!(safari.source_id, "SRC-PROJECT");

        let chrony = catalog
            .lookup_service_identifier("systemd_unit", "chrony.service")
            .expect("chrony unit");
        assert_eq!(chrony.name, "chronyd");
        assert_eq!(chrony.confidence, "exact");
        assert_eq!(chrony.source_id, "SRC-PROJECT");

        let ubuntu = catalog
            .lookup_domain("archive.ubuntu.com")
            .expect("Ubuntu archive");
        assert_eq!(ubuntu.name, "ubuntu-package-updates");
        assert_eq!(ubuntu.confidence, "exact");
        assert_eq!(ubuntu.source_id, "SRC-PROJECT");
    }

    #[test]
    fn specific_project_domain_rows_win_over_parent_domains() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }

        for host in ["ocsp.apple.com", "test.ocsp.apple.com"] {
            let found = catalog
                .lookup_domain(host)
                .expect("Apple certificate check");
            assert_eq!(found.name, "apple-certificate-checks");
            assert_eq!(found.source_id, "SRC-PROJECT");
        }
        for host in ["archive.ubuntu.com", "mirror.archive.ubuntu.com"] {
            let found = catalog.lookup_domain(host).expect("Ubuntu archive");
            assert_eq!(found.name, "ubuntu-package-updates");
            assert_eq!(found.source_id, "SRC-PROJECT");
        }
    }

    #[test]
    fn catalog_service_entries_expand_domain_identifier_types() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        let entries = catalog.service_entries_with_domains();
        let netflix = entries
            .iter()
            .find(|entry| entry.name == "netflix")
            .expect("Netflix service entry");
        assert!(
            netflix
                .domains
                .iter()
                .any(|(domain, suffix)| { domain == "netflix.com" && *suffix })
        );
        assert!(entries.iter().all(|entry| !entry.domains.is_empty()));
    }

    #[test]
    fn missing_catalog_degrades_to_no_matches() {
        let catalog = Catalog {
            conn: None,
            ccbysa_conn: None,
            status: "catalog not installed".into(),
        };
        assert!(catalog.lookup_process("msmpeng", "MsMpEng.exe").is_none());
        assert!(catalog.lookup_domain("archive.ubuntu.com").is_none());
        assert!(catalog.lookup_port(443, "tcp").is_none());
    }

    #[test]
    fn single_item_lookup_performance() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        let mut timings = Vec::new();
        for index in 0..120 {
            let start = std::time::Instant::now();
            if index % 2 == 0 {
                assert!(catalog.lookup_domain("www.netflix.com").is_some());
            } else {
                assert!(catalog.lookup_port(443, "tcp").is_some());
            }
            timings.push(start.elapsed());
        }
        timings.sort();
        let p95 = timings[(timings.len() as f64 * 0.95) as usize - 1];
        assert!(
            p95 < std::time::Duration::from_millis(5),
            "catalog p95 lookup was {p95:?}"
        );
    }

    #[test]
    fn checksum_corruption_is_detected() {
        let path = std::env::temp_dir().join(format!(
            "spacenetmon-catalog-test-{}.sqlite",
            std::process::id()
        ));
        let conn = Connection::open(&path).expect("create test catalog");
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (id INTEGER PRIMARY KEY, kind TEXT, platform TEXT, name TEXT, display_name TEXT, summary TEXT, description TEXT, publisher TEXT, category TEXT, homepage_url TEXT, os_versions TEXT, default_startup TEXT, recommendation TEXT, source_id TEXT, source_url TEXT, source_version TEXT, licence TEXT, attribution TEXT);
             CREATE TABLE identifier (entry_id INTEGER, id_type TEXT, value TEXT, protocol TEXT, platform TEXT);
             CREATE TABLE related (entry_id INTEGER, related_entry_id INTEGER, relation TEXT);
             INSERT INTO entry VALUES (1,'process','any','test','Test','summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test');"
        ).expect("schema");
        let checksum = catalog_content_checksum(&conn).expect("checksum");
        conn.execute("INSERT INTO meta VALUES ('sha256', ?1)", [checksum])
            .unwrap();
        conn.execute("INSERT INTO meta VALUES ('schema_version', '1')", [])
            .unwrap();
        assert!(validate_catalog_file(&path).is_ok());
        conn.execute("UPDATE entry SET summary='corrupted' WHERE id=1", [])
            .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }
}
