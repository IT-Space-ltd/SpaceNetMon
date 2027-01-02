use super::*;

#[test]
fn catalog_build_date_parser_accepts_date_and_rfc3339_shapes() {
    assert_eq!(
        parse_catalog_date_or_timestamp_ms("2026-12-25"),
        Some(
            time::Date::from_calendar_date(2026, time::Month::December, 25)
                .expect("valid date")
                .midnight()
                .assume_utc()
                .unix_timestamp()
                * 1000
        )
    );
    assert_eq!(
        parse_catalog_date_or_timestamp_ms("2026-12-25T01:02:03.123456789Z"),
        Some(
            time::Date::from_calendar_date(2026, time::Month::December, 25)
                .expect("valid date")
                .with_hms(1, 2, 3)
                .expect("valid time")
                .assume_utc()
                .unix_timestamp()
                * 1000
        )
    );
    assert_eq!(
        parse_catalog_date_or_timestamp_ms("2026-12-25T03:02:03+02:00"),
        parse_catalog_date_or_timestamp_ms("2026-12-25T01:02:03Z")
    );
    assert_eq!(
        parse_catalog_date_or_timestamp_ms("2026-12-25T03:32:03+02:30"),
        parse_catalog_date_or_timestamp_ms("2026-12-25T01:02:03Z")
    );
    for invalid in [
        "",
        "25/12/2026",
        "2026-12-25T01:02:03",
        "2026-02-31",
        "2026-12-25T01:02:03+24:00",
        "2026-12-25T01:02:03+02:60",
    ] {
        assert_eq!(parse_catalog_date_or_timestamp_ms(invalid), None);
    }
}

#[test]
fn loading_catalog_is_explicitly_unavailable_until_validation_finishes() {
    let catalog = Catalog::loading();
    assert!(!catalog.is_available());
    assert_eq!(
        catalog.status,
        "validating offline catalog in the background"
    );
}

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
        .lookup_bundle_id_name_only("com.apple.Safari")
        .expect("Safari bundle");
    assert_eq!(safari.name, "safari");
    assert_eq!(safari.confidence, "probable");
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

#[derive(Debug)]
struct CoverageNameRow {
    line_number: usize,
    platform: String,
    app_name: String,
    exe_or_bundle_id: String,
    expected_display_name: String,
}

fn parse_coverage_names(text: &str) -> Result<Vec<CoverageNameRow>, String> {
    let header = text.lines().next().unwrap_or_default();
    if header != "platform\tapp_name\texe_name_or_bundle_id\texpected_display_name" {
        return Err("coverage-names.tsv has an unexpected header".into());
    }
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (line_index, line) in text.lines().enumerate().skip(1) {
        let line_number = line_index + 1;
        if line.trim().is_empty() {
            continue;
        }
        if line.contains('\r') {
            return Err(format!(
                "coverage-names.tsv line {line_number}: use LF line endings"
            ));
        }
        let columns = line.split('\t').collect::<Vec<_>>();
        if columns.len() != 4 {
            return Err(format!(
                "coverage-names.tsv line {line_number}: expected 4 columns, found {}",
                columns.len()
            ));
        }
        if columns.iter().any(|column| column.trim().is_empty()) {
            return Err(format!(
                "coverage-names.tsv line {line_number}: empty coverage column"
            ));
        }
        let platform = columns[0].trim().to_lowercase();
        if !matches!(platform.as_str(), "any" | "linux" | "windows" | "macos") {
            return Err(format!(
                "coverage-names.tsv line {line_number}: unsupported platform {platform}"
            ));
        }
        let row = CoverageNameRow {
            line_number,
            platform,
            app_name: columns[1].trim().to_string(),
            exe_or_bundle_id: columns[2].trim().to_string(),
            expected_display_name: columns[3].trim().to_string(),
        };
        if !seen.insert((
            row.platform.clone(),
            row.app_name.clone(),
            row.exe_or_bundle_id.clone(),
        )) {
            return Err(format!(
                "coverage-names.tsv line {line_number}: duplicate coverage row"
            ));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn coverage_platform_matches(row_platform: &str, identifier_platform: &str) -> bool {
    let identifier_platform = identifier_platform.trim().to_lowercase();
    identifier_platform.is_empty()
        || identifier_platform == "any"
        || row_platform == "any"
        || identifier_platform == row_platform
}

const COVERAGE_NO_PROTECTED_PATH_MATCH: &str = "<no protected-path match>";

fn coverage_identifier_rows(conn: &Connection, value: &str) -> Vec<(String, String, String)> {
    let normalized_name = value.trim().trim_end_matches('.').to_lowercase();
    let normalized_path = snm_core::catalog_path::normalize_runtime_exe_path(value);
    let mut stmt = conn
            .prepare(
                "SELECT e.name,i.id_type,COALESCE(i.platform,'') FROM identifier i
                 JOIN entry_compat e ON e.id=i.entry_id
                 WHERE (i.value=?1 AND i.id_type IN ('exe_name','bundle_id','systemd_unit','win_service'))
                    OR (i.value=?2 AND i.id_type='exe_path')
                    OR (i.value=?3 AND i.id_type='launchd_label')",
            )
            .expect("coverage identifier query");
    stmt.query_map(
        rusqlite::params![normalized_name, normalized_path, value.trim()],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )
    .expect("coverage identifier rows")
    .collect::<Result<Vec<_>, _>>()
    .expect("coverage identifier row values")
}

#[test]
fn coverage_names_resolve_through_production_catalog_lookup() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let coverage_path = workspace_root
        .join("catalog-sources")
        .join("coverage-names.tsv");
    let text = std::fs::read_to_string(&coverage_path).expect("coverage-names.tsv must exist");
    let rows = parse_coverage_names(&text).expect("coverage-names.tsv must be valid");
    assert!(
        rows.len() >= 40,
        "CB05 requires at least 40 coverage rows, found {}",
        rows.len()
    );

    let catalog_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("catalog.sqlite");
    let conn = open_valid_catalog(&catalog_path)
        .expect("bundled checksummed catalog must open for coverage test");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    let conn = catalog.conn.as_ref().expect("coverage catalog connection");
    for row in rows {
        if row.expected_display_name == COVERAGE_NO_PROTECTED_PATH_MATCH {
            assert!(
                catalog
                    .lookup_exe_path_for_platform(&row.exe_or_bundle_id, &row.platform)
                    .is_none(),
                "coverage line {}: {} must not match a protected executable path",
                row.line_number,
                row.exe_or_bundle_id
            );
            continue;
        }
        let identifier_rows = coverage_identifier_rows(conn, &row.exe_or_bundle_id);
        assert!(
            !identifier_rows.is_empty(),
            "coverage line {}: {} is not an existing process, bundle, service, launchd, or path identifier",
            row.line_number,
            row.exe_or_bundle_id
        );
        let owned_identifier_rows: Vec<_> = identifier_rows
            .iter()
            .filter(|identifier| {
                identifier.0.eq_ignore_ascii_case(&row.app_name)
                    && coverage_platform_matches(&row.platform, &identifier.2)
            })
            .collect();
        assert!(
            !owned_identifier_rows.is_empty(),
            "coverage line {}: identifier {} is not owned by app entry {} for platform {}",
            row.line_number,
            row.exe_or_bundle_id,
            row.app_name,
            row.platform
        );

        let is_path_row = owned_identifier_rows
            .iter()
            .any(|identifier| identifier.1 == "exe_path");
        let service_row_type = owned_identifier_rows.iter().find_map(|identifier| {
            matches!(
                identifier.1.as_str(),
                "launchd_label" | "systemd_unit" | "win_service"
            )
            .then_some(identifier.1.as_str())
        });
        let is_bundle_row = owned_identifier_rows
            .iter()
            .any(|identifier| identifier.1 == "bundle_id");
        let found = if is_path_row {
            catalog.lookup_exe_path_for_platform(&row.exe_or_bundle_id, &row.platform)
        } else if is_bundle_row {
            catalog.lookup_process_with_bundle_id(&row.app_name, "", Some(&row.exe_or_bundle_id))
        } else if let Some(service_id_type) = service_row_type {
            catalog.lookup_service_identifier(service_id_type, &row.exe_or_bundle_id)
        } else {
            catalog.lookup_process(&row.app_name, &row.exe_or_bundle_id)
        };
        let found = found.unwrap_or_else(|| {
            panic!(
                "coverage line {}: {} did not resolve through catalog lookup",
                row.line_number, row.exe_or_bundle_id
            )
        });
        if is_path_row {
            assert_eq!(
                found.confidence, "protected_path",
                "coverage line {}: executable-path match must use protected-path confidence",
                row.line_number
            );
        } else if is_bundle_row {
            assert_eq!(
                found.confidence, "probable",
                "coverage line {}: bundle-id match must remain name-only confidence",
                row.line_number
            );
        }
        assert_eq!(
            found.display_name, row.expected_display_name,
            "coverage line {}: wrong display name for {}",
            row.line_number, row.exe_or_bundle_id
        );
    }
    assert!(
        catalog
            .lookup_exe_path_for_platform(r"C:\Users\coverage-user\svchost.exe", "windows")
            .is_none(),
        "a user-writable svchost.exe copy must not match the protected System32 catalog path"
    );
}

#[test]
fn coverage_names_parser_rejects_malformed_rows() {
    let valid_header = "platform\tapp_name\texe_name_or_bundle_id\texpected_display_name\n";
    let error = parse_coverage_names(&format!("{valid_header}linux\tapp\texe\n")).unwrap_err();
    assert!(error.contains("expected 4 columns"), "{error}");
    let error =
        parse_coverage_names(&format!("{valid_header}plan9\tapp\texe\tExpected\n")).unwrap_err();
    assert!(error.contains("unsupported platform"), "{error}");
    let duplicate = format!("{valid_header}linux\tapp\texe\tExpected\nlinux\tapp\texe\tExpected\n");
    let error = parse_coverage_names(&duplicate).unwrap_err();
    assert!(error.contains("duplicate coverage row"), "{error}");
}

#[test]
fn process_aliases_are_platform_scoped_and_carry_catalog_icons() {
    let catalog = Catalog::load();
    if catalog.status != "ready" {
        return;
    }

    let firefox = catalog.lookup_process("firefox-esr", "/usr/bin/firefox-esr");
    #[cfg(target_os = "linux")]
    {
        let firefox = firefox.expect("firefox-esr alias on Linux");
        assert_eq!(firefox.name, "firefox");
        assert_eq!(firefox.confidence, "probable");
        assert_eq!(firefox.icon, "brand/firefoxbrowser");
    }
    #[cfg(not(target_os = "linux"))]
    assert!(firefox.is_none());

    let obs32 = catalog.lookup_process("obs32", "obs32");
    if cfg!(target_os = "windows") {
        assert_eq!(obs32.expect("obs32 alias on Windows").name, "obs-studio");
    } else {
        assert!(obs32.is_none(), "Windows-only obs32 alias must not match");
    }

    let insiders = catalog
        .lookup_process("code-insiders", "code-insiders")
        .expect("platform-independent code-insiders alias");
    assert_eq!(insiders.name, "code");

    let vscodium = catalog
        .lookup_process("codium", "/usr/bin/codium")
        .expect("VSCodium process identifier");
    assert_eq!(vscodium.name, "vscodium");
    assert_eq!(vscodium.icon, "brand/vscodium");
}

#[test]
fn bundled_catalog_exposes_core_entry_brand_icons() {
    let catalog = Catalog::load();
    if catalog.status != "ready" {
        return;
    }
    let chrome = catalog
        .lookup_process("chrome", "/opt/google/chrome/chrome")
        .expect("Chrome process");
    assert_eq!(chrome.icon, "brand/googlechrome");
    let netflix = catalog
        .service_entry("netflix")
        .expect("Netflix service entry");
    assert_eq!(netflix.icon, "brand/netflix");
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
    for index in 0_usize..120 {
        let start = std::time::Instant::now();
        if index.is_multiple_of(2) {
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
#[ignore = "performance benchmark evidence; run serially in the final gate"]
fn process_lookup_cache_misses_measure_below_one_millisecond() {
    // Open the exact bundled artifacts rather than Catalog::load so a
    // user-imported replacement catalog cannot change the benchmark input.
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let catalog = Catalog {
        conn: Some(
            open_valid_catalog(&assets.join("catalog.sqlite"))
                .expect("bundled checksummed catalog must open for budget test"),
        ),
        ccbysa_conn: Some(
            open_valid_catalog(&assets.join("catalog-ccbysa.sqlite"))
                .expect("bundled CC BY-SA catalog must open for budget test"),
        ),
        status: "ready".into(),
    };

    // Each measured sample is the production catalog-only body used after
    // the UI process LRU misses: protected-path/platform gate,
    // service-identifier, three distinct exact-name candidates, aliases,
    // incompatible-alias, and version-fallback lookups for a previously
    // unseen Linux-shaped identity. One untimed identical lookup warms
    // catalog pages and the fixed prepared statements; SQLite does not cache
    // negative query results, and the timed call still bypasses the UI LRU.
    let mut timings = Vec::new();
    for index in 0..160 {
        let prefix = char::from(b'a' + (index % 26) as u8);
        let name = format!("{prefix}zzuncatalogued{index}");
        let exe = format!("/opt/{name}/bin/{name}-worker.bin");
        let identity = crate::identify::ItemIdentity {
            pid: 1,
            app_name: name.clone(),
            exe_path: exe.clone(),
            exe_name: name.clone(),
            service_identifiers: vec![("systemd_unit".to_string(), format!("{name}.service"))],
            enriched: true,
            ..Default::default()
        };
        assert!(lookup_process_catalog_only(&catalog, &identity, &name, &exe).is_none());
        let start = std::time::Instant::now();
        assert!(lookup_process_catalog_only(&catalog, &identity, &name, &exe).is_none());
        timings.push(start.elapsed());
    }
    timings.sort();
    let p50 = timings[timings.len() / 2];
    let p95_index = (timings.len() * 95).div_ceil(100) - 1;
    let p95 = timings[p95_index];
    let maximum = timings[timings.len() - 1];
    let over_budget = timings
        .iter()
        .filter(|timing| **timing >= std::time::Duration::from_millis(1))
        .count();
    println!(
        "CB06 catalog process lookup cache-miss evidence (catalog pages and fixed prepared statements pre-warmed): {} samples, p50 {:?}, p95 {:?}, max {:?}, over_1ms={}",
        timings.len(),
        p50,
        p95,
        maximum,
        over_budget
    );
    assert!(
        p95 < std::time::Duration::from_millis(1),
        "process lookup cache-miss p95 was {p95:?}"
    );
}

type LookupTestIdentifier = (usize, String, String, String);

fn lookup_test_path(label: &str) -> PathBuf {
    schema_test_path(&format!("lookup-{label}"))
}

fn write_lookup_test_catalog(
    path: &Path,
    entries: &[(&str, &str)],
    identifiers: &[LookupTestIdentifier],
) {
    let _ = std::fs::remove_file(path);
    let conn = Connection::open(path).expect("create lookup test catalog");
    conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (id INTEGER PRIMARY KEY, kind TEXT, platform TEXT, name TEXT, display_name TEXT, summary TEXT, description TEXT, publisher TEXT, category TEXT, homepage_url TEXT, os_versions TEXT, default_startup TEXT, recommendation TEXT, source_id TEXT, source_url TEXT, source_version TEXT, licence TEXT, attribution TEXT, icon TEXT NOT NULL DEFAULT '');
             CREATE TABLE identifier (entry_id INTEGER, id_type TEXT, value TEXT, protocol TEXT, platform TEXT);
             CREATE TABLE related (entry_id INTEGER, related_entry_id INTEGER, relation TEXT);",
        )
        .expect("lookup test schema");
    for (index, (name, display_name)) in entries.iter().enumerate() {
        conn.execute(
                "INSERT INTO entry VALUES (?1,'process','any',?2,?3,'summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test','')",
                rusqlite::params![index as i64 + 1, name, display_name],
            )
            .expect("lookup test entry");
    }
    for (entry_index, id_type, value, platform) in identifiers {
        let normalized = if matches!(id_type.as_str(), "exe_name" | "bundle_id" | "process_alias") {
            value.to_lowercase()
        } else if id_type.as_str() == "exe_path" {
            snm_core::catalog_path::normalize_catalog_exe_path(platform, value)
        } else {
            value.clone()
        };
        conn.execute(
            "INSERT INTO identifier VALUES (?1,?2,?3,'',?4)",
            rusqlite::params![*entry_index as i64, id_type, normalized, platform],
        )
        .expect("lookup test identifier");
    }
    let checksum = catalog_content_checksum(&conn).expect("lookup test checksum");
    conn.execute("INSERT INTO meta VALUES ('sha256', ?1)", [checksum])
        .unwrap();
    conn.execute("INSERT INTO meta VALUES ('schema_version', '2')", [])
        .unwrap();
}

fn open_lookup_test_catalog(path: &Path) -> Catalog {
    Catalog {
        conn: Some(open_valid_catalog(path).expect("lookup test catalog must open")),
        ccbysa_conn: None,
        status: "ready".into(),
    }
}

fn write_linked_service_test_catalog(path: &Path) {
    write_lookup_test_catalog(
        path,
        &[
            ("test-process", "Test process"),
            ("test-service", "Test service"),
            ("other-process", "Other process"),
            ("service-source", "Service source"),
        ],
        &[
            (
                2,
                "domain_suffix".to_string(),
                "example.com".to_string(),
                "any".to_string(),
            ),
            (
                2,
                "domain_suffix".to_string(),
                "cdn.example.net".to_string(),
                "any".to_string(),
            ),
            (
                2,
                "domain".to_string(),
                "exact.example.com".to_string(),
                "any".to_string(),
            ),
            (
                3,
                "domain_suffix".to_string(),
                "invalid.example".to_string(),
                "any".to_string(),
            ),
        ],
    );
    {
        let conn = Connection::open(path).expect("open linked-service fixture");
        conn.execute("UPDATE entry SET kind='cloud_app' WHERE id IN (2,4)", [])
            .expect("mark linked-service cloud app entries");
        conn.execute("INSERT INTO related VALUES (1,2,'uses_domains')", [])
            .expect("insert valid linked-service relation");
        conn.execute("INSERT INTO related VALUES (1,3,'uses_domains')", [])
            .expect("insert invalid process-target relation");
        conn.execute("INSERT INTO related VALUES (4,2,'uses_domains')", [])
            .expect("insert invalid cloud-source relation");
        conn.execute("INSERT INTO related VALUES (1,2,'hosted_by')", [])
            .expect("insert unrelated relation");
        let checksum = catalog_content_checksum(&conn).expect("linked-service checksum");
        conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
            .expect("update linked-service checksum");
    }
}

#[test]
fn linked_service_domains_returns_valid_cloud_target_suffixes() {
    let path = lookup_test_path("linked-service-domains");
    write_linked_service_test_catalog(&path);
    let catalog = open_lookup_test_catalog(&path);
    assert_eq!(
        catalog.linked_service_domains("test-process"),
        vec!["cdn.example.net".to_string(), "example.com".to_string()]
    );
}

#[test]
fn linked_service_domains_is_empty_without_valid_link() {
    let path = lookup_test_path("linked-service-domains-empty");
    write_linked_service_test_catalog(&path);
    let catalog = open_lookup_test_catalog(&path);
    assert!(catalog.linked_service_domains("missing").is_empty());
    assert!(catalog.linked_service_domains("other-process").is_empty());
    assert!(catalog.linked_service_domains("service-source").is_empty());
}

fn write_bundle_plist(bundle_root: &Path, identifier: &str) {
    let contents = bundle_root.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).expect("bundle test directory");
    std::fs::write(
        contents.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key>
<string>{identifier}</string>
</dict></plist>"#
        ),
    )
    .expect("bundle test plist");
}

#[test]
fn process_lookup_protected_path_beats_bundle_and_exe_name() {
    let path = lookup_test_path("protected-order");
    let exe_text = "/System/Library/CoreServices/Ordered";
    let identifiers = vec![
        (
            1,
            "exe_path".to_string(),
            exe_text.to_string(),
            "macos".to_string(),
        ),
        (
            2,
            "bundle_id".to_string(),
            "com.example.ordered".to_string(),
            "macos".to_string(),
        ),
        (
            3,
            "exe_name".to_string(),
            "ordered".to_string(),
            "any".to_string(),
        ),
    ];
    write_lookup_test_catalog(
        &path,
        &[
            ("path-entry", "Protected path entry"),
            ("bundle-entry", "Bundle entry"),
            ("name-entry", "Name entry"),
        ],
        &identifiers,
    );
    let catalog = open_lookup_test_catalog(&path);
    let found = catalog
        .lookup_process_with_bundle_id_for_platform(
            "Ordered",
            exe_text,
            Some("com.example.ordered"),
            "macos",
        )
        .expect("protected path match");
    assert_eq!(found.name, "path-entry");
    assert_eq!(found.confidence, "protected_path");
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn linux_protected_path_lookup_is_limited_to_system_locations() {
    let path = lookup_test_path("linux-protected-path");
    write_lookup_test_catalog(
        &path,
        &[("linux-entry", "Linux entry")],
        &[(
            1,
            "exe_path".to_string(),
            "/usr/lib/systemd/systemd-resolved".to_string(),
            "linux".to_string(),
        )],
    );
    let catalog = open_lookup_test_catalog(&path);
    let found = catalog
        .lookup_process_with_bundle_id_for_platform(
            "systemd-resolved",
            "/usr/lib/systemd/systemd-resolved",
            None,
            "linux",
        )
        .expect("linux protected path match");
    assert_eq!(found.name, "linux-entry");
    assert_eq!(found.confidence, "protected_path");
    assert!(
        catalog
            .lookup_exe_path_for_platform("/tmp/systemd-resolved", "linux")
            .is_none()
    );
    assert!(
        catalog
            .lookup_exe_path_for_platform("/usr/local/bin/systemd-resolved", "linux")
            .is_none()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn strict_exe_file_name_match_excludes_alias_bundle_wrong_entry_and_platform() {
    let path = lookup_test_path("strict-exe-name-evidence");
    write_lookup_test_catalog(
        &path,
        &[
            ("name-entry", "Name entry"),
            ("bundle-entry", "Bundle entry"),
            ("alias-entry", "Alias entry"),
        ],
        &[
            (
                1,
                "exe_name".to_string(),
                "ordered".to_string(),
                "linux".to_string(),
            ),
            (
                2,
                "bundle_id".to_string(),
                "com.example.ordered".to_string(),
                "linux".to_string(),
            ),
            (
                3,
                "process_alias".to_string(),
                "ordered".to_string(),
                "linux".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&path);
    assert!(catalog.exe_file_name_matches_entry_for_platform(
        "name-entry",
        "/tmp/portable/ordered",
        "linux"
    ));
    assert!(catalog.exe_file_name_matches_entry_for_platform(
        "name-entry",
        "/tmp/portable/ordered.exe",
        "linux"
    ));
    assert!(!catalog.exe_file_name_matches_entry_for_platform(
        "bundle-entry",
        "/tmp/portable/ordered",
        "linux"
    ));
    assert!(!catalog.exe_file_name_matches_entry_for_platform(
        "alias-entry",
        "/tmp/portable/ordered",
        "linux"
    ));
    assert!(!catalog.exe_file_name_matches_entry_for_platform(
        "name-entry",
        "/tmp/portable/ordered",
        "windows"
    ));
    assert!(!catalog.exe_file_name_matches_entry_for_platform(
        "other-entry",
        "/tmp/portable/ordered",
        "linux"
    ));
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn windows_user_copy_does_not_match_protected_system32_path() {
    let path = lookup_test_path("windows-protected-path-negative");
    write_lookup_test_catalog(
        &path,
        &[("svchost-entry", "Windows service host")],
        &[(
            1,
            "exe_path".to_string(),
            r"C:\Windows\System32\svchost.exe".to_string(),
            "windows".to_string(),
        )],
    );
    let catalog = open_lookup_test_catalog(&path);
    assert!(
        catalog
            .lookup_exe_path_for_platform(r"C:\Windows\System32\Svchost.EXE", "windows")
            .is_some()
    );
    assert!(
        catalog
            .lookup_exe_path_for_platform(r"C:\Users\alice\svchost.exe", "windows")
            .is_none()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn protected_path_lookup_requires_runtime_platform_and_location() {
    let path = lookup_test_path("protected-platform-location");
    write_lookup_test_catalog(
        &path,
        &[
            ("configd", "configd"),
            ("unprotected", "Unprotected fixture"),
        ],
        &[
            (
                1,
                "exe_path".to_string(),
                "/usr/libexec/configd".to_string(),
                "macos".to_string(),
            ),
            (
                2,
                "exe_path".to_string(),
                "/tmp/configd".to_string(),
                "macos".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&path);
    assert!(
        catalog
            .lookup_exe_path_for_platform("/usr/libexec/configd", "macos")
            .is_some()
    );
    assert!(
        catalog
            .lookup_exe_path_for_platform("/usr/libexec/configd", "linux")
            .is_none()
    );
    assert!(
        catalog
            .lookup_exe_path_for_platform("/tmp/configd", "macos")
            .is_none()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn protected_path_platform_helper_is_explicit_for_the_host() {
    #[cfg(target_os = "linux")]
    assert_eq!(current_protected_path_platform(), Some("linux"));
    #[cfg(target_os = "macos")]
    assert_eq!(current_protected_path_platform(), Some("macos"));
    #[cfg(target_os = "windows")]
    assert_eq!(current_protected_path_platform(), Some("windows"));
    #[cfg(all(
        not(target_os = "linux"),
        not(target_os = "macos"),
        not(target_os = "windows")
    ))]
    assert_eq!(current_protected_path_platform(), None);
}

#[test]
fn systemd_unit_lookup_preserves_case() {
    let path = lookup_test_path("systemd-case");
    write_lookup_test_catalog(
        &path,
        &[("networkmanager", "NetworkManager")],
        &[(
            1,
            "systemd_unit".to_string(),
            "NetworkManager.service".to_string(),
            "linux".to_string(),
        )],
    );
    let catalog = open_lookup_test_catalog(&path);
    assert!(
        catalog
            .lookup_service_identifier("systemd_unit", "NetworkManager.service")
            .is_some()
    );
    assert!(
        catalog
            .lookup_service_identifier("systemd_unit", "networkmanager.service")
            .is_none()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn launchd_label_lookup_preserves_case() {
    let path = lookup_test_path("launchd-case");
    write_lookup_test_catalog(
        &path,
        &[("reportcrash", "ReportCrash")],
        &[(
            1,
            "launchd_label".to_string(),
            "com.apple.ReportCrash.Root".to_string(),
            "macos".to_string(),
        )],
    );
    let catalog = open_lookup_test_catalog(&path);
    assert!(
        catalog
            .lookup_service_identifier("launchd_label", "com.apple.ReportCrash.Root")
            .is_some()
    );
    assert!(
        catalog
            .lookup_service_identifier("launchd_label", "com.apple.reportcrash.root")
            .is_none()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn nested_helper_bundle_resolves_outermost_bundle_with_name_only_confidence() {
    let path = lookup_test_path("outermost-helper");
    let root = std::env::temp_dir().join(format!(
        "spacenetmon-catalog-helper-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let outer = root.join("Example.app");
    write_bundle_plist(&outer, "com.example.outer");
    let inner = outer.join("Contents/Frameworks/Example Helper.app");
    write_bundle_plist(&inner, "com.example.helper");
    let exe = inner.join("Contents/MacOS/Example Helper");
    let exe_text = exe.to_string_lossy().into_owned();
    let identifiers = vec![
        (
            1,
            "bundle_id".to_string(),
            "com.example.outer".to_string(),
            "macos".to_string(),
        ),
        (
            2,
            "bundle_id".to_string(),
            "com.example.helper".to_string(),
            "macos".to_string(),
        ),
        (
            3,
            "exe_name".to_string(),
            "example helper".to_string(),
            "macos".to_string(),
        ),
    ];
    write_lookup_test_catalog(
        &path,
        &[
            ("outer-app", "Outer app"),
            ("inner-helper", "Inner helper"),
            ("helper-name", "Helper executable"),
        ],
        &identifiers,
    );
    let catalog = open_lookup_test_catalog(&path);
    let found = catalog
        .lookup_process("Example Helper", &exe_text)
        .expect("outer bundle match");
    assert_eq!(found.name, "outer-app");
    assert_eq!(found.confidence, "probable");
    drop(catalog);
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn process_lookup_orders_exe_name_alias_then_single_version_fallback() {
    let exact_path = lookup_test_path("exact-before-alias");
    write_lookup_test_catalog(
        &exact_path,
        &[
            ("exact-name", "Exact executable"),
            ("alias-target", "Alias target"),
            ("version-target", "Version target"),
        ],
        &[
            (
                1,
                "exe_name".to_string(),
                "node-v20".to_string(),
                "any".to_string(),
            ),
            (
                2,
                "process_alias".to_string(),
                "node-v20".to_string(),
                "any".to_string(),
            ),
            (
                3,
                "exe_name".to_string(),
                "node".to_string(),
                "any".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&exact_path);
    let found = catalog
        .lookup_process_with_bundle_id("node-v20", "node-v20", None)
        .expect("exact executable name match");
    assert_eq!(found.name, "exact-name");
    drop(catalog);
    let _ = std::fs::remove_file(exact_path);

    let alias_path = lookup_test_path("alias-before-version");
    write_lookup_test_catalog(
        &alias_path,
        &[
            ("alias-target", "Alias target"),
            ("version-target", "Version target"),
        ],
        &[
            (
                1,
                "process_alias".to_string(),
                "node-v20".to_string(),
                "any".to_string(),
            ),
            (
                2,
                "exe_name".to_string(),
                "node".to_string(),
                "any".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&alias_path);
    let found = catalog
        .lookup_process_with_bundle_id("node-v20", "node-v20", None)
        .expect("process alias match");
    assert_eq!(found.name, "alias-target");
    assert_eq!(found.confidence, "probable");
    drop(catalog);
    let _ = std::fs::remove_file(alias_path);

    let version_path = lookup_test_path("version-fallback");
    write_lookup_test_catalog(
        &version_path,
        &[("version-target", "Version target")],
        &[(
            1,
            "exe_name".to_string(),
            "node".to_string(),
            "any".to_string(),
        )],
    );
    let catalog = open_lookup_test_catalog(&version_path);
    let found = catalog
        .lookup_process_with_bundle_id("node-v20", "node-v20", None)
        .expect("version-stripped match");
    assert_eq!(found.name, "version-target");
    assert_eq!(found.confidence, "probable");
    drop(catalog);
    let _ = std::fs::remove_file(version_path);
}

#[test]
fn incompatible_platform_alias_blocks_numeric_suffix_fallback() {
    let incompatible_platform = if cfg!(target_os = "windows") {
        "linux"
    } else {
        "windows"
    };
    let path = lookup_test_path("incompatible-alias-version-fallback");
    write_lookup_test_catalog(
        &path,
        &[
            ("alias-target", "Alias target"),
            ("version-target", "Version target"),
        ],
        &[
            (
                1,
                "process_alias".to_string(),
                "obs32".to_string(),
                incompatible_platform.to_string(),
            ),
            (
                2,
                "exe_name".to_string(),
                "obs".to_string(),
                "any".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&path);
    assert!(
        catalog
            .lookup_process_with_bundle_id("obs32", "obs32", None)
            .is_none(),
        "an alias curated only for another platform must not become a generic version fallback"
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn version_suffix_grammar_and_length_bound_are_exact() {
    assert_eq!(
        strip_trailing_version_suffix("node-v20").as_deref(),
        Some("node")
    );
    assert_eq!(
        strip_trailing_version_suffix("tool_v2").as_deref(),
        Some("tool")
    );
    assert_eq!(
        strip_trailing_version_suffix("tool-1.2").as_deref(),
        Some("tool")
    );
    assert_eq!(
        strip_trailing_version_suffix("python3.12").as_deref(),
        Some("python")
    );
    assert_eq!(strip_trailing_version_suffix("ab12"), None);
    assert_eq!(strip_trailing_version_suffix("tool-beta"), None);
}

#[test]
fn python_dotted_executable_keeps_python3_stem_before_version_fallback() {
    let path = lookup_test_path("python-version-order");
    write_lookup_test_catalog(
        &path,
        &[("python3-entry", "Python 3"), ("python-entry", "Python")],
        &[
            (
                1,
                "exe_name".to_string(),
                "python3".to_string(),
                "any".to_string(),
            ),
            (
                2,
                "exe_name".to_string(),
                "python".to_string(),
                "any".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&path);
    let found = catalog
        .lookup_process_with_bundle_id("python3.12", "/usr/bin/python3.12", None)
        .expect("python3 executable stem match");
    assert_eq!(found.name, "python3-entry");
    assert_eq!(found.confidence, "probable");
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn linux_flatpak_and_snap_package_names_are_alias_candidates() {
    assert_eq!(
        linux_package_alias_candidates(
            "/var/lib/flatpak/app/org.example.Packed/current/active/files/bin/helper"
        ),
        vec!["org.example.packed".to_string()]
    );
    assert_eq!(
        linux_package_alias_candidates("/snap/packed-snap/current/bin/helper"),
        vec!["packed-snap".to_string()]
    );
    assert_eq!(
        linux_package_alias_candidates("/app/org.example.Container/bin/helper"),
        vec!["org.example.container".to_string()]
    );
    assert!(linux_package_alias_candidates("/app/bin/helper").is_empty());

    let path = lookup_test_path("package-aliases");
    write_lookup_test_catalog(
        &path,
        &[
            ("flatpak-target", "Flatpak target"),
            ("snap-target", "Snap target"),
        ],
        &[
            (
                1,
                "process_alias".to_string(),
                "org.example.packed".to_string(),
                "linux".to_string(),
            ),
            (
                2,
                "process_alias".to_string(),
                "packed-snap".to_string(),
                "linux".to_string(),
            ),
        ],
    );
    let catalog = open_lookup_test_catalog(&path);
    let flatpak = catalog.lookup_process_with_bundle_id(
        "helper",
        "/var/lib/flatpak/app/org.example.packed/current/active/files/bin/helper",
        None,
    );
    let snap = catalog.lookup_process_with_bundle_id(
        "helper",
        "/snap/packed-snap/current/bin/helper",
        None,
    );
    if cfg!(target_os = "linux") {
        let flatpak = flatpak.expect("flatpak package alias");
        assert_eq!(flatpak.name, "flatpak-target");
        assert_eq!(flatpak.confidence, "probable");
        let snap = snap.expect("snap package alias");
        assert_eq!(snap.name, "snap-target");
        assert_eq!(snap.confidence, "probable");
    } else {
        assert!(flatpak.is_none());
        assert!(snap.is_none());
    }
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn process_name_platform_casing_candidates_preserve_windows_exe_extension() {
    let windows = process_name_values_for_platform(
        "defender",
        "C:\\Program Files\\Defender\\MsMpEng.EXE",
        true,
    );
    assert_eq!(windows.first().map(String::as_str), Some("msmpeng.exe"));
    assert!(windows.iter().any(|value| value == "msmpeng"));
    let linux = process_name_values_for_platform("python3.12", "/usr/bin/python3.12", false);
    assert_eq!(linux[0], "python3.12");
    assert_eq!(linux[1], "python3");
}

fn write_schema_test_catalog(path: &Path, schema: &str, include_icon: bool) {
    let _ = std::fs::remove_file(path);
    let conn = Connection::open(path).expect("create compatibility catalog");
    let icon_column = if include_icon {
        ", icon TEXT NOT NULL DEFAULT ''"
    } else {
        ""
    };
    conn.execute_batch(&format!(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (id INTEGER PRIMARY KEY, kind TEXT, platform TEXT, name TEXT, display_name TEXT, summary TEXT, description TEXT, publisher TEXT, category TEXT, homepage_url TEXT, os_versions TEXT, default_startup TEXT, recommendation TEXT, source_id TEXT, source_url TEXT, source_version TEXT, licence TEXT, attribution TEXT{icon_column});
             CREATE TABLE identifier (entry_id INTEGER, id_type TEXT, value TEXT, protocol TEXT, platform TEXT);
             CREATE TABLE related (entry_id INTEGER, related_entry_id INTEGER, relation TEXT);"
        ))
        .expect("compatibility schema");
    if include_icon {
        conn.execute(
                "INSERT INTO entry VALUES (1,'process','linux','test','Test','summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test','brand/example')",
                [],
            )
            .unwrap();
    } else {
        conn.execute(
                "INSERT INTO entry VALUES (1,'process','linux','test','Test','summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test')",
                [],
            )
            .unwrap();
    }
    conn.execute(
        "INSERT INTO identifier VALUES (1,'exe_name','test','','linux')",
        [],
    )
    .unwrap();
    let checksum = catalog_content_checksum(&conn).expect("compatibility checksum");
    conn.execute("INSERT INTO meta VALUES ('sha256', ?1)", [checksum])
        .unwrap();
    conn.execute("INSERT INTO meta VALUES ('schema_version', ?1)", [schema])
        .unwrap();
}

fn create_schema_three_test_tables(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE entry_expected_domains (
               entry_id INTEGER NOT NULL REFERENCES entry(id),
               domain_suffix TEXT NOT NULL,
               purpose TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL,
               UNIQUE(entry_id, domain_suffix)
             );
             CREATE TABLE entry_location_hints (
               entry_id INTEGER NOT NULL REFERENCES entry(id),
               os TEXT NOT NULL,
               install_folder TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL,
               UNIQUE(entry_id, os, install_folder)
             );
             CREATE TABLE entry_profile (
               entry_id INTEGER PRIMARY KEY REFERENCES entry(id),
               if_blocked TEXT NOT NULL DEFAULT '',
               if_blocked_source_type TEXT NOT NULL DEFAULT '',
               if_blocked_source_ref TEXT NOT NULL DEFAULT '',
               background_class TEXT NOT NULL DEFAULT '',
               background_class_source_type TEXT NOT NULL DEFAULT '',
               background_class_source_ref TEXT NOT NULL DEFAULT '',
               dual_use INTEGER NOT NULL DEFAULT 0,
               dual_use_source_type TEXT NOT NULL DEFAULT '',
               dual_use_source_ref TEXT NOT NULL DEFAULT ''
             );",
    )
    .expect("schema 3 additive test tables");
}

fn write_schema_three_test_catalog(path: &Path, include_facts: bool) {
    write_schema_test_catalog(path, "3", true);
    let conn = Connection::open(path).expect("open schema 3 compatibility catalog");
    create_schema_three_test_tables(&conn);
    if include_facts {
        conn.execute(
                "INSERT INTO entry_expected_domains VALUES (1,'example.com','sync','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
        conn.execute(
                "INSERT INTO entry_location_hints VALUES (1,'linux','/opt/example','real-install','install:linux-test-host')",
                [],
            )
            .unwrap();
        conn.execute(
                "INSERT INTO entry_profile VALUES (1,'Synchronization stops.','official-doc','https://example.com/effect','on-demand','real-install','install:linux-test-host',1,'official-doc','https://example.com/dual-use')",
                [],
            )
            .unwrap();
    }
    let checksum = catalog_content_checksum(&conn).expect("schema 3 checksum");
    conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
        .unwrap();
}

fn create_domain_purpose_test_table(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE domain_purpose_tags (
               domain_suffix TEXT NOT NULL,
               purpose TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL,
               UNIQUE(domain_suffix, purpose)
             );",
    )
    .expect("schema 4 domain-purpose test table");
}

fn write_schema_four_test_catalog(path: &Path, include_tags: bool) {
    write_schema_test_catalog(path, "4", true);
    let conn = Connection::open(path).expect("open schema 4 compatibility catalog");
    create_schema_three_test_tables(&conn);
    create_domain_purpose_test_table(&conn);
    if include_tags {
        conn.execute(
                "INSERT INTO domain_purpose_tags VALUES ('example.com','cloud-api','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
        conn.execute(
                "INSERT INTO domain_purpose_tags VALUES ('example.com','cdn','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
        conn.execute(
                "INSERT INTO domain_purpose_tags VALUES ('update.example.com','update','official-doc','https://example.com/update-docs')",
                [],
            )
            .unwrap();
    }
    let checksum = catalog_content_checksum(&conn).expect("schema 4 checksum");
    conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
        .unwrap();
}

fn create_port_metadata_test_table(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE port_metadata (
               port INTEGER PRIMARY KEY,
               protocols TEXT NOT NULL,
               purpose TEXT NOT NULL,
               cleartext INTEGER NOT NULL,
               usually_internal INTEGER NOT NULL,
               note TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL
             );",
    )
    .expect("schema 5 port metadata test table");
}

fn write_schema_five_test_catalog(path: &Path, include_port_metadata: bool) {
    write_schema_test_catalog(path, "5", true);
    let conn = Connection::open(path).expect("open schema 5 compatibility catalog");
    create_schema_three_test_tables(&conn);
    create_domain_purpose_test_table(&conn);
    create_port_metadata_test_table(&conn);
    if include_port_metadata {
        conn.execute(
                "INSERT INTO port_metadata VALUES (443,'tcp+udp','web',0,0,'HTTPS uses encrypted transport for web traffic.','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
    }
    let checksum = catalog_content_checksum(&conn).expect("schema 5 checksum");
    conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
        .unwrap();
}

fn create_publisher_profile_test_table(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE publisher_profile (
               publisher_key TEXT PRIMARY KEY,
               canonical_name TEXT NOT NULL,
               homepage_url TEXT NOT NULL,
               domain_suffix TEXT NOT NULL,
               purpose TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL
             );",
    )
    .expect("schema 6 publisher profile test table");
}

fn write_schema_six_test_catalog(path: &Path, include_profiles: bool) {
    write_schema_test_catalog(path, "6", true);
    let conn = Connection::open(path).expect("open schema 6 compatibility catalog");
    create_schema_three_test_tables(&conn);
    create_domain_purpose_test_table(&conn);
    create_port_metadata_test_table(&conn);
    create_publisher_profile_test_table(&conn);
    if include_profiles {
        conn.execute(
                "INSERT INTO publisher_profile VALUES ('example','Example Corporation','https://example.com/','example.com','update','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
    }
    let checksum = catalog_content_checksum(&conn).expect("schema 6 checksum");
    conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
        .unwrap();
}

fn schema_test_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "spacenetmon-catalog-schema-test-{}-{}-{label}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ))
}

#[test]
fn schema_one_catalogs_remain_readable_with_empty_icons() {
    let path = schema_test_path("schema1");
    write_schema_test_catalog(&path, "1", false);
    assert!(validate_catalog_file(&path).is_ok());
    let conn = open_valid_catalog(&path).expect("schema 1 catalog opens");
    let icon: String = conn
        .query_row("SELECT icon FROM entry_compat WHERE id=1", [], |row| {
            row.get(0)
        })
        .expect("compatibility icon column");
    assert_eq!(icon, "");
    let expected_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM entry_expected_domains_compat",
            [],
            |row| row.get(0),
        )
        .expect("schema 1 empty expected-domain compatibility view");
    assert_eq!(expected_count, 0);
    drop(conn);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_two_catalogs_expose_icons_and_checksum_them() {
    let path = schema_test_path("schema2");
    write_schema_test_catalog(&path, "2", true);
    assert!(validate_catalog_file(&path).is_ok());
    let conn = open_valid_catalog(&path).expect("schema 2 catalog opens");
    let icon: String = conn
        .query_row("SELECT icon FROM entry_compat WHERE id=1", [], |row| {
            row.get(0)
        })
        .expect("schema 2 icon column");
    assert_eq!(icon, "brand/example");
    let profile_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM entry_profile_compat", [], |row| {
            row.get(0)
        })
        .expect("schema 2 empty profile compatibility view");
    assert_eq!(profile_count, 0);
    drop(conn);

    let conn = Connection::open(&path).expect("reopen schema 2 catalog");
    conn.execute("UPDATE entry SET icon='brand/other' WHERE id=1", [])
        .unwrap();
    assert!(validate_catalog_file(&path).is_err());
    drop(conn);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_three_catalogs_expose_additive_facts_and_checksum_them() {
    let path = schema_test_path("schema3-facts");
    write_schema_three_test_catalog(&path, true);
    assert!(validate_catalog_file(&path).is_ok());
    let conn = open_valid_catalog(&path).expect("schema 3 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    let facts = catalog
        .additive_facts_for_entry("test")
        .expect("schema 3 additive facts");
    assert_eq!(facts.if_blocked, "Synchronization stops.");
    assert_eq!(facts.if_blocked_source_type, "official-doc");
    assert_eq!(facts.background_class, "on-demand");
    assert!(facts.dual_use);
    assert_eq!(facts.expected_domains.len(), 1);
    assert_eq!(facts.expected_domains[0].domain_suffix, "example.com");
    assert_eq!(facts.expected_domains[0].purpose, "sync");
    assert_eq!(facts.location_hints.len(), 1);
    assert_eq!(facts.location_hints[0].install_folder, "/opt/example");
    drop(catalog);

    let conn = Connection::open(&path).expect("reopen schema 3 catalog");
    conn.execute(
        "UPDATE entry_expected_domains SET purpose='api' WHERE entry_id=1",
        [],
    )
    .unwrap();
    assert!(validate_catalog_file(&path).is_err());
    drop(conn);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_four_catalogs_expose_domain_purpose_tags_with_longest_suffix_match() {
    let path = schema_test_path("schema4-tags");
    write_schema_four_test_catalog(&path, true);
    assert!(validate_catalog_file(&path).is_ok());
    let conn = open_valid_catalog(&path).expect("schema 4 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    let parent_tags = catalog.domain_purpose_tags_for_domain("API.Example.COM.");
    assert_eq!(parent_tags.len(), 2);
    assert_eq!(parent_tags[0].purpose, "cdn");
    assert_eq!(parent_tags[1].purpose, "cloud-api");
    assert_eq!(parent_tags[0].domain_suffix, "example.com");
    let update_tags = catalog.domain_purpose_tags_for_domain("update.example.com");
    assert_eq!(update_tags.len(), 1);
    assert_eq!(update_tags[0].purpose, "update");
    assert_eq!(update_tags[0].domain_suffix, "update.example.com");
    let nested_update_tags = catalog.domain_purpose_tags_for_domain("host.update.example.com");
    assert_eq!(nested_update_tags.len(), 1);
    assert_eq!(nested_update_tags[0].purpose, "update");
    assert!(
        catalog
            .domain_purpose_tags_for_domain("notexample.com")
            .is_empty()
    );
    assert!(
        catalog
            .domain_purpose_tags_for_domain("unrelated.test")
            .is_empty()
    );
    drop(catalog);

    let conn = Connection::open(&path).expect("reopen schema 4 catalog");
    conn.execute(
            "UPDATE domain_purpose_tags SET purpose='telemetry' WHERE domain_suffix='example.com' AND purpose='cdn'",
            [],
        )
        .unwrap();
    assert!(validate_catalog_file(&path).is_err());
    drop(conn);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_five_catalogs_expose_port_metadata_and_checksum_it() {
    let path = schema_test_path("schema5-port-metadata");
    write_schema_five_test_catalog(&path, true);
    assert!(validate_catalog_file(&path).is_ok());
    let conn = open_valid_catalog(&path).expect("schema 5 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    let metadata = catalog
        .port_metadata_for_port(443)
        .expect("schema 5 port metadata");
    assert_eq!(metadata.port, 443);
    assert_eq!(metadata.protocols, "tcp+udp");
    assert_eq!(metadata.purpose, "web");
    assert!(!metadata.cleartext);
    assert!(!metadata.usually_internal);
    assert_eq!(
        metadata.note,
        "HTTPS uses encrypted transport for web traffic."
    );
    assert_eq!(metadata.source_type, "official-doc");
    assert!(catalog.port_metadata_for_port(80).is_none());
    drop(catalog);

    let conn = Connection::open(&path).expect("reopen schema 5 catalog");
    conn.execute("UPDATE port_metadata SET note='changed' WHERE port=443", [])
        .unwrap();
    assert!(validate_catalog_file(&path).is_err());
    drop(conn);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_six_catalogs_expose_publisher_profiles_and_checksum_them() {
    let path = schema_test_path("schema6-publisher-profiles");
    write_schema_six_test_catalog(&path, true);
    assert!(validate_catalog_file(&path).is_ok());
    let conn = open_valid_catalog(&path).expect("schema 6 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    let profile = catalog
        .publisher_profile_for("Example, Inc. Corporation")
        .expect("normalized publisher profile");
    assert_eq!(profile.publisher_key, "example");
    assert_eq!(profile.canonical_name, "Example Corporation");
    assert_eq!(profile.homepage_url, "https://example.com/");
    assert_eq!(profile.domain_suffix, "example.com");
    assert_eq!(profile.purpose, "update");
    assert_eq!(profile.source_type, "official-doc");
    assert_eq!(
        catalog
            .publisher_profile_for("Example Corporation")
            .expect("canonical publisher profile")
            .publisher_key,
        "example"
    );
    assert!(catalog.publisher_profile_for("missing publisher").is_none());
    drop(catalog);

    let conn = Connection::open(&path).expect("reopen schema 6 catalog");
    conn.execute(
        "UPDATE publisher_profile SET canonical_name='Changed' WHERE publisher_key='example'",
        [],
    )
    .unwrap();
    assert!(validate_catalog_file(&path).is_err());
    drop(conn);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_five_catalogs_return_no_publisher_profile() {
    let path = schema_test_path("schema5-empty-publisher-profile");
    write_schema_five_test_catalog(&path, true);
    let conn = open_valid_catalog(&path).expect("schema 5 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    assert!(
        catalog
            .publisher_profile_for("Example Corporation")
            .is_none()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_six_shape_and_schema_five_boundary_are_exact() {
    let path = schema_test_path("schema6-missing-publisher-profile");
    write_schema_five_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open schema-shaped catalog");
    conn.execute("UPDATE meta SET value='6' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);

    // Schema 5 remains readable, but must not silently acquire the newer
    // global publisher profile table without the schema-6 version label.
    let path = schema_test_path("schema5-with-publisher-profile");
    write_schema_six_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open relabelled schema 6 catalog");
    conn.execute("UPDATE meta SET value='5' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);

    let path = schema_test_path("schema6-shape-extra");
    write_schema_six_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open exact schema 6 catalog");
    conn.execute(
        "ALTER TABLE publisher_profile ADD COLUMN unexpected TEXT",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn port_metadata_evidence_display_is_stable_and_protocol_aware() {
    let metadata = CatalogPortMetadata {
        port: 443,
        protocols: "tcp+udp".into(),
        purpose: "web".into(),
        cleartext: false,
        usually_internal: false,
        note: "HTTPS uses encrypted transport for web traffic.".into(),
        source_type: "official-doc".into(),
        source_ref: "https://example.com/docs".into(),
    };
    assert_eq!(
        metadata.evidence_display(),
        "port 443 (TCP+UDP, web): encrypted transport; not usually internal; HTTPS uses encrypted transport for web traffic."
    );
    assert_eq!(
        metadata.evidence_display_for_protocol(Some("tcp")),
        "port 443 (TCP, web): encrypted transport; not usually internal; HTTPS uses encrypted transport for web traffic."
    );
    assert_eq!(
        metadata.evidence_display_for_protocol(Some("sctp")),
        metadata.evidence_display()
    );
    let dns = CatalogPortMetadata {
        port: 53,
        protocols: "udp".into(),
        purpose: "dns".into(),
        cleartext: true,
        usually_internal: false,
        note: "DNS queries use cleartext UDP transport on this port.".into(),
        source_type: "official-doc".into(),
        source_ref: "https://example.com/dns".into(),
    };
    assert_eq!(
        dns.evidence_display_for_protocol(Some("udp")),
        "port 53 (UDP, DNS): cleartext baseline; not usually internal; DNS queries use cleartext UDP transport on this port."
    );
}

#[test]
fn schema_four_catalogs_return_no_port_metadata() {
    let path = schema_test_path("schema4-empty-port-metadata");
    write_schema_four_test_catalog(&path, false);
    let conn = open_valid_catalog(&path).expect("schema 4 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    assert!(catalog.port_metadata_for_port(443).is_none());
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_five_shape_and_schema_four_boundary_are_exact() {
    let path = schema_test_path("schema5-missing-port-metadata");
    write_schema_four_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open schema-shaped catalog");
    conn.execute("UPDATE meta SET value='5' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);

    // Schema 4 remains readable, but must not silently acquire the newer
    // global port metadata table without the schema-5 version label.
    let path = schema_test_path("schema4-with-port-metadata");
    write_schema_five_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open relabelled schema 5 catalog");
    conn.execute("UPDATE meta SET value='4' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);

    let path = schema_test_path("schema5-shape-extra");
    write_schema_five_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open exact schema 5 catalog");
    conn.execute("ALTER TABLE port_metadata ADD COLUMN unexpected TEXT", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_four_shape_and_schema_three_boundary_are_exact() {
    let path = schema_test_path("schema4-missing-domain-tags");
    write_schema_three_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open schema-shaped catalog");
    conn.execute("UPDATE meta SET value='4' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);

    // Schema 3 remains readable, but must not silently acquire the newer
    // global tag table without the schema-4 version label.
    let path = schema_test_path("schema3-with-domain-tags");
    write_schema_four_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open relabelled schema 4 catalog");
    conn.execute("UPDATE meta SET value='3' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_three_catalogs_return_no_domain_purpose_tags() {
    let path = schema_test_path("schema3-empty-domain-tags");
    write_schema_three_test_catalog(&path, false);
    let conn = open_valid_catalog(&path).expect("schema 3 catalog opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    assert!(
        catalog
            .domain_purpose_tags_for_domain("example.com")
            .is_empty()
    );
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_three_shape_and_legacy_boundaries_are_exact() {
    let path = schema_test_path("schema3-shape-extra");
    write_schema_three_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open exact schema 3 catalog");
    conn.execute(
        "ALTER TABLE entry_expected_domains ADD COLUMN unexpected TEXT",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);

    // Additive tables are not merely optional schema-2 extensions: a file
    // labelled schema 2 must not silently acquire schema-3 facts.
    let path = schema_test_path("schema2-with-additive");
    write_schema_three_test_catalog(&path, false);
    let conn = Connection::open(&path).expect("open relabelled catalog");
    conn.execute("UPDATE meta SET value='2' WHERE key='schema_version'", [])
        .unwrap();
    drop(conn);
    assert!(validate_catalog_file(&path).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn schema_shape_and_version_must_agree() {
    for (schema, include_icon) in [
        ("1", true),
        ("2", false),
        ("3", true),
        ("4", true),
        ("5", true),
        ("6", true),
    ] {
        let path = schema_test_path("shape");
        write_schema_test_catalog(&path, schema, include_icon);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn import_catalog_file_rejects_unknown_schema_before_copying() {
    let source = schema_test_path("import-unknown-schema-source");
    let destination = schema_test_path("import-unknown-schema-destination");
    write_schema_test_catalog(&source, "7", true);

    let err = copy_validated_catalog_file(&source, &destination)
        .expect_err("unknown schema catalog must be refused");

    assert!(
        err.contains("unsupported catalog schema version or table shape 7"),
        "unexpected error: {err}"
    );
    assert!(!destination.exists());
    let _ = std::fs::remove_file(source);
    let _ = std::fs::remove_file(destination);
}

#[test]
fn import_catalog_file_rejects_checksum_corruption_before_copying() {
    let source = schema_test_path("import-corrupt-checksum-source");
    let destination = schema_test_path("import-corrupt-checksum-destination");
    write_schema_test_catalog(&source, "2", true);
    let conn = Connection::open(&source).expect("open checksum test catalog");
    conn.execute("UPDATE entry SET summary='corrupted' WHERE id=1", [])
        .unwrap();
    drop(conn);

    let err = copy_validated_catalog_file(&source, &destination)
        .expect_err("checksum-corrupt catalog must be refused");

    assert_eq!(err, "catalog checksum verification failed");
    assert!(!destination.exists());
    let _ = std::fs::remove_file(source);
    let _ = std::fs::remove_file(destination);
}

#[test]
fn executable_relative_packaged_catalogs_precede_source_tree_fallback() {
    let candidates = catalog_candidates("catalog.sqlite", Some(Path::new("/prefix/bin")));
    let unix_share = candidates
        .iter()
        .position(|path| {
            path.as_path() == Path::new("/prefix/bin/../share/spacenetmon/catalog/catalog.sqlite")
        })
        .expect("Unix executable-relative catalog candidate");
    let macos_resources = candidates
        .iter()
        .position(|path| {
            path.as_path() == Path::new("/prefix/bin/../Resources/catalog/catalog.sqlite")
        })
        .expect("macOS executable-relative catalog candidate");
    let source_tree = candidates
        .iter()
        .position(|path| {
            path.as_path()
                == Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("assets")
                    .join("catalog.sqlite")
                    .as_path()
        })
        .expect("source-tree fallback candidate");
    assert!(unix_share < source_tree);
    assert!(macos_resources < source_tree);
}

#[test]
fn bulk_winget_source_never_outranks_project_curated_rows() {
    assert!(catalog_source_rank("SRC-PROJECT") < catalog_source_rank("SRC-WINGET"));
    assert!(catalog_source_rank("SRC-WINGET") > catalog_source_rank("SRC-IANA"));
    assert_eq!(
        catalog_source_rank("SRC-UNKNOWN"),
        catalog_source_rank("SRC-V2FLY")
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
impl Catalog {
    pub(crate) fn empty_for_test() -> Self {
        Self {
            conn: None,
            ccbysa_conn: None,
            status: "empty test catalog".into(),
        }
    }
}

#[test]
fn catalog_collection_queries_expose_sources_domain_suffixes_and_entry_domains() {
    let path = schema_test_path("collection-queries");
    write_schema_three_test_catalog(&path, true);
    let conn = Connection::open(&path).expect("open writable catalog fixture");
    conn.execute(
        "INSERT INTO identifier VALUES (1,'domain_suffix','example.com','','linux')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO identifier VALUES (1,'domain','www.example.com','','linux')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO identifier VALUES (1,'bundle_id','com.example.test','','macos')",
        [],
    )
    .unwrap();
    let protected_exe = match current_protected_path_platform() {
        Some("linux") => Some(("linux", "/usr/bin/cov10-example")),
        Some("macos") => Some(("macos", "/usr/libexec/cov10-example")),
        Some("windows") => Some(("windows", "c:/windows/system32/cov10-example.exe")),
        _ => None,
    };
    if let Some((platform, exe_path)) = protected_exe {
        conn.execute(
            "INSERT INTO identifier VALUES (1,'exe_path',?1,'',?2)",
            rusqlite::params![exe_path, platform],
        )
        .unwrap();
    }
    let checksum = catalog_content_checksum(&conn).expect("fixture checksum");
    conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
        .unwrap();
    drop(conn);

    let conn = open_valid_catalog(&path).expect("collection fixture opens");
    let catalog = Catalog {
        conn: Some(conn),
        ccbysa_conn: None,
        status: "ready".into(),
    };
    let sources = catalog.sources();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].0, "SRC-TEST");
    assert_eq!(sources[0].4, 1);
    assert_eq!(catalog.dns_behavior_domain_suffixes(), vec!["example.com"]);
    assert_eq!(
        catalog.domains_for_entry("test"),
        vec!["example.com".to_string(), "www.example.com".to_string()]
    );
    let services = catalog.service_entries_with_domains();
    assert_eq!(services.len(), 1);
    assert!(
        services[0]
            .domains
            .contains(&("example.com".to_string(), true))
    );
    assert!(
        services[0]
            .domains
            .contains(&("www.example.com".to_string(), false))
    );
    assert_eq!(
        catalog
            .lookup_bundle_id_name_only("COM.EXAMPLE.TEST")
            .expect("case-normalized bundle lookup")
            .name,
        "test"
    );
    if let Some((_, exe_path)) = protected_exe {
        assert!(catalog.lookup_exe_path(exe_path).is_some());
    }
    drop(catalog);
    let _ = std::fs::remove_file(path);
}

#[test]
fn process_identity_helper_paths_normalize_versions_packages_and_suffixes() {
    let identity = crate::identify::ItemIdentity {
        service_identifiers: vec![("bundle_id".into(), "com.example.App".into())],
        ..Default::default()
    };
    assert_eq!(
        identity_catalog_bundle_id(&identity).as_deref(),
        Some("com.example.App")
    );
    let fallback = crate::identify::ItemIdentity {
        exe_path: "/Applications/Example.app/Contents/MacOS/Example".into(),
        ..Default::default()
    };
    let _ = identity_catalog_bundle_id(&fallback);

    assert_eq!(
        cross_platform_file_name("C:\\Tools\\Example.EXE"),
        "Example.EXE"
    );
    assert_eq!(cross_platform_file_name("/usr/bin/example"), "example");
    assert_eq!(cross_platform_file_stem("archive.tar.gz"), "archive.tar");
    assert_eq!(cross_platform_file_stem(".hidden"), ".hidden");
    assert_eq!(
        strip_trailing_version_suffix("example-v1.2.3").as_deref(),
        Some("example")
    );
    assert_eq!(
        strip_trailing_version_suffix("example_2").as_deref(),
        Some("example")
    );
    assert!(version_suffix_matches("-v1.2.3"));
    assert!(!version_suffix_matches("beta"));

    let mut aliases = Vec::new();
    push_package_alias_candidate(&mut aliases, " Com.Example.App ");
    push_package_alias_candidate(&mut aliases, "com.example.app");
    push_package_alias_candidate(&mut aliases, "bin");
    push_package_alias_candidate(&mut aliases, "bad\nname");
    assert_eq!(aliases, vec!["com.example.app"]);
    assert!(
        linux_package_alias_candidates("/var/lib/flatpak/app/org.example.App/current/bin/tool")
            .contains(&"org.example.app".to_string())
    );
}

#[test]
fn port_metadata_protocol_and_purpose_labels_cover_curated_special_cases() {
    for (protocols, purpose, expected) in [
        ("tcp", "dns", "port 53 (TCP, DNS)"),
        ("udp", "iot", "port 999 (UDP, IoT)"),
        ("tcp+udp", "vpn", "port 1194 (TCP+UDP, VPN)"),
        (
            "sctp",
            "cloud-api",
            "port 443 (unknown transport, cloud api)",
        ),
    ] {
        let port = if purpose == "dns" {
            53
        } else if purpose == "iot" {
            999
        } else if purpose == "vpn" {
            1194
        } else {
            443
        };
        let metadata = CatalogPortMetadata {
            port,
            protocols: protocols.into(),
            purpose: purpose.into(),
            cleartext: true,
            usually_internal: true,
            note: "note".into(),
            source_type: "test".into(),
            source_ref: "test".into(),
        };
        assert!(metadata.evidence_display().starts_with(expected));
    }
    let tcp_udp = CatalogPortMetadata {
        port: 443,
        protocols: "tcp+udp".into(),
        purpose: "web".into(),
        cleartext: false,
        usually_internal: false,
        note: "note".into(),
        source_type: "test".into(),
        source_ref: "test".into(),
    };
    assert!(tcp_udp.supports_protocol("tcp"));
    assert!(tcp_udp.supports_protocol("udp"));
    assert!(!tcp_udp.supports_protocol("sctp"));
}
