use super::*;
use std::path::{Path, PathBuf};

#[test]
fn missing_license_is_rejected() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    let mut entry = entry_template(
        "process",
        "any",
        "test",
        "SRC-TEST",
        "local:test",
        "",
        "test",
    );
    entry.summary = "test".into();
    assert!(insert_entry(&conn, &entry, &[("exe_name", "test", "", "any")]).is_err());
}

fn bulk_test_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("snm-cat10-{label}-{}-{nanos}", std::process::id()))
}

fn write_bulk_fixture(dir: &Path, entries: &str, identifiers: &str) {
    std::fs::create_dir_all(dir).expect("bulk fixture dir");
    std::fs::write(dir.join("bulk-import-entries.tsv"), entries).unwrap();
    std::fs::write(dir.join("bulk-import-identifiers.tsv"), identifiers).unwrap();
}

fn valid_bulk_entry_text() -> &'static str {
    "source_id\tsource_record\tkind\tplatform\tname\tdisplay_name\tpublisher\tcategory\thomepage_url\tsource_url\tsource_version\tlicence\tattribution\nSRC-WINGET\tTest.Item\tprocess\twindows\ttest-item\tTest Item\tTest Publisher\tnetwork-tools\thttps://example.com/\thttps://github.com/microsoft/winget-pkgs/blob/1c8ed5cbb797bba59c375c683637ec2761df1a0d/manifests/t/Test/Item/1.0/Test.Item.installer.yaml\t1c8ed5cbb797bba59c375c683637ec2761df1a0d\tMIT\tmicrosoft/winget-pkgs contributors, MIT License manifest metadata\n"
}

fn valid_bulk_identifier_text() -> &'static str {
    "source_id\tsource_record\tid_type\tvalue\tprotocol\tplatform\nSRC-WINGET\tTest.Item\twinget_package\tTest.Item\t\twindows\nSRC-WINGET\tTest.Item\texe_name\ttest-item.exe\t\twindows\n"
}

#[test]
fn bulk_import_generates_exact_template_text_and_provenance_identifier() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    let dir = bulk_test_dir("template");
    write_bulk_fixture(&dir, valid_bulk_entry_text(), valid_bulk_identifier_text());
    let report = import_bulk_entries(&conn, &dir).expect("bulk import");
    assert_eq!(report.candidates, 1);
    assert_eq!(report.imported, 1);
    assert!(report.skipped.is_empty());
    let row: (String, String, String, String) = conn
        .query_row(
            "SELECT display_name,summary,description,publisher FROM entry WHERE source_id='SRC-WINGET'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (
            "Test Item".to_string(),
            "Windows network tools application".to_string(),
            "Test Item is network-tools software published by Test Publisher.".to_string(),
            "Test Publisher".to_string()
        )
    );
    let identifier_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(identifier_count, 2);
    let package_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET' AND i.id_type='winget_package'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(package_count, 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bulk_import_skips_project_owned_runtime_identifier() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    let mut project = entry_template(
        "process",
        "windows",
        "project-test-item",
        "SRC-PROJECT",
        "local:test",
        "CC0",
        "Space Net Monitor project-curated factual summary",
    );
    project.display_name = "Project Test Item".into();
    project.summary = "Windows network tools application".into();
    project.description = "Project-authored factual description.".into();
    project.publisher = "Project Publisher".into();
    project.category = "network-tools".into();
    project.homepage_url = "https://project.example/".into();
    insert_entry(
        &conn,
        &project,
        &[("exe_name", "test-item.exe", "", "windows")],
    )
    .unwrap();
    let dir = bulk_test_dir("collision");
    write_bulk_fixture(&dir, valid_bulk_entry_text(), valid_bulk_identifier_text());
    let report = import_bulk_entries(&conn, &dir).expect("bulk import");
    assert_eq!(report.candidates, 1);
    assert_eq!(report.imported, 0);
    assert_eq!(report.skipped.len(), 1);
    assert!(report.skipped[0].contains("SRC-PROJECT already owns exe_name identifier"));
    let winget_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE source_id='SRC-WINGET'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(winget_count, 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bulk_import_rejects_mismatched_package_provenance() {
    let dir = bulk_test_dir("bad-provenance");
    write_bulk_fixture(
        &dir,
        valid_bulk_entry_text(),
        "source_id	source_record	id_type	value	protocol	platform
SRC-WINGET	Test.Item	winget_package	Other.Item		windows
SRC-WINGET	Test.Item	exe_name	test-item.exe		windows
",
    );
    let error = load_bulk_catalog(&dir).unwrap_err().to_string();
    assert!(error.contains("winget_package provenance must equal source_record"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bulk_import_rejects_rows_without_executable_evidence() {
    let dir = bulk_test_dir("missing-exe");
    write_bulk_fixture(
        &dir,
        valid_bulk_entry_text(),
        "source_id\tsource_record\tid_type\tvalue\tprotocol\tplatform\nSRC-WINGET\tTest.Item\twinget_package\tTest.Item\t\twindows\n",
    );
    let error = load_bulk_catalog(&dir).unwrap_err().to_string();
    assert!(error.contains("no explicit executable identifier"));
    let _ = std::fs::remove_dir_all(dir);
}

fn valid_entries_text() -> &'static str {
    "kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon\nprocess\twindows\ttest-app\tTest app\tSummary\tDescription.\tPublisher\tnetworking\thttps://example.com/\tSRC-PROJECT\tCC0\tProject text\tbrand/example\n"
}

fn valid_identifiers_text() -> &'static str {
    "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_name\tTestApp.exe\t\twindows\n"
}

#[test]
fn core_entry_column_count_is_enforced() {
    let error = parse_core_entries("kind\nprocess\twindows\n", "test")
        .unwrap_err()
        .to_string();
    assert!(error.contains("expected 13 columns"));
}

#[test]
fn duplicate_core_entry_names_are_rejected() {
    let text = format!(
        "{}{}",
        valid_entries_text(),
        valid_entries_text().lines().nth(1).unwrap()
    );
    let error = parse_core_entries(&text, "test").unwrap_err().to_string();
    assert!(error.contains("duplicate entry name"));
}

#[test]
fn identifier_must_reference_an_entry() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let error = parse_core_identifiers("entry_name\tid_type\tvalue\tprotocol\tplatform\nmissing\texe_name\tMissing.exe\t\twindows\n", &names).unwrap_err().to_string();
    assert!(error.contains("missing entry"));
}

#[test]
fn duplicate_project_identifier_is_rejected() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let text = format!(
        "{}test-app\texe_name\ttestapp.exe\t\twindows\n",
        valid_identifiers_text()
    );
    let error = parse_core_identifiers(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is used by both"));
}

#[test]
fn windows_executable_identifier_requires_exe_suffix() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let error = parse_core_identifiers(
        "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_name\tTestApp\t\twindows\n",
        &names,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains(".exe form"));
}

#[test]
fn exe_path_identifiers_outside_protected_locations_are_rejected() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    for (platform, path) in [
        ("macos", "/Applications/Safari.app/Contents/MacOS/Safari"),
        ("macos", "/usr/local/bin/brew"),
        ("macos", "/Systematic/configd"),
        ("windows", r"C:\Program Files\Example\example.exe"),
        ("windows", r"C:\Users\alice\svchost.exe"),
        ("windows", r"C:\Windows\Temp\svchost.exe"),
        ("linux", "/usr/local/bin/brew"),
        ("linux", "/opt/vendor/tool"),
        ("linux", "/usr/share/maven/bin/mvn"),
        ("any", "/usr/libexec/configd"),
    ] {
        let text = format!(
            "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\t{path}\t\t{platform}\n"
        );
        let error = parse_core_identifiers(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("outside the protected system locations"),
            "{platform} {path}: {error}"
        );
    }
}

fn relation_parse_entries() -> Vec<EntrySpec> {
    vec![
        entry_template(
            "process",
            "any",
            "test-process",
            "SRC-TEST",
            "local:test",
            "CC0",
            "test",
        ),
        entry_template(
            "cloud_app",
            "any",
            "test-service",
            "SRC-TEST",
            "local:test",
            "CC0",
            "test",
        ),
        entry_template(
            "process",
            "any",
            "other-process",
            "SRC-TEST",
            "local:test",
            "CC0",
            "test",
        ),
    ]
}

#[test]
fn core_relations_parse_and_normalize_valid_rows() {
    let entries = relation_parse_entries();
    let relations = parse_core_relations(
        "entry_name\trelation\trelated_entry_name\nTest-Process\tuses_domains\tTest-Service\n",
        &entries,
    )
    .expect("valid core relation");
    assert_eq!(relations.len(), 1);
    assert_eq!(relations[0].entry_name, "test-process");
    assert_eq!(relations[0].relation, "uses_domains");
    assert_eq!(relations[0].related_entry_name, "test-service");
}

#[test]
fn core_relations_reject_duplicate_self_unknown_and_wrong_source_rows() {
    let entries = relation_parse_entries();
    let duplicate = "entry_name\trelation\trelated_entry_name\ntest-process\tuses_domains\ttest-service\ntest-process\tuses_domains\ttest-service\n";
    assert!(
        parse_core_relations(duplicate, &entries)
            .unwrap_err()
            .to_string()
            .contains("duplicate relation pair")
    );
    let self_link =
        "entry_name\trelation\trelated_entry_name\ntest-process\tuses_domains\ttest-process\n";
    assert!(
        parse_core_relations(self_link, &entries)
            .unwrap_err()
            .to_string()
            .contains("self relation")
    );
    let missing_source =
        "entry_name\trelation\trelated_entry_name\nmissing\tuses_domains\ttest-service\n";
    assert!(
        parse_core_relations(missing_source, &entries)
            .unwrap_err()
            .to_string()
            .contains("missing entry")
    );
    let wrong_source =
        "entry_name\trelation\trelated_entry_name\ntest-service\tuses_domains\ttest-service\n";
    assert!(
        parse_core_relations(wrong_source, &entries)
            .unwrap_err()
            .to_string()
            .contains("not a process entry")
    );
    let wrong_target =
        "entry_name\trelation\trelated_entry_name\ntest-process\tuses_domains\tother-process\n";
    assert!(
        parse_core_relations(wrong_target, &entries)
            .unwrap_err()
            .to_string()
            .contains("not a domain entry")
    );
}

fn insert_relation_test_entry(
    conn: &Connection,
    kind: &str,
    name: &str,
    homepage: &str,
    identifiers: &[(&str, &str, &str, &str)],
) -> i64 {
    let mut entry = entry_template(kind, "any", name, "SRC-TEST", "local:test", "CC0", "test");
    entry.homepage_url = homepage.into();
    insert_entry(conn, &entry, identifiers).expect("relation test entry");
    conn.last_insert_rowid()
}

#[test]
fn automatic_relation_links_exact_and_homepage_confirmed_first_word_matches() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    insert_relation_test_entry(&conn, "process", "firefox", "", &[]);
    insert_relation_test_entry(
        &conn,
        "cloud_app",
        "firefox",
        "",
        &[("domain_suffix", "firefox.com", "", "any")],
    );
    insert_relation_test_entry(
        &conn,
        "process",
        "acme-tool",
        "https://www.acme.com/download",
        &[],
    );
    insert_relation_test_entry(
        &conn,
        "cloud_app",
        "acme",
        "",
        &[("domain_suffix", "acme.com", "", "any")],
    );
    insert_relation_test_entry(
        &conn,
        "cloud_app",
        "acme",
        "",
        &[("domain_suffix", "cdn.acme.com", "", "any")],
    );
    insert_relation_test_entry(
        &conn,
        "process",
        "contoso-tool",
        "https://unrelated.example/",
        &[],
    );
    insert_relation_test_entry(
        &conn,
        "cloud_app",
        "contoso",
        "",
        &[("domain_suffix", "contoso.com", "", "any")],
    );

    let report = add_catalog_relations(&conn, &[]).expect("automatic relations");
    assert_eq!(report.automatic_rows, 3);
    assert_eq!(report.automatic_linked_processes, 2);
    assert_eq!(report.automatic_exact_processes, 1);
    assert_eq!(report.automatic_first_word_processes, 1);
    assert!(
        report
            .skipped
            .iter()
            .any(|skip| skip.contains("contoso-tool -> contoso"))
    );
    let rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM related WHERE relation='uses_domains'",
            [],
            |row| row.get(0),
        )
        .expect("count automatic rows");
    assert_eq!(rows, 3);
}

#[test]
fn curated_relations_validate_domain_targets_and_apply_to_duplicate_source_rows() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    for _ in 0..3 {
        insert_relation_test_entry(&conn, "os_service", "dnscache", "", &[]);
    }
    insert_relation_test_entry(&conn, "process", "svchost.exe", "", &[]);
    let curated = vec![CoreRelationSpec {
        entry_name: "dnscache".into(),
        relation: "hosted_by".into(),
        related_entry_name: "svchost.exe".into(),
    }];
    let report = add_catalog_relations(&conn, &curated).expect("curated relation");
    assert_eq!(report.manual_rows, 3);

    let bad_conn = Connection::open_in_memory().expect("memory db");
    create_schema(&bad_conn).expect("schema");
    insert_relation_test_entry(&bad_conn, "process", "test-process", "", &[]);
    insert_relation_test_entry(&bad_conn, "process", "not-a-domain", "", &[]);
    let bad_curated = vec![CoreRelationSpec {
        entry_name: "test-process".into(),
        relation: "uses_domains".into(),
        related_entry_name: "not-a-domain".into(),
    }];
    let error = add_catalog_relations(&bad_conn, &bad_curated)
        .unwrap_err()
        .to_string();
    assert!(error.contains("not a domain entry"), "{error}");
}

#[test]
fn relation_homepage_host_matching_requires_domain_boundary() {
    assert_eq!(
        homepage_host("https://www.example.com:443/path"),
        "www.example.com"
    );
    assert!(host_matches_domain_suffix("www.example.com", "example.com"));
    assert!(host_matches_domain_suffix("example.com", "example.com"));
    assert!(!host_matches_domain_suffix("badexample.com", "example.com"));
}

#[test]
fn protected_exe_path_identifiers_are_normalized_host_independently() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let macos = parse_core_identifiers(
        "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\t/System/Library//CoreServices/ReportCrash\t\tmacos\n",
        &names,
    )
    .unwrap();
    assert_eq!(macos[0].value, "/System/Library/CoreServices/ReportCrash");

    let windows = parse_core_identifiers(
        "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\tC:\\Windows\\System32\\Svchost.EXE\t\twindows\n",
        &names,
    )
    .unwrap();
    assert_eq!(windows[0].value, "c:/windows/system32/svchost.exe");

    let linux = parse_core_identifiers(
        "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\t/usr/lib//systemd/systemd-resolved\t\tlinux\n",
        &names,
    )
    .unwrap();
    assert_eq!(linux[0].value, "/usr/lib/systemd/systemd-resolved");
}

#[test]
fn microsoft_server_display_removes_only_matching_service_parenthetical_case_insensitively() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    let text = concat!(
        "### AppX Deployment Service (AppXSVC)\n\n",
        "| Name | Description |\n",
        "|--|--|\n",
        "| **Service name** | AppXSvc |\n",
        "| **Description** | Provides infrastructure support. |\n\n",
        "### Remote Procedure Call (RPC)\n\n",
        "| Name | Description |\n",
        "|--|--|\n",
        "| **Service name** | RpcSs |\n",
        "| **Description** | Manages the RPC name service database. |\n"
    );
    assert_eq!(
        import_microsoft_server_doc(&conn, text).expect("Microsoft server import"),
        2
    );
    let appx: String = conn
        .query_row(
            "SELECT display_name FROM entry WHERE name='appxsvc'",
            [],
            |row| row.get(0),
        )
        .expect("AppX display row");
    assert_eq!(appx, "AppX Deployment Service");
    let rpc: String = conn
        .query_row(
            "SELECT display_name FROM entry WHERE name='rpcss'",
            [],
            |row| row.get(0),
        )
        .expect("RPC display row");
    assert_eq!(rpc, "Remote Procedure Call (RPC)");
}

#[test]
fn valid_core_catalog_rows_are_accepted() {
    let (entries, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let identifiers = parse_core_identifiers(valid_identifiers_text(), &names).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].icon, "brand/example");
    assert_eq!(identifiers.len(), 1);
    assert_eq!(identifiers[0].value, "testapp.exe");
}

#[test]
fn invalid_core_icon_ids_are_rejected() {
    for icon in ["../brand/example", "brand/UPPER", "glyph/browser"] {
        let text = valid_entries_text().replace("brand/example", icon);
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(error.contains("invalid bundled icon id"), "{icon}: {error}");
    }
}

#[test]
fn process_aliases_are_bounded_validated_and_normalized() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let aliases = parse_core_aliases(
        "alias\tentry_name\tplatform\nTestApp-Portable\tTEST-APP\tWindows\n",
        &names,
    )
    .unwrap();
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases[0].alias, "testapp-portable");
    assert_eq!(aliases[0].entry_name, "test-app");
    assert_eq!(aliases[0].platform, "windows");
    let error = parse_core_aliases(
        "alias\tentry_name\tplatform\nduplicate\ttest-app\twindows\nduplicate\ttest-app\tlinux\n",
        &names,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("duplicate process alias"));
    let error = parse_core_aliases(
        "alias\tentry_name\tplatform\nfirst\ttest-app\twindows\nsecond\ttest-app\twindows\nthird\ttest-app\twindows\n",
        &names,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("2-alias-per-entry bound"), "{error}");
    let error = parse_core_aliases(
        "alias\tentry_name\tplatform\nmissing\tmissing-entry\twindows\n",
        &names,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("missing entry"));
}

#[test]
fn process_alias_table_total_bound_remains_explicit() {
    let entry_count = MAX_PROCESS_ALIASES / 2 + 1;
    let mut entries = String::from(
        "kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon\n",
    );
    for index in 0..entry_count {
        entries.push_str(&format!(
            "process\tlinux\talias-entry-{index}\tAlias entry {index}\tAlias test entry\tAlias test description.\tTest publisher\tnetworking\thttps://example.com\tSRC-PROJECT\tCC0\tTest attribution\t\n"
        ));
    }
    let (_, names) = parse_core_entries(&entries, "test").unwrap();
    let mut accepted = String::from("alias\tentry_name\tplatform\n");
    for index in 0..MAX_PROCESS_ALIASES {
        accepted.push_str(&format!(
            "alias-{index}\talias-entry-{}\tlinux\n",
            index % (MAX_PROCESS_ALIASES / 2)
        ));
    }
    let parsed = parse_core_aliases(&accepted, &names).unwrap();
    assert_eq!(parsed.len(), MAX_PROCESS_ALIASES);
    let over = format!(
        "{accepted}overflow-alias\talias-entry-{}\tlinux\n",
        MAX_PROCESS_ALIASES / 2
    );
    let error = parse_core_aliases(&over, &names).unwrap_err().to_string();
    assert!(error.contains("bounded 1024-alias table"), "{error}");
}

#[test]
fn core_lint_rejects_overlong_summary_and_description() {
    let long_summary = "x".repeat(61);
    let text = valid_entries_text().replace("\tSummary\t", &format!("\t{long_summary}\t"));
    let error = parse_core_entries(&text, "test").unwrap_err().to_string();
    assert!(error.contains("summary exceeds 60 characters"), "{error}");

    let long_description = format!("{}.", "x".repeat(240));
    let text = valid_entries_text().replace("\tDescription.\t", &format!("\t{long_description}\t"));
    let error = parse_core_entries(&text, "test").unwrap_err().to_string();
    assert!(
        error.contains("description exceeds 240 characters"),
        "{error}"
    );
}

#[test]
fn core_lint_enforces_one_or_two_description_sentences() {
    for description in [
        "Sentence fragment without punctuation",
        "One sentence. Two sentences. Three sentences.",
    ] {
        let text = valid_entries_text().replace("\tDescription.\t", &format!("\t{description}\t"));
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(
            error.contains("1-2 factual sentences"),
            "{description}: {error}"
        );
    }
    for description in ["One factual sentence.", "One sentence. Two sentences."] {
        let text = valid_entries_text().replace("\tDescription.\t", &format!("\t{description}\t"));
        assert!(
            parse_core_entries(&text, "test").is_ok(),
            "{description} should be accepted"
        );
    }
}

#[test]
fn core_lint_rejects_forbidden_marketing_and_safety_verdict_words() {
    for word in [
        "safe",
        "secure",
        "malware",
        "recommended",
        "best",
        "leading",
    ] {
        let description = format!("This is {word} software.");
        let text = valid_entries_text().replace("\tDescription.\t", &format!("\t{description}\t"));
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(
            error.contains("forbidden marketing or safety-verdict word"),
            "{word}: {error}"
        );
    }
}

#[test]
fn core_lint_rejects_non_https_homepage_and_unknown_category() {
    let text = valid_entries_text().replace("https://example.com/", "http://example.com/");
    let error = parse_core_entries(&text, "test").unwrap_err().to_string();
    assert!(
        error.contains("homepage must be a non-empty https URL"),
        "{error}"
    );
    let text = valid_entries_text().replace("https://example.com/", "");
    let error = parse_core_entries(&text, "test").unwrap_err().to_string();
    assert!(
        error.contains("homepage must be a non-empty https URL"),
        "{error}"
    );

    let text = valid_entries_text().replace("\tnetworking\t", "\tmade-up-category\t");
    let error = parse_core_entries(&text, "test").unwrap_err().to_string();
    assert!(error.contains("unknown category"), "{error}");
}

#[test]
fn every_core_entry_needs_at_least_one_identifier() {
    let (entries, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let error = validate_core_entries_have_identifiers(&entries, &[])
        .unwrap_err()
        .to_string();
    assert!(error.contains("lack identifiers"), "{error}");

    let identifiers = parse_core_identifiers(valid_identifiers_text(), &names).unwrap();
    assert!(validate_core_entries_have_identifiers(&entries, &identifiers).is_ok());

    let aliases = parse_core_aliases(
        "alias\tentry_name\tplatform\ntestapp-portable\ttest-app\twindows\n",
        &names,
    )
    .unwrap();
    assert_eq!(aliases.len(), 1);
    assert!(
        validate_core_entries_have_identifiers(&entries, &[]).is_err(),
        "process aliases alone must not satisfy the primary-identifier requirement"
    );
}

#[test]
fn schema_three_entry_table_contains_icon_column() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    assert!(entry_table_has_icon(&conn).expect("entry table inspection"));
}

fn expected_domains_header() -> &'static str {
    "entry_name\tdomain_suffix\tpurpose\tsource_type\tsource_ref\n"
}

fn location_hints_header() -> &'static str {
    "entry_name\tos\tinstall_folder\tsource_type\tsource_ref\n"
}

fn profile_header() -> &'static str {
    "entry_name\tif_blocked\tif_blocked_source_type\tif_blocked_source_ref\tbackground_class\tbackground_class_source_type\tbackground_class_source_ref\tdual_use\tdual_use_source_type\tdual_use_source_ref\n"
}

fn domain_tags_header() -> &'static str {
    "domain_suffix\tpurpose\tsource_type\tsource_ref\n"
}

fn port_metadata_header() -> &'static str {
    "port\tprotocols\tpurpose\tcleartext\tusually_internal\tnote\tsource_type\tsource_ref\n"
}

fn publisher_profile_header() -> &'static str {
    "publisher_key\tcanonical_name\thomepage_url\tdomain_suffix\tpurpose\tsource_type\tsource_ref\n"
}

fn valid_publisher_profile_text() -> String {
    format!(
        "{}example\tExample Corporation\thttps://example.com/\tExample.COM.\tupdate\tofficial-doc\thttps://example.com/docs\n",
        publisher_profile_header()
    )
}

fn valid_port_metadata_text() -> String {
    format!(
        "{}443\tTCP+UDP\tWEB\tfalse\tfalse\tHTTPS uses encrypted transport for web traffic.\tofficial-doc\thttps://example.com/docs\n",
        port_metadata_header()
    )
}

fn valid_domain_tags_text() -> String {
    format!(
        "{}Example.COM.\tcloud-api\tofficial-doc\thttps://example.com/docs\n",
        domain_tags_header()
    )
}

fn valid_expected_domains_text() -> String {
    format!(
        "{}test-app\tExample.COM.\tsync\tofficial-doc\thttps://example.com/docs\n",
        expected_domains_header()
    )
}

fn valid_location_hints_text() -> String {
    format!(
        "{}test-app\twindows\t%ProgramFiles%\\Test App\treal-install\tinstall:windows-test-host\n",
        location_hints_header()
    )
}

fn valid_profile_text() -> String {
    format!(
        "{}test-app\tSynchronization stops.\tofficial-doc\thttps://example.com/effect\ton-demand\treal-install\tinstall:windows-test-host\ttrue\tofficial-doc\thttps://example.com/dual-use\n",
        profile_header()
    )
}

#[test]
fn additive_header_only_inputs_are_valid_empty_data() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    assert!(
        parse_core_expected_domains(expected_domains_header(), &names)
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_core_location_hints(location_hints_header(), &names)
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_core_entry_profiles(profile_header(), &names)
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_domain_purpose_tags(domain_tags_header())
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_port_metadata(port_metadata_header())
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_publisher_profiles(publisher_profile_header())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn additive_unknown_schema_fields_are_rejected() {
    let error = parse_exact_tsv_rows(
        "core-expected-domains.tsv",
        "entry_name\tdomain_suffix\tpurpose\tsource_type\tsource_ref\tunexpected\n",
        &[
            "entry_name",
            "domain_suffix",
            "purpose",
            "source_type",
            "source_ref",
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("unknown schema fields unexpected"),
        "{error}"
    );
}

#[test]
fn valid_additive_rows_are_normalized_and_accepted() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let domains = parse_core_expected_domains(&valid_expected_domains_text(), &names).unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(domains[0].domain_suffix, "example.com");
    assert_eq!(domains[0].purpose, "sync");
    let hints = parse_core_location_hints(&valid_location_hints_text(), &names).unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].install_folder, "%programfiles%\\test app");
    let profiles = parse_core_entry_profiles(&valid_profile_text(), &names).unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].if_blocked, "Synchronization stops.");
    assert_eq!(profiles[0].background_class, "on-demand");
    assert!(profiles[0].dual_use);
    let tags = parse_domain_purpose_tags(&valid_domain_tags_text()).unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].domain_suffix, "example.com");
    assert_eq!(tags[0].purpose, "cloud-api");
    let ports = parse_port_metadata(&valid_port_metadata_text()).unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].port, 443);
    assert_eq!(ports[0].protocols, "tcp+udp");
    assert_eq!(ports[0].purpose, "web");
    assert!(!ports[0].cleartext);
    assert!(!ports[0].usually_internal);
    let publishers = parse_publisher_profiles(&valid_publisher_profile_text()).unwrap();
    assert_eq!(publishers.len(), 1);
    assert_eq!(publishers[0].publisher_key, "example");
    assert_eq!(publishers[0].canonical_name, "Example Corporation");
    assert_eq!(publishers[0].domain_suffix, "example.com");
    assert_eq!(publishers[0].purpose, "update");
}

#[test]
fn additive_lint_rejects_unsourced_rows() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let text = format!(
        "{}test-app\texample.com\tsync\t\t\n",
        expected_domains_header()
    );
    let error = parse_core_expected_domains(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("unsourced expected-domain fact"), "{error}");

    let text = format!(
        "{}test-app\tSynchronization stops.\t\t\t\t\t\t\t\t\n",
        profile_header()
    );
    let error = parse_core_entry_profiles(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("unsourced if_blocked fact"), "{error}");

    let text = format!("{}example.com\tcloud-api\t\t\n", domain_tags_header());
    let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
    assert!(
        error.contains("unsourced domain-purpose-tag fact"),
        "{error}"
    );

    let text = format!(
        "{}443\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\t\t\n",
        port_metadata_header()
    );
    let error = parse_port_metadata(&text).unwrap_err().to_string();
    assert!(error.contains("unsourced port-metadata fact"), "{error}");
}

#[test]
fn additive_lint_rejects_invalid_enums() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    for (text, expected) in [
        (
            format!(
                "{}test-app\texample.com\tads\tofficial-doc\thttps://example.com/docs\n",
                expected_domains_header()
            ),
            "invalid purpose enum",
        ),
        (
            format!(
                "{}test-app\texample.com\tsync\tblog\thttps://example.com/docs\n",
                expected_domains_header()
            ),
            "invalid source_type enum",
        ),
    ] {
        let error = parse_core_expected_domains(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
    let text = format!(
        "{}test-app\thaiku\t/opt/test-app\treal-install\tinstall:test-host\n",
        location_hints_header()
    );
    let error = parse_core_location_hints(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid os enum"), "{error}");

    let text = valid_profile_text().replace("\ton-demand\t", "\tbackground\t");
    let error = parse_core_entry_profiles(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid background_class enum"), "{error}");

    let text = format!(
        "{}example.com\tapi\tofficial-doc\thttps://example.com/docs\n",
        domain_tags_header()
    );
    let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
    assert!(error.contains("invalid purpose enum"), "{error}");

    for (columns, expected) in [
        (
            "443\tsctp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
            "invalid protocols enum",
        ),
        (
            "443\ttcp\tgaming\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
            "invalid purpose enum",
        ),
        (
            "443\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tblog\thttps://example.com/docs\n",
            "invalid source_type enum",
        ),
    ] {
        let text = format!("{}{}", port_metadata_header(), columns);
        let error = parse_port_metadata(&text).unwrap_err().to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn additive_lint_rejects_malformed_domain_suffixes_and_paths() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    for domain in [
        "example",
        "-bad-example.com",
        "bad..example.com",
        "bad_example.com",
        "*.example.com",
        "1.2.3.4",
    ] {
        let text = format!(
            "{}test-app\t{domain}\tsync\tofficial-doc\thttps://example.com/docs\n",
            expected_domains_header()
        );
        let error = parse_core_expected_domains(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("malformed domain suffix"),
            "{domain}: {error}"
        );
        let text = format!(
            "{}{domain}\tcloud-api\tofficial-doc\thttps://example.com/docs\n",
            domain_tags_header()
        );
        let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
        assert!(
            error.contains("malformed domain suffix"),
            "tag {domain}: {error}"
        );
    }
    for (os, path_value) in [
        ("windows", "C:/Program Files/Test App"),
        ("windows", "%TEMP%\\Test App"),
        ("windows", "C:\\Program Files\\..\\Test App"),
        ("linux", "opt/test-app"),
        ("linux", "/opt//test-app"),
        ("macos", "/Applications\\Test.app"),
    ] {
        let text = format!(
            "{}test-app\t{os}\t{path_value}\treal-install\tinstall:test-host\n",
            location_hints_header()
        );
        let error = parse_core_location_hints(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("malformed install folder"),
            "{os} {path_value}: {error}"
        );
    }
}

#[test]
fn additive_lint_rejects_duplicate_and_conflicting_facts() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let row = "test-app\texample.com\tsync\tofficial-doc\thttps://example.com/docs\n";
    let conflict = "test-app\texample.com\tapi\tofficial-doc\thttps://example.com/other\n";
    let text = format!("{}{}{}", expected_domains_header(), row, row);
    let error = parse_core_expected_domains(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicate expected-domain fact"), "{error}");
    let text = format!("{}{}{}", expected_domains_header(), row, conflict);
    let error = parse_core_expected_domains(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("conflicting purposes"), "{error}");

    let hint =
        "test-app\twindows\t%ProgramFiles%\\Test App\treal-install\tinstall:windows-test-host\n";
    let case_duplicate =
        "test-app\twindows\t%programfiles%\\test app\treal-install\tinstall:other-host\n";
    let text = format!("{}{}{}", location_hints_header(), hint, case_duplicate);
    let error = parse_core_location_hints(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicate location hint"), "{error}");

    let profile_row = valid_profile_text().lines().nth(1).unwrap().to_string();
    let text = format!("{}{}\n{}\n", profile_header(), profile_row, profile_row);
    let error = parse_core_entry_profiles(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("duplicate/conflicting profile facts"),
        "{error}"
    );

    let tag = "example.com\tcloud-api\tofficial-doc\thttps://example.com/docs\n";
    let text = format!("{}{}{}", domain_tags_header(), tag, tag);
    let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
    assert!(error.contains("duplicate domain-purpose tag"), "{error}");

    let rows = ["update", "cdn", "auth", "telemetry", "package-registry"]
        .into_iter()
        .map(|purpose| format!("example.com\t{purpose}\tofficial-doc\thttps://example.com/docs\n"))
        .collect::<String>();
    let text = format!("{}{}", domain_tags_header(), rows);
    let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
    assert!(error.contains("4-tag-per-suffix bound"), "{error}");
}

#[test]
fn if_blocked_lint_enforces_length_and_no_advice_boundary() {
    let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
    let long = "x".repeat(121);
    let text = valid_profile_text().replace("Synchronization stops.", &long);
    let error = parse_core_entry_profiles(&text, &names)
        .unwrap_err()
        .to_string();
    assert!(error.contains("1-120 characters"), "{error}");

    for advice in [
        "Use a different sync service.",
        "You should disable the application.",
        "Consider another product.",
    ] {
        let text = valid_profile_text().replace("Synchronization stops.", advice);
        let error = parse_core_entry_profiles(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("factual effect, not advice"),
            "{advice}: {error}"
        );
    }
}

#[test]
fn port_metadata_lint_rejects_bad_types_duplicates_and_advice() {
    for (port, expected) in [
        ("0", "integer from 1 through 65535"),
        ("65536", "integer from 1 through 65535"),
        ("https", "integer from 1 through 65535"),
    ] {
        let text = format!(
            "{}{port}\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
            port_metadata_header()
        );
        let error = parse_port_metadata(&text).unwrap_err().to_string();
        assert!(error.contains(expected), "{port}: {error}");
    }
    for (field, value) in [("cleartext", "yes"), ("usually_internal", "1")] {
        let cleartext = if field == "cleartext" { value } else { "false" };
        let internal = if field == "usually_internal" {
            value
        } else {
            "false"
        };
        let text = format!(
            "{}443\ttcp\tweb\t{cleartext}\t{internal}\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
            port_metadata_header()
        );
        let error = parse_port_metadata(&text).unwrap_err().to_string();
        assert!(error.contains("must be true or false"), "{field}: {error}");
    }
    let row = "443\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n";
    let text = format!("{}{}{}", port_metadata_header(), row, row);
    let error = parse_port_metadata(&text).unwrap_err().to_string();
    assert!(error.contains("duplicate port metadata row"), "{error}");

    let long_note = "x".repeat(121);
    for note in [
        "Use TLS for this service.",
        "This port is safe.",
        long_note.as_str(),
    ] {
        let text = format!(
            "{}443\ttcp\tweb\tfalse\tfalse\t{note}\tofficial-doc\thttps://example.com/docs\n",
            port_metadata_header()
        );
        let error = parse_port_metadata(&text).unwrap_err().to_string();
        assert!(
            error.contains("not advice")
                || error.contains("forbidden verdict/marketing word")
                || error.contains("1-120 characters"),
            "{note}: {error}"
        );
    }
}

#[test]
fn publisher_profile_lint_enforces_keys_sources_domains_purposes_and_duplicates() {
    for (row, expected) in [
        (
            "Example\tExample Corporation\thttps://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
            "publisher_key is not normalized",
        ),
        (
            "example\t\thttps://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
            "malformed canonical_name",
        ),
        (
            "example\tOther Publisher\thttps://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
            "canonical_name does not normalize to publisher_key",
        ),
        (
            "example\tExample\thttp://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
            "homepage_url must be a non-empty bounded https URL",
        ),
        (
            "example\tExample\thttps://example.com/\tlocalhost\tupdate\tofficial-doc\thttps://example.com/docs\n",
            "malformed domain suffix",
        ),
        (
            "example\tExample\thttps://example.com/\texample.com\tads\tofficial-doc\thttps://example.com/docs\n",
            "invalid purpose enum",
        ),
        (
            "example\tExample\thttps://example.com/\texample.com\tupdate\treal-install\tinstall:test-host\n",
            "publisher profiles require official-doc sources",
        ),
    ] {
        let text = format!("{}{row}", publisher_profile_header());
        let error = parse_publisher_profiles(&text).unwrap_err().to_string();
        assert!(error.contains(expected), "{row}: {error}");
    }

    let row = valid_publisher_profile_text()
        .lines()
        .nth(1)
        .unwrap()
        .to_string();
    let text = format!("{}{}\n{}\n", publisher_profile_header(), row, row);
    let error = parse_publisher_profiles(&text).unwrap_err().to_string();
    assert!(error.contains("duplicate publisher profile"), "{error}");
}

#[test]
fn production_publisher_profiles_have_required_count_and_official_sources() {
    let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root");
    let text =
        std::fs::read_to_string(workspace_root.join("catalog-sources/publisher-profile.tsv"))
            .expect("production publisher profile input");
    let rows = parse_publisher_profiles(&text).expect("production publisher profiles parse");
    assert!(
        rows.len() >= 80,
        "CAT09 requires at least 80 publisher profiles, found {}",
        rows.len()
    );
    assert!(
        rows.iter().all(|row| row.source_type == "official-doc"
            && row.source_ref.starts_with("https://")
            && row.homepage_url.starts_with("https://")),
        "every production publisher profile must use HTTPS official-document evidence"
    );
}

#[test]
fn production_port_metadata_has_exact_count_sources_and_flag_consistency() {
    let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root");
    let text = std::fs::read_to_string(workspace_root.join("catalog-sources/port-metadata.tsv"))
        .expect("production port metadata input");
    let rows = parse_port_metadata(&text).expect("production port metadata parses");
    assert_eq!(rows.len(), 120);
    assert_eq!(
        rows.iter().filter(|row| row.cleartext).count(),
        87,
        "cleartext baseline row count"
    );
    assert_eq!(
        rows.iter().filter(|row| row.usually_internal).count(),
        71,
        "usually-internal row count"
    );
    assert!(
        rows.iter()
            .all(|row| row.source_type == "official-doc" && row.source_ref.starts_with("https://")),
        "every production row must be HTTPS official-doc sourced"
    );
    let by_port = rows
        .iter()
        .map(|row| (row.port, row))
        .collect::<HashMap<_, _>>();
    for (clear_port, encrypted_port) in [
        (20, 989),
        (21, 990),
        (53, 853),
        (80, 443),
        (110, 995),
        (143, 993),
        (389, 636),
        (587, 465),
        (1883, 8883),
        (2375, 2376),
        (3268, 3269),
        (5060, 5061),
        (5672, 5671),
        (5985, 5986),
        (6667, 6697),
    ] {
        let clear = by_port.get(&clear_port).expect("cleartext counterpart row");
        let encrypted = by_port
            .get(&encrypted_port)
            .expect("encrypted counterpart row");
        assert!(
            clear.cleartext,
            "port {clear_port} cleartext baseline drifted"
        );
        assert!(
            !encrypted.cleartext,
            "port {encrypted_port} encrypted-transport flag drifted"
        );
    }
    for port in [67, 135, 445, 2049, 2375, 3389, 5432, 5986, 6443, 9100] {
        assert!(
            by_port
                .get(&port)
                .expect("internal boundary row")
                .usually_internal,
            "port {port} usually-internal boundary drifted"
        );
    }
    for port in [20, 25, 53, 80, 123, 443, 6881, 9418, 51820] {
        assert!(
            !by_port
                .get(&port)
                .expect("external boundary row")
                .usually_internal,
            "port {port} usually-internal boundary drifted"
        );
    }
}

#[test]
fn schema_six_builder_tables_and_metadata_are_created() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    assert!(catalog_table_exists(&conn, "entry_expected_domains").unwrap());
    assert!(catalog_table_exists(&conn, "entry_location_hints").unwrap());
    assert!(catalog_table_exists(&conn, "entry_profile").unwrap());
    assert!(catalog_table_exists(&conn, "domain_purpose_tags").unwrap());
    assert!(catalog_table_exists(&conn, "port_metadata").unwrap());
    assert!(catalog_table_exists(&conn, "publisher_profile").unwrap());
    let composite_indexes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_identifier_type_value_protocol'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(composite_indexes, 1);
    let redundant_prefix_indexes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_identifier_type_value'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(redundant_prefix_indexes, 0);
    write_meta(&conn).expect("metadata");
    let schema: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(schema, "6");
}

#[test]
fn schema_six_additive_constraints_and_checksum_are_active() {
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    let empty_checksum = catalog_content_checksum(&conn).expect("empty checksum");
    conn.execute(
        "INSERT INTO port_metadata VALUES (443,'tcp','web',0,0,'HTTPS uses encrypted transport.','official-doc','https://example.com/docs')",
        [],
    )
    .expect("valid port metadata row");
    let with_port_checksum = catalog_content_checksum(&conn).expect("port checksum");
    assert_ne!(empty_checksum, with_port_checksum);
    for sql in [
        "INSERT INTO port_metadata VALUES (444,'sctp','web',0,0,'A factual note.','official-doc','https://example.com/docs')",
        "INSERT INTO port_metadata VALUES (445,'tcp','gaming',0,0,'A factual note.','official-doc','https://example.com/docs')",
        "INSERT INTO port_metadata VALUES (446,'tcp','web',2,0,'A factual note.','official-doc','https://example.com/docs')",
        "INSERT INTO port_metadata VALUES (447,'tcp','web',0,2,'A factual note.','official-doc','https://example.com/docs')",
        "INSERT INTO port_metadata VALUES (443,'tcp','web',0,0,'A factual note.','official-doc','https://example.com/docs')",
    ] {
        assert!(conn.execute(sql, []).is_err(), "constraint accepted: {sql}");
    }

    let before_publisher_checksum = with_port_checksum;
    conn.execute(
        "INSERT INTO publisher_profile VALUES ('example','Example Corporation','https://example.com/','example.com','update','official-doc','https://example.com/docs')",
        [],
    )
    .expect("valid publisher profile row");
    let with_publisher_checksum =
        catalog_content_checksum(&conn).expect("publisher profile checksum");
    assert_ne!(before_publisher_checksum, with_publisher_checksum);
    for sql in [
        "INSERT INTO publisher_profile VALUES ('example','Example Corporation','https://example.com/','example.org','update','official-doc','https://example.com/docs')",
        "INSERT INTO publisher_profile VALUES ('other','Other','https://example.com/','example.org','gaming','official-doc','https://example.com/docs')",
        "INSERT INTO publisher_profile VALUES ('other','Other','https://example.com/','example.org','update','real-install','install:test-host')",
    ] {
        assert!(conn.execute(sql, []).is_err(), "constraint accepted: {sql}");
    }
}

fn additive_import_source_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "spacenetmon-additive-catalog-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("additive test source dir");
    std::fs::write(dir.join("core-entries.tsv"), valid_entries_text()).unwrap();
    std::fs::write(dir.join("core-identifiers.tsv"), valid_identifiers_text()).unwrap();
    std::fs::write(
        dir.join("core-process-aliases.tsv"),
        "alias\tentry_name\tplatform\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("core-expected-domains.tsv"),
        valid_expected_domains_text(),
    )
    .unwrap();
    std::fs::write(
        dir.join("core-location-hints.tsv"),
        valid_location_hints_text(),
    )
    .unwrap();
    std::fs::write(dir.join("core-entry-profile.tsv"), valid_profile_text()).unwrap();
    std::fs::write(
        dir.join("domain-purpose-tags.tsv"),
        valid_domain_tags_text(),
    )
    .unwrap();
    std::fs::write(dir.join("port-metadata.tsv"), valid_port_metadata_text()).unwrap();
    std::fs::write(
        dir.join("publisher-profile.tsv"),
        valid_publisher_profile_text(),
    )
    .unwrap();
    std::fs::write(
        dir.join("core-related.tsv"),
        "entry_name\trelation\trelated_entry_name\n",
    )
    .unwrap();
    dir
}

#[test]
fn additive_rows_import_into_schema_six_tables() {
    let dir = additive_import_source_dir();
    let conn = Connection::open_in_memory().expect("memory db");
    create_schema(&conn).expect("schema");
    let icons = HashSet::from(["brand/example".to_string()]);
    let core_import = import_core_entries(&conn, &dir, &icons).expect("import additive rows");
    let stats = core_import.stats;
    assert_eq!(stats.expected_domains, 1);
    assert_eq!(stats.location_hints, 1);
    assert_eq!(stats.profiles, 1);
    assert_eq!(stats.domain_tags, 1);
    assert_eq!(stats.port_metadata, 1);
    assert_eq!(stats.publisher_profiles, 1);
    assert_eq!(stats.relations, 0);
    let domain: (String, String, String) = conn
        .query_row(
            "SELECT domain_suffix,purpose,source_ref FROM entry_expected_domains",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        domain,
        (
            "example.com".to_string(),
            "sync".to_string(),
            "https://example.com/docs".to_string()
        )
    );
    let profile: (String, String, i64) = conn
        .query_row(
            "SELECT if_blocked,background_class,dual_use FROM entry_profile",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        profile,
        (
            "Synchronization stops.".to_string(),
            "on-demand".to_string(),
            1
        )
    );
    let tag: (String, String, String) = conn
        .query_row(
            "SELECT domain_suffix,purpose,source_ref FROM domain_purpose_tags",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        tag,
        (
            "example.com".to_string(),
            "cloud-api".to_string(),
            "https://example.com/docs".to_string()
        )
    );
    let port: (i64, String, String, i64, i64, String) = conn
        .query_row(
            "SELECT port,protocols,purpose,cleartext,usually_internal,source_ref FROM port_metadata",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        port,
        (
            443,
            "tcp+udp".to_string(),
            "web".to_string(),
            0,
            0,
            "https://example.com/docs".to_string()
        )
    );
    let publisher: (String, String, String, String) = conn
        .query_row(
            "SELECT publisher_key,canonical_name,domain_suffix,purpose FROM publisher_profile",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        publisher,
        (
            "example".to_string(),
            "Example Corporation".to_string(),
            "example.com".to_string(),
            "update".to_string()
        )
    );
    drop(conn);
    let _ = std::fs::remove_dir_all(dir);
}
