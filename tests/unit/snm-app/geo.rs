#[test]
#[ignore]
fn downloads_dbip_databases() {
    let message = super::download_dbip_databases().expect("download should succeed");
    eprintln!("{message}");
    let geo = super::GeoResolver::load_default();
    assert!(geo.country_available());
    assert!(geo.asn_available());
}
#[test]
fn geo_resolver_is_thread_shareable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<super::GeoResolver>();
}

#[test]
fn write_file_replacing_writes_new_contents_and_replaces_existing_file() {
    let directory =
        std::env::temp_dir().join(format!("spacenetmon-geo-write-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("create temporary test directory");
    let destination = directory.join("dbip-country-lite.mmdb");
    let previous_inode = directory.join("previous-inode.mmdb");
    std::fs::write(&destination, b"old").expect("write original test file");
    std::fs::hard_link(&destination, &previous_inode).expect("hard-link original test file");
    super::write_file_replacing(&destination, |file| {
        use std::io::Write;
        file.write_all(b"new-geo-data")
            .map_err(|err| err.to_string())
    })
    .expect("replace test file");
    assert_eq!(
        std::fs::read(&destination).expect("read replaced test file"),
        b"new-geo-data"
    );
    assert_eq!(
        std::fs::read(&previous_inode).expect("read previous inode test file"),
        b"old",
        "replacement must not modify the previously mapped file object in place",
    );
    assert_eq!(
        std::fs::read_dir(&directory)
            .expect("list test directory")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .count(),
        0,
        "temporary replacement files must be cleaned up",
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn empty_geo_resolver_and_invalid_input_are_explicit_no_lookup_states() {
    let geo = super::GeoResolver::empty();
    assert!(!geo.country_available());
    assert!(!geo.asn_available());
    assert!(geo.country_database_path().is_none());
    assert_eq!(geo.country_code("192.0.2.1"), None);
    assert_eq!(geo.country_code("not-an-ip"), None);
    let info = geo.lookup("not-an-ip");
    assert!(info.country_code.is_empty());
    assert!(info.country_name.is_empty());
    assert!(info.asn_org.is_empty());
    let info = geo.lookup("192.0.2.1");
    assert!(info.country_code.is_empty());
    assert!(info.asn_org.is_empty());
}

#[test]
fn geo_paths_month_candidates_and_open_first_missing_are_deterministic() {
    let months = super::current_and_previous_month();
    assert_eq!(months.len(), 2);
    assert_ne!(months[0], months[1]);
    assert!((1..=12).contains(&months[0].1));
    assert!((1..=12).contains(&months[1].1));

    let missing = std::env::temp_dir().join(format!(
        "spacenetmon-geo-missing-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    assert!(super::open_first(&missing, &["none.mmdb"]).is_none());
    let geo_dir = super::geo_dir();
    assert!(geo_dir.is_absolute() || geo_dir == std::path::Path::new("."));
}

#[test]
fn write_file_replacing_cleans_failed_writes_and_replaces_completed_files() {
    let directory = std::env::temp_dir().join(format!(
        "spacenetmon-geo-error-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).expect("create temporary directory");
    let destination = directory.join("country.mmdb");
    let err = super::write_file_replacing(&destination, |_file| {
        Err::<(), String>("write failed".to_string())
    })
    .expect_err("writer error is propagated");
    assert_eq!(err, "write failed");
    assert!(!destination.exists());
    assert_eq!(
        std::fs::read_dir(&directory)
            .expect("list directory")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .count(),
        0
    );

    let temporary = directory.join("temporary.mmdb");
    std::fs::write(&temporary, b"replacement").expect("write temporary");
    super::replace_completed_file(&temporary, &destination).expect("replace completed file");
    assert!(!temporary.exists());
    assert_eq!(
        std::fs::read(&destination).expect("read destination"),
        b"replacement"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn import_rejects_unclassifiable_names_before_touching_geo_directory() {
    let err = super::import_mmdb(std::path::Path::new("network-data.mmdb"))
        .expect_err("unclassifiable MMDB names are rejected");
    assert!(err.contains("include 'asn' or 'country'"));
}
