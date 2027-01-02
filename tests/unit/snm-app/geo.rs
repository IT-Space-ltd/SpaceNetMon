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
