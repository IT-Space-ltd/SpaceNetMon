use super::*;

fn metadata() -> AppMetadata {
    AppMetadata {
        display_name: "Example".into(),
        publisher: "Publisher".into(),
        version: "1.0".into(),
        description: "Description".into(),
        copyright: "Copyright".into(),
        category_hint: "other".into(),
        origin: AppMetadataOrigin::LinuxDesktop,
    }
}

fn temp_root(name: &str) -> std::path::PathBuf {
    let unique = format!(
        "snm-app-metadata-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    std::env::temp_dir().join(unique)
}

#[test]
fn hostile_text_is_sanitized_collapsed_and_capped() {
    let hostile = format!(" A\u{202e}\u{0007}very\tlong\n{} ", "x".repeat(10_000));
    let cleaned = sanitize_metadata_text(&hostile, 80);
    assert_eq!(cleaned.chars().count(), 80);
    assert!(!cleaned.chars().any(|ch| ch.is_control()));
    assert!(!cleaned.contains('\u{202e}'));
    assert!(!cleaned.contains("  "));
    assert!(cleaned.starts_with("Avery long"));
    assert_eq!(sanitize_metadata_text("a\r\nb\tc", 80), "a b c");
}

#[test]
fn category_hints_map_only_to_controlled_categories() {
    assert_eq!(
        map_category_hint("public.app-category.productivity"),
        "productivity"
    );
    assert_eq!(
        map_category_hint("public.app-category.developer-tools"),
        "development"
    );
    assert_eq!(map_category_hint("Network;Utility;"), "networking");
    assert_eq!(map_category_hint("totally-invented"), "other");
}

fn write_fake_bundle(root: &Path, plist: &[u8]) -> String {
    let contents = root.join("Example.app").join("Contents");
    let macos = contents.join("MacOS");
    std::fs::create_dir_all(&macos).expect("create fake bundle");
    let exe = macos.join("Example");
    std::fs::write(&exe, b"#!/bin/sh\n").expect("write fake executable");
    std::fs::write(contents.join("Info.plist"), plist).expect("write fake plist");
    exe.to_string_lossy().into_owned()
}

#[test]
fn fake_xml_plist_reads_required_fields() {
    let root = temp_root("xml-plist");
    let exe = write_fake_bundle(
        &root,
        br#"<?xml version="1.0"?><plist><dict>
<key>CFBundleDisplayName</key><string>Example App</string>
<key>CFBundleShortVersionString</key><string>2.3</string>
<key>NSHumanReadableCopyright</key><string>Copyright Example</string>
<key>LSApplicationCategoryType</key><string>public.app-category.productivity</string>
</dict></plist>"#,
    );
    let metadata = read_macos_app_metadata(&exe).expect("xml metadata");
    assert_eq!(metadata.display_name, "Example App");
    assert_eq!(metadata.version, "2.3");
    assert_eq!(metadata.copyright, "Copyright Example");
    assert_eq!(metadata.category_hint, "productivity");
    assert_eq!(metadata.origin, AppMetadataOrigin::MacosPlist);
    assert!(metadata.publisher.is_empty());
    let _ = std::fs::remove_dir_all(root);
}

fn binary_plist_fixture(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut objects = Vec::<Vec<u8>>::new();
    let mut key_refs = Vec::new();
    let mut value_refs = Vec::new();
    let ascii = |value: &str| {
        assert!(value.len() < 256);
        let mut object = if value.len() < 15 {
            vec![0x50 | value.len() as u8]
        } else {
            vec![0x5f, 0x10, value.len() as u8]
        };
        object.extend_from_slice(value.as_bytes());
        object
    };
    for (key, value) in entries {
        key_refs.push((objects.len() + 1) as u8);
        objects.push(ascii(key));
        value_refs.push((objects.len() + 1) as u8);
        objects.push(ascii(value));
    }
    let mut dict = vec![0xd0 | entries.len() as u8];
    dict.extend_from_slice(&key_refs);
    dict.extend_from_slice(&value_refs);
    let all = std::iter::once(dict).chain(objects).collect::<Vec<_>>();
    let mut output = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in &all {
        offsets.push(output.len() as u8);
        output.extend_from_slice(object);
    }
    let offset_table = output.len() as u64;
    output.extend_from_slice(&offsets);
    output.extend_from_slice(&[0; 6]);
    output.push(1);
    output.push(1);
    output.extend_from_slice(&(all.len() as u64).to_be_bytes());
    output.extend_from_slice(&0_u64.to_be_bytes());
    output.extend_from_slice(&offset_table.to_be_bytes());
    output
}

#[test]
fn fake_binary_plist_reads_required_fields_without_a_new_dependency() {
    let plist = binary_plist_fixture(&[
        ("CFBundleName", "Binary App"),
        ("CFBundleShortVersionString", "4.5"),
        ("NSHumanReadableCopyright", "Copyright Bin"),
        ("LSApplicationCategoryType", "public.app-category.utilities"),
    ]);
    let root = temp_root("binary-plist");
    let exe = write_fake_bundle(&root, &plist);
    let metadata = read_macos_app_metadata(&exe).expect("binary plist metadata");
    assert_eq!(metadata.display_name, "Binary App");
    assert_eq!(metadata.version, "4.5");
    assert_eq!(metadata.copyright, "Copyright Bin");
    assert_eq!(metadata.category_hint, "system-management");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn malformed_or_cyclic_binary_plists_are_rejected() {
    assert!(binary_plist_string_value(b"bplist00", "CFBundleName").is_none());
    assert!(binary_plist_string_value(&[0xff; 64], "CFBundleName").is_none());
    let mut cyclic = binary_plist_fixture(&[("CFBundleName", "Cycle")]);
    cyclic[10] = 0;
    assert!(binary_plist_string_value(&cyclic, "CFBundleName").is_none());
}

#[test]
fn hostile_xml_plist_strings_are_cleaned_and_capped() {
    let hostile = format!("Bad\u{202e}\u{0007}{}", "x".repeat(10_000));
    let plist = format!(
        "<plist><dict><key>CFBundleName</key><string>{hostile}</string><key>NSHumanReadableCopyright</key><string>{hostile}</string></dict></plist>"
    );
    let root = temp_root("hostile-xml-plist");
    let exe = write_fake_bundle(&root, plist.as_bytes());
    let metadata = read_macos_app_metadata(&exe).expect("hostile xml metadata");
    assert_eq!(metadata.display_name.chars().count(), 80);
    assert_eq!(metadata.copyright.chars().count(), 120);
    assert!(!metadata.display_name.contains('\u{202e}'));
    assert!(!metadata.copyright.chars().any(|ch| ch.is_control()));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn oversized_plist_is_refused_before_reading() {
    let root = temp_root("oversized-plist");
    let oversized = vec![b'x'; PLIST_READ_CAP_BYTES + 1];
    let exe = write_fake_bundle(&root, &oversized);
    assert!(read_macos_app_metadata(&exe).is_none());
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn plist_symlink_escaping_the_bundle_is_refused() {
    use std::os::unix::fs::symlink;
    let root = temp_root("plist-escape");
    let contents = root.join("Example.app").join("Contents");
    let macos = contents.join("MacOS");
    std::fs::create_dir_all(&macos).expect("create fake bundle");
    let exe = macos.join("Example");
    std::fs::write(&exe, b"x").expect("write exe");
    let outside = root.join("outside.plist");
    std::fs::write(
        &outside,
        b"<plist><dict><key>CFBundleName</key><string>Escape</string></dict></plist>",
    )
    .expect("write outside");
    symlink(&outside, contents.join("Info.plist")).expect("symlink plist");
    assert!(read_macos_app_metadata(exe.to_str().expect("utf8 path")).is_none());
    let _ = std::fs::remove_dir_all(root);
}

fn utf16z(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

fn version_block(
    key: &str,
    value_type: u16,
    value: &[u8],
    value_len: u16,
    children: Vec<u8>,
) -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(&0_u16.to_le_bytes());
    block.extend_from_slice(&value_len.to_le_bytes());
    block.extend_from_slice(&value_type.to_le_bytes());
    for unit in key.encode_utf16().chain(std::iter::once(0)) {
        block.extend_from_slice(&unit.to_le_bytes());
    }
    pad4(&mut block);
    block.extend_from_slice(value);
    pad4(&mut block);
    block.extend_from_slice(&children);
    let length = block.len() as u16;
    block[0..2].copy_from_slice(&length.to_le_bytes());
    block
}

fn joined_blocks(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut joined = Vec::new();
    for block in blocks {
        joined.extend_from_slice(&block);
        pad4(&mut joined);
    }
    joined
}

fn fake_version_resource(strings: &[(&str, &str)]) -> Vec<u8> {
    let entries = strings
        .iter()
        .map(|(key, value)| {
            let encoded = utf16z(value);
            version_block(
                key,
                1,
                &encoded,
                (value.encode_utf16().count() + 1) as u16,
                Vec::new(),
            )
        })
        .collect::<Vec<_>>();
    let table = version_block("040904b0", 1, &[], 0, joined_blocks(entries));
    let string_file_info = version_block("StringFileInfo", 1, &[], 0, table);
    let translation = 0x04b0_0409_u32.to_le_bytes();
    let var = version_block("Translation", 0, &translation, 4, Vec::new());
    let var_file_info = version_block("VarFileInfo", 1, &[], 0, var);
    let fixed = vec![0_u8; 52];
    version_block(
        "VS_VERSION_INFO",
        0,
        &fixed,
        52,
        joined_blocks(vec![string_file_info, var_file_info]),
    )
}

#[test]
fn fake_windows_version_resource_reads_required_strings() {
    let bytes = fake_version_resource(&[
        ("FileDescription", "Example binary"),
        ("ProductName", "Example Product"),
        ("CompanyName", "Example Publisher"),
        ("ProductVersion", "7.8"),
        ("LegalCopyright", "Copyright Example"),
    ]);
    let parsed = parse_windows_version_resource(&bytes).expect("version strings");
    assert_eq!(parsed.file_description, "Example binary");
    assert_eq!(parsed.product_name, "Example Product");
    assert_eq!(parsed.company_name, "Example Publisher");
    assert_eq!(parsed.product_version, "7.8");
    assert_eq!(parsed.legal_copyright, "Copyright Example");
}

#[test]
fn truncated_version_resources_are_rejected() {
    let bytes = fake_version_resource(&[("ProductName", "Example")]);
    assert!(parse_windows_version_resource(&bytes[..bytes.len() / 2]).is_none());
    let mut corrupted = bytes.clone();
    corrupted[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(parse_windows_version_resource(&corrupted).is_none());
}

#[test]
fn version_resource_hostile_strings_are_sanitized_through_finalize() {
    let hostile = format!("Bad\u{202e}\u{0001}{}", "x".repeat(10_000));
    let bytes = fake_version_resource(&[
        ("FileDescription", hostile.as_str()),
        ("ProductName", hostile.as_str()),
        ("CompanyName", hostile.as_str()),
    ]);
    let parsed = parse_windows_version_resource(&bytes).expect("version strings");
    let metadata = finalize_metadata(
        &parsed.product_name,
        &parsed.company_name,
        "",
        &parsed.file_description,
        "",
        "",
        AppMetadataOrigin::WindowsVersionInfo,
    )
    .expect("metadata");
    assert_eq!(metadata.display_name.chars().count(), 80);
    assert_eq!(metadata.publisher.chars().count(), 80);
    assert_eq!(metadata.description.chars().count(), 240);
    assert!(!metadata.display_name.contains('\u{202e}'));
    assert!(!metadata.description.chars().any(|ch| ch.is_control()));
}

#[test]
fn metadata_cache_uses_path_mtime_and_size_and_stays_bounded() {
    let root = temp_root("cache");
    std::fs::create_dir_all(&root).expect("cache root");
    let file = root.join("example");
    std::fs::write(&file, b"a").expect("write initial");
    let path = file.to_string_lossy().into_owned();
    let mut cache = MetadataReadCache::new(2);
    let mut reads = 0_usize;
    let first = cache.get_or_read(&path, |_| {
        reads += 1;
        Some(metadata())
    });
    assert!(first.is_some());
    let second = cache.get_or_read(&path, |_| {
        reads += 1;
        None
    });
    assert!(second.is_some());
    assert_eq!(reads, 1);
    std::fs::write(&file, b"bb").expect("write changed size");
    let third = cache.get_or_read(&path, |_| {
        reads += 1;
        None
    });
    assert!(third.is_none());
    assert_eq!(reads, 2);
    cache.entries.insert(
        "/other".to_string(),
        MetadataCacheEntry {
            mtime_unix_nanos: 0,
            size: 0,
            inserted: Instant::now(),
            result: None,
        },
    );
    cache.entries.insert(
        "/third".to_string(),
        MetadataCacheEntry {
            mtime_unix_nanos: 0,
            size: 0,
            inserted: Instant::now(),
            result: None,
        },
    );
    assert!(cache.len() <= 2);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn worker_queue_is_deduplicated_invalid_path_aware_and_bounded() {
    let mut state = MetadataWorkerState::default();
    assert_eq!(
        state.push("relative/path"),
        MetadataSubmitOutcome::InvalidPath
    );
    assert_eq!(state.push("/tmp/one"), MetadataSubmitOutcome::Queued);
    assert_eq!(state.push("/tmp/one"), MetadataSubmitOutcome::Duplicate);
    for index in 1..METADATA_QUEUE_LIMIT {
        assert_eq!(
            state.push(&format!("/tmp/item-{index}")),
            MetadataSubmitOutcome::Queued
        );
    }
    assert_eq!(state.push("/tmp/overflow"), MetadataSubmitOutcome::Full);
    assert_eq!(state.queue.len(), METADATA_QUEUE_LIMIT);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_desktop_entry_metadata_is_sanitized_and_category_mapped() {
    let hostile = format!("Desk\u{202e}top\u{0002}{}", "x".repeat(10_000));
    let entry = crate::icons::LinuxDesktopEntryMetadata {
        name: hostile.clone(),
        generic_name: "Generic fallback".into(),
        comment: hostile,
        categories: "Network;Utility;".into(),
    };
    let metadata = linux_metadata_from_desktop_entry(&entry).expect("desktop metadata");
    assert_eq!(metadata.display_name.chars().count(), 80);
    assert_eq!(metadata.description.chars().count(), 240);
    assert!(!metadata.display_name.contains('\u{202e}'));
    assert!(!metadata.description.chars().any(|ch| ch.is_control()));
    assert_eq!(metadata.category_hint, "networking");
    assert_eq!(metadata.origin, AppMetadataOrigin::LinuxDesktop);
}

#[cfg(target_os = "linux")]
#[test]
fn warm_linux_metadata_reads_measure_below_twenty_milliseconds_per_app() {
    // Build the shared desktop-entry index outside the measurement; it is
    // process-local one-time input shared with the icon pipeline.
    let _ = read_app_metadata("/definitely/not/a-real-spacenetmon-metadata-probe");
    let start = Instant::now();
    const READS: usize = 32;
    for _ in 0..READS {
        let _ = read_app_metadata("/definitely/not/a-real-spacenetmon-metadata-probe");
    }
    let elapsed = start.elapsed();
    eprintln!(
        "CB03 Linux metadata warm read evidence: {READS} reads in {:?} ({:?}/read)",
        elapsed,
        elapsed / READS as u32
    );
    assert!(elapsed < Duration::from_millis(20 * READS as u64));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "performance benchmark evidence; run serially in the final gate"]
fn linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app() {
    // Prime the shared desktop-entry scan outside the measured samples,
    // then use distinct real probe files so every read is a metadata-cache
    // miss. This is the same read wrapper used by the asynchronous worker.
    let _ = read_app_metadata("/definitely/not/a-real-spacenetmon-metadata-prime");
    let root = temp_root("cache-miss-budget");
    std::fs::create_dir_all(&root).expect("create metadata budget probe directory");
    let mut timings = Vec::new();
    for index in 0..64 {
        let path = root.join(format!("snm-metadata-probe-{index}"));
        std::fs::write(&path, b"").expect("create metadata budget probe executable");
        let path = path.to_string_lossy().into_owned();
        let start = Instant::now();
        assert!(read_app_metadata_cached(&path).is_none());
        timings.push(start.elapsed());
    }
    let _ = std::fs::remove_dir_all(&root);
    timings.sort();
    let p50 = timings[timings.len() / 2];
    let p95_index = (timings.len() * 95).div_ceil(100) - 1;
    let p95 = timings[p95_index];
    let maximum = timings[timings.len() - 1];
    let over_budget = timings
        .iter()
        .filter(|timing| **timing >= Duration::from_millis(20))
        .count();
    println!(
        "CB06 Linux metadata worker cache-miss evidence (shared desktop scan pre-warmed): {} samples, p50 {:?}, p95 {:?}, max {:?}, over_20ms={}",
        timings.len(),
        p50,
        p95,
        maximum,
        over_budget
    );
    assert!(
        p95 < Duration::from_millis(20),
        "metadata worker cache-miss p95 was {p95:?}"
    );
}

#[test]
fn metadata_origin_names_and_process_wide_negative_cache_are_explicit() {
    assert_eq!(AppMetadataOrigin::MacosPlist.as_str(), "macos_plist");
    assert_eq!(
        AppMetadataOrigin::WindowsVersionInfo.as_str(),
        "windows_version_info"
    );
    assert_eq!(AppMetadataOrigin::LinuxDesktop.as_str(), "linux_desktop");

    let missing = std::env::temp_dir().join(format!(
        "spacenetmon-metadata-missing-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::write(&missing, b"probe without metadata").expect("write metadata probe");
    let path = missing.to_string_lossy().into_owned();
    assert!(read_app_metadata_cached(&path).is_none());
    assert_eq!(cached_metadata_for_path(&path), Some(None));
    assert_eq!(cached_metadata_for_path("relative/path"), None);
    let _ = std::fs::remove_file(&missing);
}

#[test]
fn metadata_worker_receives_submitted_absolute_path_and_reports_read_result() {
    let (sender, receiver) = crossbeam_channel::unbounded();
    let submitter = start_metadata_worker(sender).expect("metadata worker starts");
    let root = temp_root("worker-live");
    std::fs::create_dir_all(&root).expect("create worker probe directory");
    let file = root.join("worker-probe");
    std::fs::write(&file, b"probe").expect("write worker probe");
    let path = file.to_string_lossy().into_owned();
    assert_eq!(submitter.submit(&path), MetadataSubmitOutcome::Queued);
    let result = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("metadata worker result");
    assert_eq!(result.path, path);
    assert!(result.metadata.is_none());
    let _ = std::fs::remove_dir_all(root);
}
