use super::*;

fn visible_pixels(image: &Image) -> usize {
    image
        .to_rgba8()
        .expect("generated icon should be rasterizable")
        .as_slice()
        .iter()
        .filter(|pixel| pixel.a > 20)
        .count()
}

fn same_pixels(left: &Image, right: &Image) -> bool {
    left.to_rgba8().expect("left pixels").as_slice()
        == right.to_rgba8().expect("right pixels").as_slice()
}

#[test]
fn optional_image_cache_evicts_lru_and_expires_negative_entries() {
    let mut cache = OptionalImageCache::new(2);
    cache.insert("positive", Some(Image::default()));
    cache.insert("negative", None);
    assert!(matches!(cache.get("positive"), Some(Some(_))));
    cache.insert("new", Some(Image::default()));
    assert!(matches!(cache.get("positive"), Some(Some(_))));
    assert_eq!(cache.entries.len(), 2);
    assert!(cache.get("negative").is_none());

    let mut expiry_cache = OptionalImageCache::new(2);
    expiry_cache.negative_ttl = Duration::ZERO;
    expiry_cache.insert("missing", None);
    assert!(expiry_cache.get("missing").is_none());
    assert!(!expiry_cache.entries.contains_key("missing"));
}

#[test]
fn fallback_tiles_are_non_empty_and_deterministic() {
    let first = letter_tile_icon("firefox");
    let second = letter_tile_icon("firefox");
    assert_eq!(first.size().width, ICON_SOURCE_SIZE);
    assert_eq!(first.size().height, ICON_SOURCE_SIZE);
    assert!(visible_pixels(&first) > 1_000);
    assert_eq!(fallback_letter("firefox"), 'F');
    assert_eq!(fallback_letter(" systemd"), 'S');
    assert_eq!(fallback_letter("---"), '?');
    assert_eq!(
        first.to_rgba8().expect("first pixels").as_slice(),
        second.to_rgba8().expect("second pixels").as_slice()
    );
}

#[test]
fn globe_icon_is_non_empty() {
    let globe = globe_icon();
    assert_eq!(globe.size().width, ICON_SOURCE_SIZE);
    assert!(visible_pixels(&globe) > 1_000);
}

#[test]
fn system_icon_is_non_empty() {
    let system = system_pc_icon();
    assert_eq!(system.size().width, ICON_SOURCE_SIZE);
    assert!(visible_pixels(&system) > 1_000);
}

#[test]
fn default_image_is_rejected_as_empty() {
    assert!(non_empty_image(Image::default()).is_none());
    assert!(non_empty_image(letter_tile_icon("valid")).is_some());
}

#[test]
fn cache_key_uses_executable_bundle_package_and_service_identity() {
    let exe_key = cache_key("Display Name", "/opt/example/bin/example");
    assert!(exe_key.starts_with("exe=/opt/example/bin/example"));
    assert!(!exe_key.contains("display name"));
    let bundle_key = cache_key(
        "Example",
        "/Applications/Example.app/Contents/MacOS/Example",
    );
    assert!(bundle_key.contains("exe=/Applications/Example.app/Contents/MacOS/Example"));
    assert!(bundle_key.contains("bundle=/Applications/Example.app"));
    let package_key = cache_key(
        "Store app",
        "C:\\Program Files\\WindowsApps\\Vendor.App_1.0_x64__abcdef\\App.exe",
    );
    assert!(package_key.contains("package=vendor.app_1.0_x64__abcdef"));
    let service_key = cache_key("sshd (system service)", "");
    assert_eq!(service_key, "service=sshd");
    let hinted = cache_key_with_service("Service host", "", Some("CDPUserSvc_1a2b3c"));
    assert_eq!(hinted, "service=cdpusersvc");
    let category_hinted = cache_key_with_hints(
        "Example",
        "/opt/example/bin/example",
        &IconLookupHints {
            catalog_icon: None,
            category: Some("web-browser".into()),
            service_name: None,
            preferences: IconPreferences::default(),
        },
    );
    assert_ne!(category_hinted, exe_key);
    assert!(category_hinted.contains("category=web-browser"));
    let mut preference_hints = IconLookupHints {
        catalog_icon: Some("brand/example".into()),
        category: Some("web-browser".into()),
        service_name: None,
        preferences: IconPreferences {
            prefer_builtin: true,
            show_brand_logos: false,
        },
    };
    let preference_key =
        cache_key_with_hints("Example", "/opt/example/bin/example", &preference_hints);
    assert!(preference_key.contains("pack=brand/example"));
    assert!(preference_key.contains("builtin-first"));
    assert!(preference_key.contains("glyphs-only"));
    preference_hints.preferences = IconPreferences::default();
    assert_ne!(
        cache_key_with_hints("Example", "/opt/example/bin/example", &preference_hints),
        preference_key
    );
}

#[test]
fn resolution_order_honors_platform_brand_builtin_and_fallbacks() {
    let platform = letter_tile_icon("platform-choice");
    let bundled = letter_tile_icon("bundled-choice");
    let bundled_called = std::cell::Cell::new(false);
    let outcome = resolve_ordered_icon(
        || IconResolution::Ready(Some(platform.clone())),
        || {
            bundled_called.set(true);
            Some(bundled.clone())
        },
        false,
    );
    assert!(matches!(outcome, OrderedIconResolution::Platform(_)));
    assert!(!bundled_called.get());

    let outcome = resolve_ordered_icon(
        || IconResolution::Ready(Some(platform.clone())),
        || Some(bundled.clone()),
        true,
    );
    assert!(matches!(outcome, OrderedIconResolution::Bundled(_)));

    let outcome = resolve_ordered_icon(
        || IconResolution::Ready(None),
        || Some(bundled.clone()),
        false,
    );
    assert!(matches!(outcome, OrderedIconResolution::Bundled(_)));

    let outcome = resolve_ordered_icon(
        || IconResolution::Ready(Some(platform.clone())),
        || None,
        true,
    );
    assert!(matches!(outcome, OrderedIconResolution::Platform(_)));

    let outcome = resolve_ordered_icon(|| IconResolution::Ready(None), || None, true);
    assert!(matches!(outcome, OrderedIconResolution::NoIcon));

    let bundled_called = std::cell::Cell::new(false);
    let outcome = resolve_ordered_icon(
        || IconResolution::Pending,
        || {
            bundled_called.set(true);
            Some(bundled.clone())
        },
        true,
    );
    assert!(matches!(outcome, OrderedIconResolution::Pending));
    assert!(!bundled_called.get());
}

#[test]
fn bundled_hint_uses_catalog_brand_before_category_and_honors_brand_toggle() {
    let brand = load_bundled_icon("brand/firefoxbrowser").expect("Firefox brand in pack");
    let browser_glyph = load_bundled_icon("glyph/browser").expect("browser glyph in pack");
    let mut hints = IconLookupHints {
        catalog_icon: Some("brand/firefoxbrowser".into()),
        category: Some("web-browser".into()),
        service_name: None,
        preferences: IconPreferences::default(),
    };
    let chosen = bundled_hint_icon(&hints, "firefox", "/usr/bin/firefox").expect("brand icon");
    assert!(same_pixels(&chosen, &brand));

    hints.preferences.show_brand_logos = false;
    let chosen = bundled_hint_icon(&hints, "firefox", "/usr/bin/firefox").expect("category glyph");
    assert!(same_pixels(&chosen, &browser_glyph));

    hints.preferences.show_brand_logos = true;
    hints.catalog_icon = Some("brand/not-in-the-pack".into());
    let chosen =
        bundled_hint_icon(&hints, "firefox", "/usr/bin/firefox").expect("category fallback");
    assert!(same_pixels(&chosen, &browser_glyph));
}

#[test]
fn cache_evicts_least_recently_used_within_memory_cap() {
    let mut cache = IconCache::default();
    let image = letter_tile_icon("memory-test");
    for index in 0..400 {
        cache.insert(format!("test-{index}"), image.clone(), CacheState::Positive);
    }
    assert!(cache.total_bytes <= MAX_CACHE_BYTES);
    assert!(cache.icons.len() < 400);
    assert!(cache.icons.len() > 1);
    assert!(!cache.icons.contains_key("test-0"));
    assert!(cache.icons.contains_key("test-399"));
    let oldest = cache
        .icons
        .values()
        .map(|entry| entry.last_access)
        .min()
        .expect("cache has entries");
    assert!(oldest > 0);
}

#[test]
fn negative_entries_survive_a_scale_working_set() {
    let mut cache = IconCache::default();
    for index in 0..1000 {
        let label = format!("missing-{index}");
        cache.insert(
            format!("missing-key-{index}"),
            letter_tile_icon(&label),
            CacheState::Negative,
        );
    }
    assert!(cache.icons.len() >= 1000);
    assert!(cache.icons.contains_key("missing-key-0"));
    assert!(cache.icons.contains_key("missing-key-999"));
    assert!(cache.total_bytes <= MAX_CACHE_BYTES);
    assert!(cache.coverage().cache_bytes <= MAX_CACHE_BYTES);
}

#[test]
fn negative_entries_expire_after_ten_minutes() {
    let mut cache = IconCache::default();
    let image = letter_tile_icon("missing");
    cache.insert("missing".into(), image, CacheState::Negative);
    let entry = cache.icons.get_mut("missing").expect("negative entry");
    entry.inserted = Instant::now()
        .checked_sub(NEGATIVE_CACHE_TTL + Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    assert!(cache.cached_valid("missing").is_none());
    assert!(!cache.icons.contains_key("missing"));
}

#[test]
fn pending_entries_expire_instead_of_becoming_permanent() {
    let mut cache = IconCache::default();
    let image = letter_tile_icon("pending");
    cache.insert("pending".into(), image, CacheState::Pending);
    let entry = cache.icons.get_mut("pending").expect("pending entry");
    entry.inserted = Instant::now()
        .checked_sub(PENDING_CACHE_TTL + Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    assert!(cache.cached_valid("pending").is_none());
    assert!(!cache.icons.contains_key("pending"));
}

#[test]
fn coverage_counts_current_cache_stages_without_double_counting() {
    let mut cache = IconCache::default();
    let image = letter_tile_icon("coverage");
    cache.insert("same-key".into(), image.clone(), CacheState::Positive);
    assert_eq!(cache.coverage().platform, 1);
    cache.insert("same-key".into(), image.clone(), CacheState::Negative);
    let coverage = cache.coverage();
    assert_eq!(coverage.platform, 0);
    assert_eq!(coverage.letter_fallback, 1);
    let entry = cache.icons.get_mut("same-key").expect("coverage entry");
    entry.inserted = Instant::now()
        .checked_sub(NEGATIVE_CACHE_TTL + Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    assert!(cache.cached_valid("same-key").is_none());
    assert_eq!(cache.coverage().letter_fallback, 0);
    for index in 0..700 {
        cache.insert(
            format!("evict-{index}"),
            image.clone(),
            CacheState::Positive,
        );
    }
    let coverage = cache.coverage();
    assert_eq!(coverage.platform, coverage.cache_entries);
}

#[cfg(target_os = "linux")]
#[test]
fn theme_parser_reads_inheritance_sizes_scale_and_types() {
    let definition = parse_index_theme(
        "[Icon Theme]\nName=Test\nInherits=Parent,hicolor\nDirectories=32x32/apps,scalable/apps,64x64@2/apps\n\n[32x32/apps]\nContext=Applications\nSize=32\nType=Fixed\n\n[scalable/apps]\nSize=48\nMinSize=16\nMaxSize=128\nType=Scalable\n\n[64x64@2/apps]\nSize=64\nScale=2\nType=Fixed\n",
    );
    assert_eq!(definition.inherits, vec!["parent", "hicolor"]);
    let fixed = &definition.directories["32x32/apps"];
    assert_eq!(fixed.size, 32);
    assert_eq!(fixed.kind, ThemeDirectoryKind::Fixed);
    assert_eq!(fixed.context, "applications");
    let scalable = &definition.directories["scalable/apps"];
    assert_eq!(scalable.min_size, 16);
    assert_eq!(scalable.max_size, 128);
    assert_eq!(scalable.kind, ThemeDirectoryKind::Scalable);
    assert_eq!(definition.directories["64x64@2/apps"].scale, 2);
}

#[cfg(target_os = "linux")]
#[test]
fn icon_file_scoring_prefers_exact_then_scalable_then_nearby() {
    let exact = IconFile {
        path: PathBuf::from("/exact.png"),
        directory: ThemeDirectory {
            size: 64,
            kind: ThemeDirectoryKind::Fixed,
            ..Default::default()
        },
    };
    let near = IconFile {
        path: PathBuf::from("/near.png"),
        directory: ThemeDirectory {
            size: 48,
            kind: ThemeDirectoryKind::Fixed,
            ..Default::default()
        },
    };
    let scalable = IconFile {
        path: PathBuf::from("/scalable.svg"),
        directory: ThemeDirectory {
            size: 48,
            min_size: 16,
            max_size: 128,
            kind: ThemeDirectoryKind::Scalable,
            ..Default::default()
        },
    };
    let hidpi_exact = IconFile {
        path: PathBuf::from("/hidpi.png"),
        directory: ThemeDirectory {
            size: 32,
            scale: 2,
            kind: ThemeDirectoryKind::Fixed,
            ..Default::default()
        },
    };
    let raster_scalable = IconFile {
        path: PathBuf::from("/raster-scalable.png"),
        directory: ThemeDirectory {
            size: 512,
            min_size: 64,
            max_size: 512,
            kind: ThemeDirectoryKind::Scalable,
            ..Default::default()
        },
    };
    assert!(icon_file_score(&exact, 64) < icon_file_score(&scalable, 64));
    assert!(icon_file_score(&scalable, 64) < icon_file_score(&near, 64));
    assert!(icon_file_score(&near, 64) < icon_file_score(&raster_scalable, 64));
    assert!(icon_file_score(&hidpi_exact, 64) < icon_file_score(&near, 64));
}

#[cfg(target_os = "linux")]
#[test]
fn theme_chain_follows_inheritance_and_deduplicates_hicolor() {
    let mut definitions = HashMap::new();
    let make_source = |inherits: Vec<&str>| ThemeSource {
        theme_root: PathBuf::from("/test-theme"),
        definition: ThemeDefinition {
            inherits: inherits.into_iter().map(str::to_string).collect(),
            directories: HashMap::new(),
        },
    };
    definitions.insert(
        "child".to_string(),
        vec![make_source(vec!["parent", "hicolor"])],
    );
    definitions.insert("parent".to_string(), vec![make_source(vec!["hicolor"])]);
    definitions.insert("hicolor".to_string(), vec![make_source(Vec::new())]);
    assert_eq!(
        resolve_theme_chain(&definitions, "child"),
        vec![
            "child".to_string(),
            "parent".to_string(),
            "hicolor".to_string()
        ]
    );
}

#[cfg(target_os = "linux")]
fn linux_test_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spacenetmon-icon-test-{}-{name}",
        std::process::id()
    ));
    if path.exists() {
        std::fs::remove_dir_all(&path).expect("remove stale icon test directory");
    }
    std::fs::create_dir_all(&path).expect("create icon test directory");
    path
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_exec_parser_handles_env_and_quoted_paths() {
    let root = linux_test_dir("desktop-exec");
    let desktop = root.join("org.example.Test.desktop");
    std::fs::write(
            &desktop,
            "[Desktop Entry]\nName=Example Application\nGenericName=Example Tool\nComment=Runs example workflows\nCategories=Development;Utility;\nExec=env TEST_VALUE=1 \"/opt/example/bin/example app\" --flag %u\nIcon=example-test\n[Desktop Action other]\nExec=other-binary\nName=Wrong Section Name\nIcon=other-icon\n",
        )
        .expect("write desktop entry");
    let entry = parse_desktop_entry(&desktop).expect("parse desktop entry");
    assert_eq!(entry.icon.as_deref(), Some("example-test"));
    assert_eq!(entry.metadata.name, "Example Application");
    assert_eq!(entry.metadata.generic_name, "Example Tool");
    assert_eq!(entry.metadata.comment, "Runs example workflows");
    assert_eq!(entry.metadata.categories, "Development;Utility;");
    assert!(entry.exec_names.contains(&"example app".to_string()));
    assert!(!entry.exec_names.contains(&"env".to_string()));
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_parser_rejects_oversized_files_and_reads_only_unlocalized_names() {
    let root = linux_test_dir("desktop-metadata");
    let desktop = root.join("example.desktop");
    std::fs::write(
            &desktop,
            "[Desktop Entry]\nName[en_US]=Localized Wrong\nName=Base Name\nGenericName=Generic\nComment=Comment\nCategories=Network;\nExec=/usr/bin/example\n",
        )
        .expect("write desktop entry");
    let entry = parse_desktop_entry(&desktop).expect("parse desktop entry");
    assert_eq!(entry.metadata.name, "Base Name");
    assert_eq!(entry.metadata.categories, "Network;");
    let oversized = root.join("oversized.desktop");
    std::fs::write(
        &oversized,
        format!("[Desktop Entry]\nName={}\n", "x".repeat(70_000)),
    )
    .expect("write oversized desktop entry");
    assert!(parse_desktop_entry(&oversized).is_none());
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_alias_lookup_preserves_scan_order_over_alias_order() {
    let entries = vec![
        DesktopEntry {
            desktop_stem: "scan-order-first".to_string(),
            exec_names: vec!["alpha".to_string()],
            icon: Some("first-icon".to_string()),
            metadata: LinuxDesktopEntryMetadata::default(),
        },
        DesktopEntry {
            desktop_stem: "scan-order-second".to_string(),
            exec_names: vec!["comexamplealphaapp".to_string()],
            icon: Some("second-icon".to_string()),
            metadata: LinuxDesktopEntryMetadata::default(),
        },
    ];
    let desktop_alias_entries = build_desktop_alias_entries(&entries);
    let index = LinuxIconIndex {
        desktop_entries: std::sync::Arc::new(entries),
        desktop_alias_entries,
        themes: HashMap::new(),
        theme_chain: Vec::new(),
        unthemed: HashMap::new(),
    };
    // The squashed complete reverse-domain alias is generated before the
    // short tail alias. Scan-order priority must still win over that alias
    // generation order, matching the former exhaustive entry scan.
    assert_eq!(
        desktop_entry_positions(&index, "com.example.alpha-app"),
        vec![0, 1]
    );
    assert!(desktop_entry_positions(&index, "unrelated").is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn theme_scan_prefers_selected_theme_before_parent_and_pixmaps() {
    let root = linux_test_dir("theme-scan");
    let png = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/app-icon/app-icon-64.png"
    ))
    .expect("read test png");
    let mut themes = HashMap::new();
    let mut unthemed = HashMap::new();
    for theme in ["child", "parent", "hicolor"] {
        let dir = root.join(theme).join("64x64/apps");
        std::fs::create_dir_all(&dir).expect("create theme icon directory");
        let icon_path = dir.join("example.png");
        std::fs::write(&icon_path, png.as_slice()).expect("write theme png");
        let mut directories = HashMap::new();
        directories.insert(
            "64x64/apps".to_string(),
            ThemeDirectory {
                size: 64,
                kind: ThemeDirectoryKind::Fixed,
                ..Default::default()
            },
        );
        let source = ThemeSource {
            theme_root: root.join(theme),
            definition: ThemeDefinition {
                inherits: Vec::new(),
                directories,
            },
        };
        let mut icons = HashMap::new();
        let mut budget = 32usize;
        scan_theme_source(&source, &mut icons, &mut budget);
        themes.insert(theme.to_string(), icons);
    }
    let pixmap = root.join("pixmaps");
    std::fs::create_dir_all(&pixmap).expect("create pixmap directory");
    let pixmap_path = pixmap.join("example.png");
    std::fs::write(&pixmap_path, png.as_slice()).expect("write pixmap png");
    unthemed.insert("example".to_string(), pixmap_path);
    let index = LinuxIconIndex {
        desktop_entries: std::sync::Arc::new(Vec::new()),
        desktop_alias_entries: HashMap::new(),
        themes,
        theme_chain: vec!["child".into(), "parent".into(), "hicolor".into()],
        unthemed,
    };
    let paths = lookup_named_paths(&index, "example");
    assert_eq!(
        paths.first().map(|path| path.as_path()),
        Some(root.join("child/64x64/apps/example.png").as_path())
    );
    let image = load_named_icon(&index, "example").expect("load scanned png");
    assert!(image.size().width > 0);
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn theme_source_without_directories_falls_back_to_bounded_recursive_scan() {
    let root = linux_test_dir("recursive-theme");
    let dir = root.join("64x64/apps");
    std::fs::create_dir_all(&dir).expect("create recursive theme directory");
    let png = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/app-icon/app-icon-64.png"
    ))
    .expect("read test png");
    std::fs::write(dir.join("example.png"), png.as_slice()).expect("write recursive png");
    let source = ThemeSource {
        theme_root: root.clone(),
        definition: ThemeDefinition::default(),
    };
    let mut icons = HashMap::new();
    let mut budget = 32usize;
    scan_theme_source(&source, &mut icons, &mut budget);
    assert!(icons.contains_key("example"));
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn icon_insert_pruning_keeps_best_size_candidates() {
    let oversized = |index: usize| IconFile {
        path: PathBuf::from(format!("/theme/512x512/apps/example-{index}.png")),
        directory: ThemeDirectory {
            size: 512,
            min_size: 64,
            max_size: 512,
            kind: ThemeDirectoryKind::Scalable,
            ..Default::default()
        },
    };
    let mut icons = HashMap::new();
    for index in 0..5 {
        insert_icon_file(&mut icons, "example".to_string(), oversized(index));
    }
    insert_icon_file(
        &mut icons,
        "example".to_string(),
        IconFile {
            path: PathBuf::from("/theme/32x32@2x/apps/example.png"),
            directory: ThemeDirectory {
                size: 32,
                scale: 2,
                kind: ThemeDirectoryKind::Fixed,
                ..Default::default()
            },
        },
    );
    let files = icons.get("example").expect("example icon candidates");
    assert_eq!(files.len(), 4);
    assert_eq!(
        files.first().map(|file| file.path.as_path()),
        Some(Path::new("/theme/32x32@2x/apps/example.png"))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn lookup_uses_theme_chain_before_pixmaps() {
    let directory = ThemeDirectory {
        size: 64,
        kind: ThemeDirectoryKind::Fixed,
        ..Default::default()
    };
    let themed = PathBuf::from("/themed/example.png");
    let unthemed_path = PathBuf::from("/pixmaps/example.png");
    let mut theme_icons = HashMap::new();
    theme_icons.insert(
        "example".to_string(),
        vec![IconFile {
            path: themed.clone(),
            directory,
        }],
    );
    let mut themes = HashMap::new();
    themes.insert("hicolor".to_string(), theme_icons);
    let mut unthemed = HashMap::new();
    unthemed.insert("example".to_string(), unthemed_path);
    let index = LinuxIconIndex {
        desktop_entries: std::sync::Arc::new(Vec::new()),
        desktop_alias_entries: HashMap::new(),
        themes,
        theme_chain: vec!["hicolor".into()],
        unthemed,
    };
    assert_eq!(lookup_named_paths(&index, "example").first(), Some(&themed));
}

#[test]
fn plist_string_value_reads_bundle_identifier() {
    let plist = r#"<?xml version="1.0"?><plist><dict>
            <key>CFBundleName</key><string>Example</string>
            <key>CFBundleIdentifier</key><string>com.example.App&amp;Tools</string>
        </dict></plist>"#;
    assert_eq!(
        crate::identify::plist_string_value(plist, "CFBundleIdentifier").as_deref(),
        Some("com.example.App&Tools")
    );
}

#[test]
fn row_icons_never_use_empty_images() {
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
        .expect("main.rs must be readable for row-icon regression test");
    let compact = source
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    for assignment in [
        concat!("icon:slint::", "Image::default()"),
        concat!("icon:Image::", "default()"),
        concat!("icon:Default::", "default()"),
    ] {
        assert!(
            !compact.contains(assignment),
            "row builders must not assign an empty Slint image to an icon property"
        );
    }
    assert!(letter_tile_icon("row-test").size().width > 0);
    assert!(globe_icon().size().width > 0);
}

#[test]
fn embedded_pack_manifest_is_complete_permissive_and_indexed() {
    let pack = embedded_icon_pack().expect("embedded icon pack must parse");
    assert!(ICON_PACK_DATA.len() <= crate::iconpack::PACK_SOFT_BUDGET_BYTES);
    assert!(pack.len() > 3_000);
    let permitted = [
        "CC0-1.0",
        "Unlicense",
        "MIT",
        "ISC",
        "BSD-3-Clause",
        "Apache-2.0",
        "CC-BY-2.5",
        "CC-BY-3.0",
        "CC-BY-4.0",
    ];
    let mut manifest_ids = std::collections::HashSet::new();
    let mut manifest_count = 0usize;
    for (line_number, line) in ICON_PACK_MANIFEST.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        manifest_count += 1;
        let columns = line.split('\t').collect::<Vec<_>>();
        assert_eq!(
            columns.len(),
            4,
            "manifest line {line_number} must have id/source/upstream/license columns"
        );
        assert!(manifest_ids.insert(columns[0].to_string()));
        assert!(
            pack.contains(columns[0]),
            "manifest id {} missing from pack",
            columns[0]
        );
        assert!(
            permitted.contains(&columns[3]),
            "manifest id {} uses non-permitted license {}",
            columns[0],
            columns[3]
        );
    }
    assert_eq!(manifest_count, pack.len());
    for entry in pack.entries() {
        assert!(manifest_ids.contains(entry.id.as_str()));
        assert!(permitted.contains(&entry.license.as_str()));
    }
    let info = icon_pack_info();
    assert!(info.available, "icon pack info error: {}", info.error);
    assert_eq!(info.entries, pack.len());
    assert_eq!(info.compressed_bytes, ICON_PACK_DATA.len());
    assert!(!info.source_license_counts.is_empty());
}

#[test]
fn required_pack_glyphs_decode_lazily_to_non_empty_images() {
    let pack = embedded_icon_pack().expect("embedded icon pack must parse");
    assert!(pack.svg("missing/icon").expect("missing lookup").is_none());
    for id in [
        "glyph/system-service",
        "glyph/daemon",
        "glyph/browser",
        "glyph/terminal",
        "glyph/script",
        "glyph/container",
        "glyph/kernel",
        "glyph/package-manager",
        "glyph/unknown",
        "category/ads",
        "category/tracker",
        "category/update",
        "category/time",
        "category/cloud",
        "category/local",
        "category/domain",
        "category/service",
    ] {
        let svg = pack
            .svg(id)
            .unwrap_or_else(|err| panic!("{id} must decode: {err}"))
            .unwrap_or_else(|| panic!("{id} must exist"));
        assert!(svg.starts_with(b"<svg") || svg.starts_with(b"<?xml"));
        let image = load_bundled_icon(id).unwrap_or_else(|| panic!("{id} must load as an image"));
        assert!(non_empty_image(image).is_some(), "{id} must not be empty");
    }
}

#[test]
fn runtime_icon_modules_have_no_network_client_use() {
    for file in ["src/icons.rs", "src/iconpack.rs"] {
        let source = std::fs::read_to_string(format!("{}/{file}", env!("CARGO_MANIFEST_DIR")))
            .expect("runtime icon source must be readable");
        let runtime_source = source
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or(source.as_str());
        for forbidden in ["ureq::", "reqwest", "TcpStream", "UdpSocket", "lookup_host"] {
            assert!(
                !runtime_source.contains(forbidden),
                "{file} must not contain runtime network client use {forbidden}"
            );
        }
    }
}

#[test]
fn category_icon_ids_cover_required_catalog_and_list_categories() {
    for (category, expected) in [
        ("Ads & trackers", "category/ads"),
        ("tracker", "category/tracker"),
        ("update", "category/update"),
        ("time-synchronization", "category/time"),
        ("cloud-sync", "category/cloud"),
        ("networking", "category/local"),
        ("dns", "category/local"),
        ("server", "category/service"),
        ("web-browser", "glyph/browser"),
        ("software-management", "glyph/package-manager"),
        ("containers", "glyph/container"),
        ("virtualization", "glyph/container"),
        ("backup", "category/cloud"),
        ("password-manager", "glyph/unknown"),
        ("network-tools", "category/local"),
        ("productivity", "glyph/unknown"),
        ("creative", "glyph/unknown"),
        ("file-transfer", "category/local"),
        ("email", "category/domain"),
        ("security", "glyph/system-service"),
    ] {
        assert_eq!(category_icon_id(category), Some(expected), "{category}");
    }
    assert_eq!(category_icon_id("loads"), None);
}

#[test]
fn category_glyph_rows_are_wired_in_ui_and_builders() {
    let compact_source = |source: &str| {
        source
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect::<String>()
    };
    let rendering =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/rendering.rs"))
            .expect("rendering.rs must be readable");
    let rendering_compact = compact_source(&rendering);
    for required in [
        "category_icon:group_category_icon",
        "category_icon:row_category_icon",
    ] {
        assert!(
            rendering_compact.contains(required),
            "missing row category wiring {required}"
        );
    }
    let adblock =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/adblock_ui.rs"))
            .expect("adblock_ui.rs must be readable");
    let adblock_compact = compact_source(&adblock);
    for required in [
        "icons::category_icon(&found.category)",
        ".map(icons::category_icon)",
    ] {
        assert!(
            adblock_compact.contains(required),
            "missing adblock category wiring {required}"
        );
    }
    let firewall =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/firewall_ui.rs"))
            .expect("firewall_ui.rs must be readable");
    assert!(firewall.contains("icon: firewall_service_icon(service, catalog, icon_preferences)"));
    let ui = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/ui.rs"))
        .expect("ui.rs must be readable");
    for required in ["row.category_icon", "row.icon", "icon_coverage_text"] {
        assert!(ui.contains(required), "missing UI icon surface {required}");
    }
}

#[test]
fn aliases_reverse_dns_names() {
    assert!(name_aliases("org.gnome.Software").contains(&"software".to_string()));
    assert!(name_aliases("com.example.Tool.app").contains(&"tool".to_string()));
    assert!(!name_aliases("com.example.Tool.app").contains(&"app".to_string()));
    assert!(name_aliases("gnome_system-monitor").contains(&"gnome-system-monitor".to_string()));
    assert!(name_aliases("devin-desktop").contains(&"devin-desktop".to_string()));
    assert!(name_aliases("devin-desktop").contains(&"devin".to_string()));
}
fn cache_key(app: &str, exe: &str) -> String {
    cache_key_with_service(app, exe, None)
}

#[test]
fn bundled_category_and_embedded_svg_fallbacks_produce_images() {
    let bundled = category_icon_by_id("glyph/browser");
    assert!(non_empty_image(bundled).is_some());
    let generated = category_icon_by_id("definitely-not-a-pack-icon");
    assert!(non_empty_image(generated).is_some());

    let tiny_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8" fill="#ff0000"/></svg>"##;
    let embedded = embedded_svg_icon(tiny_svg, "embedded-test-fallback");
    assert!(non_empty_image(embedded).is_some());
    let invalid = embedded_svg_icon(b"not an svg", "embedded-invalid-fallback");
    assert!(non_empty_image(invalid).is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_entry_matching_exec_parser_and_icon_lookup_are_directly_behavioral() {
    let entry = DesktopEntry {
        desktop_stem: "org.example.tool".into(),
        exec_names: vec!["tool-bin".into()],
        icon: Some("tool-icon".into()),
        metadata: LinuxDesktopEntryMetadata::default(),
    };
    assert!(entry.matches_candidate("tool"));
    assert!(entry.matches_candidate("tool-bin"));
    assert!(!entry.matches_candidate("unrelated"));
    assert_eq!(
        entry.icon_for_candidate("tool").as_deref(),
        Some("tool-icon")
    );
    assert_eq!(entry.icon_for_candidate("unrelated"), None);

    assert_eq!(
        split_exec_words(r#"env FOO="a b" /opt/tool/bin/tool --flag 'single quoted'"#),
        vec![
            "env".to_string(),
            "FOO=a b".to_string(),
            "/opt/tool/bin/tool".to_string(),
            "--flag".to_string(),
            "single quoted".to_string()
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn bundled_icon_scan_scores_real_matches_and_ignores_unrelated_artwork() {
    let root = linux_test_dir("bundled-scan");
    let package = root.join("ExampleApp/static");
    std::fs::create_dir_all(&package).expect("create package icon directory");
    std::fs::write(package.join("exampleapp-icon.png"), b"png").expect("write candidate");
    std::fs::write(package.join("welcome-php.png"), b"png").expect("write penalized unrelated");
    std::fs::write(package.join("notes.txt"), b"text").expect("write non-icon");
    let nested = package.join("nested/deeper");
    std::fs::create_dir_all(&nested).expect("create nested directory");
    std::fs::write(nested.join("exampleapp-logo.svg"), b"svg").expect("write svg candidate");

    let mut best = None;
    let mut budget = 32usize;
    scan_bundled_icons(&root, "exampleapp", 0, &mut best, &mut budget);
    let (score, path) = best.expect("matching bundled icon");
    assert!(score > 0);
    assert!(path.ends_with("exampleapp-icon.png") || path.ends_with("exampleapp-logo.svg"));
    assert!(!path.ends_with("welcome-php.png"));

    let mut no_budget = None;
    let mut zero_budget = 0usize;
    scan_bundled_icons(&root, "exampleapp", 0, &mut no_budget, &mut zero_budget);
    assert!(no_budget.is_none());
    let _ = std::fs::remove_dir_all(root);
}
