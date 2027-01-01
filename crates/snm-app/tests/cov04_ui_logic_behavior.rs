//! COV04 behavior tests for Slint-independent presentation, parsing, identity,
//! icon, metadata, and offline asset logic.

use snm_app::app_metadata::{
    self, AppMetadata, AppMetadataOrigin, MetadataReadCache, MetadataSubmitOutcome,
};
use snm_app::attention::{self, PromptSuppression};
use snm_app::chart::{self, History};
use snm_app::flags;
use snm_app::iconpack::{IconInput, IconPack};
use snm_app::icons::{self, IconCache, IconLookupHints, IconPreferences};
use snm_app::identify;
use snm_app::macos_identity::{
    self, IdentityCommandOutput, MacosExecutableFileKey, MacosSigningIdentityCache,
};
use snm_app::map;
use snm_app::models::{BlacklistEntry, Connection};
use snm_app::network::DeviceKind;
use snm_app::oui::{self, OuiInput, OuiLookup, OuiTable};
use snm_app::security::{self, BlacklistMatcher, IndicatorParser};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

fn connection() -> Connection {
    Connection {
        key: "4242|TCP|51000|192.0.2.44|443".into(),
        app: "Coverage Tool".into(),
        exe: "/usr/bin/cov04tool".into(),
        pid: 4242,
        proto: "TCP".into(),
        local_ip: "192.168.1.20".into(),
        local_port: 51000,
        remote_ip: "192.0.2.44".into(),
        remote_port: 443,
        remote_host: "sub.example.com".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn metadata(origin: AppMetadataOrigin) -> AppMetadata {
    AppMetadata {
        display_name: "Coverage App".into(),
        publisher: "Coverage Publisher".into(),
        version: "1.0".into(),
        description: "Coverage description".into(),
        copyright: "Copyright Coverage".into(),
        category_hint: "networking".into(),
        origin,
    }
}

#[test]
fn icon_cache_asset_pack_and_metadata_worker_behave_with_local_files() {
    assert!(icons::is_system_service_name("system"));
    assert!(icons::is_system_service_name("daemon (system service)"));
    assert!(!icons::is_system_service_name("ordinary-app"));
    assert_eq!(
        icons::category_icon_id("web-browser"),
        Some("glyph/browser")
    );
    assert_eq!(
        icons::category_icon_id("terminal shell"),
        Some("glyph/terminal")
    );
    assert_eq!(
        icons::category_icon_id("tracking protection"),
        Some("category/tracker")
    );
    assert_eq!(icons::category_icon_id("unknown-invented"), None);

    for kind in [
        DeviceKind::Laptop,
        DeviceKind::Desktop,
        DeviceKind::Phone,
        DeviceKind::Tablet,
        DeviceKind::Tv,
        DeviceKind::Speaker,
        DeviceKind::Printer,
        DeviceKind::Router,
        DeviceKind::SwitchAccessPoint,
        DeviceKind::Nas,
        DeviceKind::Camera,
        DeviceKind::GameConsole,
        DeviceKind::SmartHome,
        DeviceKind::ThisComputer,
        DeviceKind::Unknown,
    ] {
        assert!(icons::network_device_icon(kind).size().width > 0);
    }
    assert!(icons::internet_node_icon().size().width > 0);
    assert!(icons::globe_icon().size().width > 0);
    assert!(icons::letter_tile_icon("coverage-app").size().width > 0);
    assert!(icons::category_icon("network").size().width > 0);
    assert!(icons::category_icon_by_id("glyph/unknown").size().width > 0);

    let preferences = IconPreferences {
        prefer_builtin: true,
        show_brand_logos: false,
    };
    let hints = IconLookupHints {
        catalog_icon: Some("brand/definitely-missing".into()),
        category: Some("network".into()),
        service_name: None,
        preferences,
    };
    let mut cache = IconCache::default();
    let first = cache.icon_for_with_hints("cov04-missing-app", "/tmp/cov04-missing-app", &hints);
    assert!(first.size().width > 0);
    let second = cache.icon_for_with_hints("cov04-missing-app", "/tmp/cov04-missing-app", &hints);
    assert_eq!(second.size().width, first.size().width);
    assert_eq!(second.size().height, first.size().height);
    let system_icon = cache.icon_for("system", "");
    assert!(system_icon.size().width > 0);
    let coverage = cache.coverage();
    assert!(coverage.cache_entries >= 2);
    assert!(coverage.cache_bytes > 0);
    let report = icons::format_icon_coverage_report(&coverage);
    assert!(report.contains("Resolution stages"));
    assert!(report.contains("Icon cache"));
    let pack_info = icons::icon_pack_info();
    assert!(
        pack_info.available,
        "embedded icon pack should parse: {}",
        pack_info.error
    );
    assert!(pack_info.entries > 0);
    assert!(!pack_info.source_license_counts.is_empty());
    assert!(
        icons::catalog_or_category_icon("brand/missing", "network", preferences)
            .size()
            .width
            > 0
    );
    cache.clear_for_preference_change();
    assert_eq!(cache.coverage().cache_entries, 0);
    let _ready = icons::background_icons_ready();
    let _prepared = icons::prepare_icon_index_blocking(Duration::from_millis(250));
    let platform_first = IconLookupHints {
        preferences: IconPreferences {
            prefer_builtin: false,
            show_brand_logos: false,
        },
        ..IconLookupHints::default()
    };
    assert!(
        cache
            .icon_for_with_hints(
                "cov04-platform-missing",
                "/tmp/cov04-platform-missing",
                &platform_first
            )
            .size()
            .width
            > 0
    );
    #[cfg(target_os = "linux")]
    {
        let _desktop_metadata = icons::desktop_entry_metadata_for_executable(
            "/definitely/not-a-cov04-desktop-application",
        );
    }

    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><rect width="1" height="1" fill="#fff"/></svg>"##.to_vec();
    let input = IconInput {
        id: "glyph/cov04".into(),
        source: "coverage-test".into(),
        upstream_file: "cov04.svg".into(),
        license: "MIT".into(),
        svg: svg.clone(),
    };
    let pack_bytes = snm_app::iconpack::build_pack(vec![input]).expect("build icon pack");
    let pack = IconPack::parse(&pack_bytes).expect("parse icon pack");
    assert_eq!(pack.len(), 1);
    assert!(pack.contains("glyph/cov04"));
    assert_eq!(pack.svg("glyph/cov04").expect("decode icon"), Some(svg));
    assert_eq!(pack.entries().count(), 1);
    assert!(
        snm_app::iconpack::build_pack(vec![IconInput {
            id: "bad id".into(),
            source: "coverage-test".into(),
            upstream_file: "bad.svg".into(),
            license: "MIT".into(),
            svg: b"<svg></svg>".to_vec(),
        }])
        .is_err()
    );
    assert!(IconPack::parse(b"short").is_err());

    assert_eq!(
        app_metadata::sanitize_metadata_text("a\r\nb\tc", 80),
        "a b c"
    );
    assert_eq!(
        app_metadata::sanitize_metadata_text("bad\u{202e}text", 80),
        "badtext"
    );
    assert_eq!(
        app_metadata::map_category_hint("Network;Utility;"),
        "networking"
    );
    assert_eq!(
        app_metadata::map_category_hint("public.app-category.developer-tools"),
        "development"
    );
    assert_eq!(app_metadata::map_category_hint("totally-invented"), "other");
    assert_eq!(AppMetadataOrigin::LinuxDesktop.as_str(), "linux_desktop");

    let tempdir = tempfile::tempdir().expect("metadata tempdir");
    let exe = tempdir.path().join("cov04-metadata-probe");
    std::fs::write(&exe, b"#!/bin/sh\n").expect("write probe executable");
    let exe_path = exe.to_string_lossy().into_owned();
    let expected_metadata = metadata(AppMetadataOrigin::LinuxDesktop);
    let mut read_cache = MetadataReadCache::new(4);
    assert!(read_cache.is_empty());
    assert_eq!(
        read_cache.get_or_read(&exe_path, |_path| Some(expected_metadata.clone())),
        Some(expected_metadata.clone())
    );
    assert_eq!(read_cache.len(), 1);
    assert_eq!(
        read_cache.cached_result(&exe_path),
        Some(Some(expected_metadata.clone()))
    );
    assert_eq!(
        read_cache.get_or_read(&exe_path, |_path| panic!("cache must be hit")),
        Some(expected_metadata)
    );
    assert_eq!(app_metadata::read_app_metadata("relative/path"), None);
    assert_eq!(
        app_metadata::read_app_metadata_cached("relative/path"),
        None
    );
    assert_eq!(
        app_metadata::cached_metadata_for_path("relative/path"),
        None
    );

    let (tx, rx) = crossbeam_channel::bounded(4);
    let submitter = app_metadata::start_metadata_worker(tx).expect("metadata worker");
    assert_eq!(
        submitter.submit("relative/path"),
        MetadataSubmitOutcome::InvalidPath
    );
    assert!(matches!(
        submitter.submit(&exe_path),
        MetadataSubmitOutcome::Queued | MetadataSubmitOutcome::Duplicate
    ));
    let result = rx
        .recv_timeout(Duration::from_secs(4))
        .expect("metadata worker result");
    assert_eq!(result.path, exe_path);
}

#[test]
fn chart_history_and_tray_rendering_are_bounded_images() {
    assert!(!PromptSuppression::None.suppressed());
    assert!(PromptSuppression::Fullscreen.suppressed());
    assert!(
        PromptSuppression::DoNotDisturb
            .reason()
            .contains("do-not-disturb")
    );
    let suppression = attention::current();
    assert!(matches!(
        suppression,
        PromptSuppression::None | PromptSuppression::Fullscreen | PromptSuppression::DoNotDisturb
    ));

    let mut history = History::new();
    chart::push_history(&mut history, 0.0, 0.0);
    assert_eq!(history.len(), 1);
    for index in 0..10_005 {
        chart::push_history(&mut history, 1000.0 + index as f64, 2000.0 + index as f64);
    }
    assert_eq!(history.len(), 10_000);
    let image = chart::render_chart_sized(&history, true, 120, 48);
    assert_eq!(image.size().width, 120);
    assert_eq!(image.size().height, 48);
    let light = chart::render_chart(&history, false);
    assert!(light.size().width > 0);
    let (rgba, width, height) = chart::make_tray_icon_rgba(&history);
    assert_eq!((width, height), (32, 32));
    assert_eq!(rgba.len(), width as usize * height as usize * 4);
    let tray_pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
        rgba.as_slice(),
        width,
        height,
    );
    let tray = slint::Image::from_rgba8(tray_pixels);
    assert_eq!(tray.size().width, 32);
    assert_eq!(tray.size().height, 32);
}

#[test]
fn identity_macos_helper_security_oui_flags_and_models_are_deterministic() {
    assert_eq!(
        identify::normalize_windows_service("WaaSMedicSvc_ABCD"),
        "waasmedicsvc"
    );
    assert_eq!(identify::normalize_exe_name("MyApp.EXE.exe"), "myapp");
    assert_eq!(
        identify::outermost_app_bundle("/Applications/Fake.app/Contents/MacOS/Fake"),
        Some("/Applications/Fake.app".to_string())
    );
    let plist = r#"<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.example.cov04</string><key>CFBundleDisplayName</key><string>Coverage &amp; Test</string></dict></plist>"#;
    assert_eq!(
        identify::plist_string_value(plist, "CFBundleIdentifier"),
        Some("com.example.cov04".to_string())
    );
    assert_eq!(
        identify::plist_string_value(plist, "CFBundleDisplayName"),
        Some("Coverage & Test".to_string())
    );
    assert_eq!(identify::normalize_domain("EXAMPLE.COM."), "example.com");
    assert_eq!(
        identify::systemd_template("foo@instance.service"),
        Some("foo@.service".to_string())
    );

    let bundle_root = tempfile::tempdir().expect("bundle tempdir");
    let contents = bundle_root.path().join("Fake.app").join("Contents");
    let macos = contents.join("MacOS");
    std::fs::create_dir_all(&macos).expect("bundle dirs");
    let bundle_exe = macos.join("Fake");
    std::fs::write(&bundle_exe, b"#!/bin/sh\n").expect("bundle exe");
    std::fs::write(contents.join("Info.plist"), plist).expect("bundle plist");
    assert_eq!(
        identify::macos_bundle_identity(&bundle_exe.to_string_lossy()),
        Some("com.example.cov04".to_string())
    );

    let fast = identify::collect_identity_fast(0, "Coverage", "/tmp/cov04-no-such-binary");
    assert_eq!(fast.exe_name, "cov04-no-such-binary");
    assert_eq!(fast.strongest_key(), "exe_path:/tmp/cov04-no-such-binary");
    assert!(
        fast.identifiers_text()
            .contains("exe_path=/tmp/cov04-no-such-binary")
    );
    let rich = identify::collect_identity(0, "Coverage", "/tmp/cov04-no-such-binary");
    assert!(rich.enriched);
    let (systemd, manual) = identify::local_system_text(&fast);
    assert!(systemd.is_empty());
    let _ = manual;
    assert!(identify::systemd_unit_property("", "Description").is_empty());

    let parsed_signing = macos_identity::parse_macos_codesign_identity(
        "Identifier=com.example.cov04\nTeamIdentifier=TEAMID\n",
    )
    .expect("signing parse");
    assert_eq!(parsed_signing.signing_identity, "com.example.cov04");
    assert_eq!(parsed_signing.publisher, "TEAMID");
    let (program, args) = macos_identity::identity_command_spec("codesign", &["-dv", "x"], true);
    assert_eq!(program, "taskpolicy");
    assert_eq!(args[0], "-b");
    let (program, args) = macos_identity::identity_command_spec("codesign", &["-dv"], false);
    assert_eq!(program, "codesign");
    assert_eq!(args, vec!["-dv".to_string()]);

    let exe = tempfile::NamedTempFile::new().expect("macos key file");
    std::fs::write(exe.path(), b"exe").expect("write macos key file");
    let (file_key, metadata_available) =
        macos_identity::probe_executable_file_key(&exe.path().to_string_lossy());
    assert!(metadata_available);
    let missing_key = MacosExecutableFileKey::new(
        "/definitely/missing",
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
        1,
    );
    let calls = Arc::new(Mutex::new(0usize));
    let mut signing_cache = MacosSigningIdentityCache::new();
    let recorded_calls = Arc::clone(&calls);
    let signing =
        signing_cache.lookup_with_runner(&file_key, Instant::now(), false, |_program, _args| {
            *recorded_calls.lock().expect("calls") += 1;
            Ok(IdentityCommandOutput {
                success: true,
                stdout: String::new(),
                stderr: "Identifier=com.example.cached\nAuthority=Apple Root CA\n".into(),
            })
        });
    assert_eq!(signing.map(|row| row.publisher), Some("Apple".to_string()));
    let cached =
        signing_cache.lookup_with_runner(&file_key, Instant::now(), false, |_program, _args| {
            panic!("positive result must be cached")
        });
    assert_eq!(
        cached.map(|row| row.signing_identity),
        Some("com.example.cached".to_string())
    );
    assert_eq!(*calls.lock().expect("calls"), 1);
    signing_cache.record_failure(missing_key.clone(), Instant::now());
    assert_eq!(
        signing_cache.cached_result(&missing_key, Instant::now()),
        Some(None)
    );
    assert!(macos_identity::signing_identity_for_path("").is_none());
    assert!(macos_identity::signing_identity_for_path("/definitely/missing").is_none());
    assert!(
        macos_identity::run_identity_command_output("definitely-missing-cov04-command", &[])
            .is_err()
    );
    let _taskpolicy = macos_identity::taskpolicy_available();

    let mut parser = IndicatorParser::default();
    let mut parsed = Vec::new();
    parser.parse_line("0.0.0.0 ads.example\n", &mut parsed);
    parser.parse_line("192.0.2.8\n", &mut parsed);
    parser.parse_line("192.0.2.8\n", &mut parsed);
    assert_eq!(parsed.len(), 2);
    let parsed_rows = security::parse_indicators(
        "https://Sub.Example.com/path?q=1\n192.0.2.0/24\n[2001:db8::1]:443\n",
    );
    assert!(parsed_rows.contains(&("domain".into(), "sub.example.com".into())));
    assert!(parsed_rows.contains(&("cidr".into(), "192.0.2.0/24".into())));
    assert_eq!(
        security::threat_indicator_key("ipport", "192.0.2.8:443"),
        Some("192.0.2.8:443".to_string())
    );
    assert_eq!(
        security::threat_indicator_key("cidr", "192.0.2.9/24"),
        Some("192.0.2.0/24".to_string())
    );

    let entry = |id: i64, kind: &str, value: &str| BlacklistEntry {
        id,
        kind: kind.into(),
        value: value.into(),
        source: "coverage-feed".into(),
        enabled: true,
        usage_count: 0,
        last_used: 0,
    };
    let mut matcher = BlacklistMatcher::default();
    matcher.add_entry(entry(1, "domain", "example.com"));
    matcher.add_entry(entry(2, "ip", "192.0.2.44"));
    matcher.add_entry(entry(3, "cidr", "192.0.2.0/24"));
    matcher.add_entry(entry(4, "ipport", "192.0.2.44:443"));
    let matcher = matcher.finish();
    let conn = connection();
    let matched = matcher.match_entry(&conn).expect("blacklist match");
    assert_eq!(matched.id, 1);
    assert_eq!(matched.kind, "domain");
    assert_eq!(matched.source, "coverage-feed");
    assert_eq!(matcher.network_match_source(&conn), Some("coverage-feed"));
    let mut no_match = conn.clone();
    no_match.remote_ip = "198.51.100.99".into();
    no_match.remote_host = "unrelated.invalid".into();
    assert!(matcher.match_entry(&no_match).is_none());

    let oui_entries = vec![
        OuiInput {
            prefix: 0x8c1f64,
            prefix_bits: 24,
            vendor: "large block".into(),
        },
        OuiInput {
            prefix: 0x8c1f64a,
            prefix_bits: 28,
            vendor: "medium block".into(),
        },
        OuiInput {
            prefix: 0x8c1f64afa,
            prefix_bits: 36,
            vendor: "small block".into(),
        },
    ];
    let oui_pack = oui::build_pack(oui_entries).expect("build OUI pack");
    let oui_table = OuiTable::parse(&oui_pack).expect("parse OUI pack");
    assert_eq!(oui_table.len(), 3);
    assert_eq!(
        oui_table.lookup([0x8c, 0x1f, 0x64, 0xaf, 0xaf, 0xff]),
        Some("small block".to_string())
    );
    assert!(oui::embedded_table().is_some());
    assert_eq!(
        oui::lookup_mac("02:00:00:00:00:01"),
        OuiLookup::PrivateAddress
    );
    assert_eq!(oui::lookup_mac("01:00:5e:00:00:01"), OuiLookup::NotUnicast);
    assert_eq!(
        oui::vendor_label("02:00:00:00:00:01"),
        Some(oui::PRIVATE_ADDRESS_LABEL.into())
    );
    assert!(oui::mac_is_locally_administered("06-aa-bb-cc-dd-ee"));
    assert_eq!(
        oui::parse_mac_bytes("8c:1f:64:af:a0:00"),
        Some([0x8c, 0x1f, 0x64, 0xaf, 0xa0, 0x00])
    );

    assert!(flags::flag_index("US") >= 0);
    assert_eq!(flags::flag_index("not-a-country"), -1);
    assert_eq!(flags::FLAG_CODES.len(), 255);
    assert!(map::country_centroid("US").is_some());
    assert_eq!(connection().endpoint_label(), "sub.example.com");
    let mut state_connection = connection();
    state_connection.remote_host = "-".into();
    assert_eq!(state_connection.endpoint_label(), "ESTABLISHED");
}
