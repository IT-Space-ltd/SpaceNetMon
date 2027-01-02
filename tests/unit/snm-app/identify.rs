use super::*;

#[test]
fn normalization_rules() {
    assert_eq!(normalize_windows_service("CDPUserSvc_1a2b3c"), "cdpusersvc");
    assert_eq!(normalize_exe_name("Svchost.EXE"), "svchost");
    assert_eq!(
        systemd_template("getty@tty1.service").as_deref(),
        Some("getty@.service")
    );
    assert!(normalize_domain("EXAMPLE.COM.").ends_with("example.com"));
}

#[test]
fn normalize_exe_name_limited_matches_legacy_lowercase_strip_then_truncate() {
    let legacy = |value: &str| {
        value
            .trim()
            .to_lowercase()
            .trim_end_matches(".exe")
            .to_string()
    };
    let truncate = |value: &str, max_bytes: usize| {
        let mut end = 0;
        for (index, ch) in value.char_indices() {
            let next = index + ch.len_utf8();
            if next > max_bytes {
                break;
            }
            end = next;
        }
        value[..end].to_string()
    };
    for value in [
        "Svchost.EXE",
        "tool.exe.exe",
        "tool.EXE.exe",
        "étool.EXE",
        "İstanbul.exe",
        "  spaced.exe  ",
        ".exe",
        "exe.exe",
        "unterminated.ex",
        &format!("{}é.EXE", "a".repeat(260)),
        &format!("{}.exe", "é".repeat(200)),
    ] {
        let expected = legacy(value);
        assert_eq!(normalize_exe_name(value), expected, "unlimited {value:?}");
        for limit in [0_usize, 1, 3, 4, 5, 17, 253] {
            assert_eq!(
                normalize_exe_name_limited(value, limit),
                truncate(&expected, limit),
                "limited {value:?} at {limit}"
            );
        }
    }
}

#[test]
fn fast_identity_keeps_only_process_facts_without_pid_zero_platform_lookup() {
    let identity = collect_identity_fast(0, "Example", "/opt/Example/bin/example");
    assert_eq!(identity.exe_name, "example");
    assert_eq!(identity.exe_path, "/opt/Example/bin/example");
    assert!(identity.publisher.is_empty());
    assert!(identity.package.is_empty());
    assert!(identity.desktop_name.is_empty());
    assert!(identity.service_descriptions.is_empty());
    assert!(!identity.enriched);
}

#[test]
fn windows_expected_location_golden_preserves_legacy_rule_matrix() {
    let system32_or_syswow64_names = [
        "applicationframehost",
        "audiodg",
        "backgroundtaskhost",
        "bitsadmin",
        "certutil",
        "conhost",
        "consent",
        "csrss",
        "ctfmon",
        "dashost",
        "dllhost",
        "dwm",
        "fontdrvhost",
        "logonui",
        "lsass",
        "mscopilot",
        "msdtc",
        "msiexec",
        "mstsc",
        "musnotification",
        "netsh",
        "nslookup",
        "rdpclip",
        "runtimebroker",
        "securityhealthservice",
        "services",
        "sgrmbroker",
        "sihost",
        "smss",
        "spoolsv",
        "sppsvc",
        "svchost",
        "taskhostw",
        "usoclient",
        "usocoreworker",
        "w32tm",
        "werfault",
        "wininit",
        "winlogon",
        "wmiprvse",
        "wudfhost",
    ];
    for name in system32_or_syswow64_names {
        let system32 = format!("c:\\windows\\system32\\{name}.exe");
        let syswow64 = format!("c:\\windows\\syswow64\\{name}.exe");
        let user_copy = format!("c:\\users\\alice\\{name}.exe");
        assert!(
            !windows_system_process_outside_expected_location(name, &system32),
            "{name} system32"
        );
        assert!(
            !windows_system_process_outside_expected_location(name, &syswow64),
            "{name} syswow64"
        );
        assert!(
            windows_system_process_outside_expected_location(name, &user_copy),
            "{name} user copy"
        );
    }

    for name in ["mousocoreworker", "wuauclt"] {
        let system32 = format!("c:\\windows\\system32\\{name}.exe");
        let uus = format!("c:\\windows\\uus\\amd64\\{name}.exe");
        let user_copy = format!("c:\\users\\alice\\{name}.exe");
        assert!(!windows_system_process_outside_expected_location(
            name, &system32
        ));
        assert!(!windows_system_process_outside_expected_location(
            name, &uus
        ));
        assert!(windows_system_process_outside_expected_location(
            name, &user_copy
        ));
    }

    assert!(!windows_system_process_outside_expected_location(
        "tiworker",
        "c:\\windows\\servicing\\tiworker.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "tiworker",
        "c:\\windows\\winsxs\\amd64_microsoft-windows-servicingstack\\tiworker.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "tiworker",
        "c:\\windows\\system32\\tiworker.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "trustedinstaller",
        "c:\\windows\\servicing\\trustedinstaller.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "trustedinstaller",
        "c:\\windows\\winsxs\\amd64_microsoft-windows-servicingstack\\trustedinstaller.exe"
    ));

    let systemapps_names = [
        "searchapp",
        "searchhost",
        "sechealthui",
        "shellexperiencehost",
        "startmenuexperiencehost",
        "textinputhost",
    ];
    for name in systemapps_names {
        let systemapps =
            format!("c:\\windows\\systemapps\\microsoft.package_cw5n1h2txyewy\\{name}.exe");
        let system32 = format!("c:\\windows\\system32\\{name}.exe");
        assert!(!windows_system_process_outside_expected_location(
            name,
            &systemapps
        ));
        assert!(windows_system_process_outside_expected_location(
            name, &system32
        ));
    }

    assert!(!windows_system_process_outside_expected_location(
        "explorer",
        "c:\\windows\\explorer.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "explorer",
        "c:\\windows\\syswow64\\explorer.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "explorer",
        "c:\\windows\\system32\\explorer.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "explorer",
        "c:\\windows\\explorer.exe\\nested\\explorer.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "curl",
        "c:\\users\\alice\\tools\\curl.exe"
    ));
}

#[test]
fn expected_location_fake_tmp_system_process_is_flagged_on_each_platform() {
    for (platform, name, path) in [
        (
            ExpectedLocationPlatform::Windows,
            "svchost",
            "/tmp/svchost.exe",
        ),
        (
            ExpectedLocationPlatform::Linux,
            "systemd-timesyncd",
            "/tmp/systemd-timesyncd",
        ),
        (ExpectedLocationPlatform::MacOs, "configd", "/tmp/configd"),
        (ExpectedLocationPlatform::FreeBsd, "sshd", "/tmp/sshd"),
    ] {
        assert!(
            system_process_outside_expected_location(platform, name, path),
            "{platform:?} {name} at {path}"
        );
    }
}

#[test]
fn expected_location_normal_install_paths_are_accepted_on_each_platform() {
    for (platform, name, path) in [
        (
            ExpectedLocationPlatform::Windows,
            "svchost",
            "c:\\windows\\system32\\svchost.exe",
        ),
        (
            ExpectedLocationPlatform::Linux,
            "systemd-timesyncd",
            "/usr/lib/systemd/systemd-timesyncd",
        ),
        (
            ExpectedLocationPlatform::MacOs,
            "configd",
            "/usr/libexec/configd",
        ),
        (ExpectedLocationPlatform::FreeBsd, "sshd", "/usr/sbin/sshd"),
    ] {
        assert!(
            !system_process_outside_expected_location(platform, name, path),
            "{platform:?} {name} at {path}"
        );
    }
}

#[test]
fn linux_expected_location_names_cover_verified_system_daemon_install_paths() {
    for (name, path) in [
        ("accounts-daemon", "/usr/libexec/accounts-daemon"),
        ("avahi-daemon", "/usr/sbin/avahi-daemon"),
        ("bluetoothd", "/usr/libexec/bluetooth/bluetoothd"),
        ("chronyd", "/usr/sbin/chronyd"),
        ("cron", "/usr/sbin/cron"),
        ("cups-browsed", "/usr/sbin/cups-browsed"),
        ("cupsd", "/usr/sbin/cupsd"),
        ("dbus-daemon", "/usr/bin/dbus-daemon"),
        ("dnsmasq", "/usr/sbin/dnsmasq"),
        ("fwupd", "/usr/libexec/fwupd/fwupd"),
        ("ModemManager", "/usr/sbin/ModemManager"),
        ("NetworkManager", "/usr/sbin/NetworkManager"),
        ("packagekitd", "/usr/libexec/packagekitd"),
        ("polkitd", "/usr/lib/polkit-1/polkitd"),
        ("rsyslogd", "/usr/sbin/rsyslogd"),
        ("snapd", "/usr/lib/snapd/snapd"),
        ("sshd", "/usr/sbin/sshd"),
        ("systemd", "/usr/lib/systemd/systemd"),
        ("systemd-journald", "/usr/lib/systemd/systemd-journald"),
        ("systemd-logind", "/usr/lib/systemd/systemd-logind"),
        ("systemd-networkd", "/usr/lib/systemd/systemd-networkd"),
        ("systemd-resolved", "/usr/lib/systemd/systemd-resolved"),
        ("systemd-timesyncd", "/usr/lib/systemd/systemd-timesyncd"),
        ("systemd-udevd", "/usr/lib/systemd/systemd-udevd"),
        ("udisksd", "/usr/libexec/udisks2/udisksd"),
        ("upowerd", "/usr/libexec/upowerd"),
        ("wpa_supplicant", "/usr/sbin/wpa_supplicant"),
    ] {
        assert!(
            !system_process_outside_expected_location(ExpectedLocationPlatform::Linux, name, path),
            "{name} at {path}"
        );
        let fake = format!("/tmp/{name}");
        assert!(
            system_process_outside_expected_location(ExpectedLocationPlatform::Linux, name, &fake),
            "{name} at {fake}"
        );
    }
}

#[test]
fn linux_distribution_specific_system_roots_are_not_flagged() {
    for path in [
        "/nix/store/hash-systemd-256/lib/systemd/systemd-timesyncd",
        "/run/current-system/sw/lib/systemd/systemd-timesyncd",
        "/gnu/store/hash-systemd-256/lib/systemd/systemd-timesyncd",
        "/snap/core/current/usr/lib/systemd/systemd-timesyncd",
        "/var/lib/flatpak/runtime/example/active/files/systemd-timesyncd",
    ] {
        assert!(
            !system_process_outside_expected_location(
                ExpectedLocationPlatform::Linux,
                "systemd-timesyncd",
                path
            ),
            "{path}"
        );
    }
    assert!(system_process_outside_expected_location(
        ExpectedLocationPlatform::Linux,
        "systemd-timesyncd",
        "/opt/systemd-timesyncd"
    ));
}

#[test]
fn macos_expected_location_names_cover_verified_apple_daemon_install_paths() {
    for (name, path) in [
        ("airportd", "/usr/libexec/airportd"),
        (
            "apsd",
            "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd",
        ),
        (
            "cloudd",
            "/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd",
        ),
        ("configd", "/usr/libexec/configd"),
        ("locationd", "/usr/libexec/locationd"),
        ("mDNSResponder", "/usr/sbin/mDNSResponder"),
        ("netbiosd", "/usr/sbin/netbiosd"),
        ("networkserviceproxy", "/usr/libexec/networkserviceproxy"),
        ("nsurlsessiond", "/usr/libexec/nsurlsessiond"),
        ("rapportd", "/usr/libexec/rapportd"),
        ("sharingd", "/usr/libexec/sharingd"),
        ("sshd", "/usr/sbin/sshd"),
        (
            "softwareupdated",
            "/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated",
        ),
        ("symptomsd", "/usr/libexec/symptomsd"),
        ("syspolicyd", "/usr/libexec/syspolicyd"),
        ("trustd", "/usr/libexec/trustd"),
    ] {
        assert!(
            !system_process_outside_expected_location(ExpectedLocationPlatform::MacOs, name, path),
            "{name} at {path}"
        );
        let fake = format!("/tmp/{name}");
        assert!(
            system_process_outside_expected_location(ExpectedLocationPlatform::MacOs, name, &fake),
            "{name} at {fake}"
        );
    }
    assert!(system_process_outside_expected_location(
        ExpectedLocationPlatform::MacOs,
        "configd",
        "/usr/local/bin/configd"
    ));
    assert!(!system_process_outside_expected_location(
        ExpectedLocationPlatform::MacOs,
        "configd",
        "/Library/Apple/usr/libexec/configd"
    ));
}

#[test]
fn freebsd_expected_location_names_cover_normal_system_and_ports_paths() {
    for (name, path) in [
        ("avahi-daemon", "/usr/local/sbin/avahi-daemon"),
        ("chronyd", "/usr/local/sbin/chronyd"),
        ("cron", "/usr/sbin/cron"),
        ("cupsd", "/usr/local/sbin/cupsd"),
        ("dbus-daemon", "/usr/local/bin/dbus-daemon"),
        ("dhclient", "/sbin/dhclient"),
        ("nfsd", "/usr/sbin/nfsd"),
        ("rpcbind", "/usr/sbin/rpcbind"),
        ("rsyslogd", "/usr/local/sbin/rsyslogd"),
        ("sshd", "/usr/sbin/sshd"),
        ("syslogd", "/usr/sbin/syslogd"),
        ("wpa_supplicant", "/usr/sbin/wpa_supplicant"),
    ] {
        assert!(
            !system_process_outside_expected_location(
                ExpectedLocationPlatform::FreeBsd,
                name,
                path
            ),
            "{name} at {path}"
        );
        let fake = format!("/tmp/{name}");
        assert!(
            system_process_outside_expected_location(
                ExpectedLocationPlatform::FreeBsd,
                name,
                &fake
            ),
            "{name} at {fake}"
        );
    }
}

#[test]
fn expected_location_prefixes_are_directory_or_exact_file_matches() {
    assert!(expected_location_prefix_matches(
        "c:\\windows\\system32\\",
        "c:\\windows\\system32\\svchost.exe"
    ));
    assert!(!expected_location_prefix_matches(
        "c:\\windows\\system32\\",
        "c:\\windows\\system32evil\\svchost.exe"
    ));
    assert!(expected_location_prefix_matches(
        "c:\\windows\\explorer.exe",
        "c:\\windows\\explorer.exe"
    ));
    assert!(!expected_location_prefix_matches(
        "c:\\windows\\explorer.exe",
        "c:\\windows\\explorer.exe\\nested\\explorer.exe"
    ));
}

#[test]
fn windows_system_process_location_rules_are_conservative() {
    assert!(windows_system_process_outside_expected_location(
        "svchost",
        "c:\\users\\alice\\svchost.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "svchost",
        "c:\\windows\\system32\\svchost.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "svchost",
        "c:\\windows\\syswow64\\svchost.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "curl",
        "c:\\users\\alice\\tools\\curl.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "netsh",
        "c:\\users\\alice\\tools\\netsh.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "netsh",
        "c:\\windows\\system32\\netsh.exe"
    ));
}

#[test]
fn windows_versioned_system_locations_are_accepted_only_where_verified() {
    assert!(!windows_system_process_outside_expected_location(
        "mousocoreworker",
        "c:\\windows\\uus\\amd64\\mousocoreworker.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "mousocoreworker",
        "c:\\users\\alice\\mousocoreworker.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "startmenuexperiencehost",
        "c:\\windows\\systemapps\\microsoft.windows.startmenuexperiencehost_cw5n1h2txyewy\\startmenuexperiencehost.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "startmenuexperiencehost",
        "c:\\users\\alice\\startmenuexperiencehost.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "explorer",
        "c:\\windows\\explorer.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "explorer",
        "c:\\windows\\syswow64\\explorer.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "tiworker",
        "c:\\windows\\winsxs\\amd64_microsoft-windows-servicingstack\\tiworker.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "tiworker",
        "c:\\users\\alice\\tiworker.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "tiworker",
        "c:\\windows\\system32\\tiworker.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "trustedinstaller",
        "c:\\windows\\servicing\\trustedinstaller.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "trustedinstaller",
        "c:\\windows\\system32\\trustedinstaller.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "mscopilot",
        "c:\\windows\\system32\\microsoft-edge-webview\\mscopilot.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "mscopilot",
        "c:\\users\\alice\\mscopilot.exe"
    ));
    assert!(!windows_system_process_outside_expected_location(
        "sechealthui",
        "c:\\windows\\systemapps\\microsoft.windows.sechealthui_cw5n1h2txyewy\\sechealthui.exe"
    ));
    assert!(windows_system_process_outside_expected_location(
        "sechealthui",
        "c:\\users\\alice\\sechealthui.exe"
    ));
}

#[test]
fn outermost_app_bundle_wins_for_nested_helpers() {
    let nested = "/Applications/Example.app/Contents/Frameworks/Example Helper.app/Contents/MacOS/Example Helper";
    assert_eq!(
        outermost_app_bundle(nested).as_deref(),
        Some("/Applications/Example.app")
    );
    assert_eq!(
        outermost_app_bundle("/Applications/Example.app/Contents/MacOS/Example").as_deref(),
        Some("/Applications/Example.app")
    );
    assert!(outermost_app_bundle("/usr/bin/example").is_none());
}

#[test]
fn macos_bundle_identifier_is_read_from_xml_info_plist() {
    let root = std::env::temp_dir().join(format!(
        "spacenetmon-bundle-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let contents = root.join("Example.app").join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).expect("bundle test directory");
    std::fs::write(
        contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key>
<string>com.example.TestApp</string>
</dict></plist>"#,
    )
    .expect("bundle test plist");
    let exe = contents.join("MacOS").join("TestApp");
    assert_eq!(
        macos_bundle_identity(exe.to_str().expect("utf-8 test path")).as_deref(),
        Some("com.example.testapp")
    );
    let _ = std::fs::remove_dir_all(root);
}
fn windows_system_process_outside_expected_location(name: &str, path: &str) -> bool {
    system_process_outside_expected_location(ExpectedLocationPlatform::Windows, name, path)
}

#[test]
fn identity_keys_identifier_text_and_base_derivation_are_stable() {
    let mut identity = base_identity(42, "Example App", "/opt/Example/bin/ExampleTool.EXE");
    assert_eq!(identity.exe_name, "exampletool.exe");
    assert_eq!(
        identity.strongest_key(),
        "exe_path:/opt/Example/bin/ExampleTool.EXE"
    );
    push_service_identifier(&mut identity, "systemd_unit", "example.service".into());
    push_service_identifier(&mut identity, "systemd_unit", "example.service".into());
    push_service_identifier(&mut identity, "systemd_unit", String::new());
    assert_eq!(identity.service_identifiers.len(), 1);
    assert_eq!(identity.strongest_key(), "systemd_unit:example.service");
    identity.publisher = "Example Publisher".into();
    identity.package = "example-package".into();
    let text = identity.identifiers_text();
    assert!(text.contains("pid=42"));
    assert!(text.contains("exe_name=exampletool.exe"));
    assert!(text.contains("systemd_unit=example.service"));
    assert!(text.contains("publisher=Example Publisher"));
    assert!(text.contains("package=example-package"));

    let empty = ItemIdentity {
        app_name: "Fallback".into(),
        exe_name: "tool".into(),
        ..Default::default()
    };
    assert_eq!(empty.strongest_key(), "exe_name:tool");
    let app_only = ItemIdentity {
        app_name: "Fallback".into(),
        ..Default::default()
    };
    assert_eq!(app_only.strongest_key(), "app:Fallback");
}

#[test]
fn bundle_plist_domain_template_and_desktop_parsers_cover_explicit_shapes() {
    assert_eq!(
        outermost_app_bundle(
            "/Applications/Outer.app/Contents/Helpers/Inner.app/Contents/MacOS/tool"
        )
        .as_deref(),
        Some("/Applications/Outer.app")
    );
    assert_eq!(outermost_app_bundle(""), None);
    let plist = r#"<plist><dict><key>CFBundleIdentifier</key><string>com.example.Tool&amp;Co</string></dict></plist>"#;
    assert_eq!(
        plist_string_value(plist, "CFBundleIdentifier").as_deref(),
        Some("com.example.Tool&Co")
    );
    assert_eq!(plist_string_value("<key>x</key>", "missing"), None);
    assert_eq!(normalize_domain("ExAmPLe.COM."), "example.com");
    assert_eq!(systemd_template("@.service"), None);
    assert_eq!(systemd_template("unit@instance"), None);

    #[cfg(target_os = "linux")]
    {
        let desktop = "[Desktop Entry]\nName=Example\nExec=\"/opt/example/bin/example\" %U\n[Other]\nName=Wrong\n";
        assert_eq!(desktop_value(desktop, "Name"), "Example");
        assert_eq!(desktop_value(desktop, "Missing"), "");
        assert_eq!(
            desktop_executable_name("\"/opt/example/bin/example\" %U"),
            "example"
        );
        assert_eq!(
            desktop_executable_name("env FOO=bar /opt/example/bin/example %U"),
            "example"
        );
    }
}

#[test]
fn expected_location_helpers_and_empty_system_properties_are_exact() {
    assert!(expected_location_prefix_matches(
        "/usr/sbin/",
        "/usr/sbin/sshd"
    ));
    assert!(!expected_location_prefix_matches(
        "/usr/sbin",
        "/usr/sbin/sshd"
    ));
    assert!(expected_location_prefix_matches("/usr/sbin", "/usr/sbin"));
    assert!(!expected_location_rules(ExpectedLocationPlatform::Linux).is_empty());
    assert!(!expected_location_rules(ExpectedLocationPlatform::MacOs).is_empty());
    assert!(!expected_location_rules(ExpectedLocationPlatform::FreeBsd).is_empty());
    #[cfg(target_os = "linux")]
    assert_eq!(
        current_expected_location_platform(),
        Some(ExpectedLocationPlatform::Linux)
    );
    assert!(!system_process_outside_expected_location(
        ExpectedLocationPlatform::Linux,
        "definitely-not-a-system-rule",
        "/tmp/binary"
    ));
    assert!(systemd_unit_property("", "Description").is_empty());
}
