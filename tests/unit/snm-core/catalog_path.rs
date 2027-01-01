use super::*;

#[test]
fn windows_paths_are_host_independent_canonical_lower_forward_slash_paths() {
    assert_eq!(
        normalize_catalog_exe_path("windows", r"C:\Windows\System32\Svchost.EXE"),
        "c:/windows/system32/svchost.exe"
    );
    assert_eq!(
        normalize_catalog_exe_path("windows", r"\\?\C:\Windows\System32\svchost.exe"),
        "c:/windows/system32/svchost.exe"
    );
    assert_eq!(
        normalize_runtime_exe_path(r"C:\Windows\System32\Svchost.EXE"),
        "c:/windows/system32/svchost.exe"
    );
}

#[test]
fn posix_paths_keep_case_and_collapse_interior_slashes() {
    assert_eq!(
        normalize_runtime_exe_path("/System/Library//CoreServices/ReportCrash"),
        "/System/Library/CoreServices/ReportCrash"
    );
}

#[test]
fn protected_windows_locations_are_exactly_bounded() {
    assert!(is_protected_windows_exe_path(
        "c:/windows/system32/svchost.exe"
    ));
    assert!(is_protected_windows_exe_path(
        "c:/windows/syswow64/curl.exe"
    ));
    assert!(is_protected_windows_exe_path("c:/windows/explorer.exe"));
    assert!(!is_protected_windows_exe_path(
        "c:/windows/temp/svchost.exe"
    ));
    assert!(!is_protected_windows_exe_path("c:/users/alice/svchost.exe"));
    assert!(!is_protected_windows_exe_path(
        "c:/windows/system32/../temp/svchost.exe"
    ));
}

#[test]
fn protected_macos_locations_are_exactly_bounded() {
    assert!(is_protected_macos_exe_path("/usr/libexec/configd"));
    assert!(is_protected_macos_exe_path(
        "/System/Library/CoreServices/ReportCrash"
    ));
    assert!(!is_protected_macos_exe_path(
        "/Applications/Safari.app/Contents/MacOS/Safari"
    ));
    assert!(!is_protected_macos_exe_path("/usr/local/bin/brew"));
    assert!(!is_protected_macos_exe_path("/Systematic/configd"));
    assert!(!is_protected_macos_exe_path("/System"));
    assert!(!is_protected_macos_exe_path("/usr/libexec/"));
    assert!(!is_protected_macos_exe_path("/usr/libexec/../tmp/configd"));
}

#[test]
fn protected_linux_locations_are_exactly_bounded() {
    for path in [
        "/usr/bin/firefox",
        "/usr/sbin/sshd",
        "/usr/libexec/accounts-daemon",
        "/usr/lib/systemd/systemd-resolved",
        "/usr/games/lutris",
        "/bin/systemctl",
        "/sbin/ip",
        "/lib/udev/udevd",
        "/lib64/ld-linux-x86-64.so.2",
        "/libexec/polkitd",
    ] {
        assert!(is_protected_linux_exe_path(path), "{path}");
    }
    for path in [
        "/usr/local/bin/brew",
        "/opt/vendor/tool",
        "/snap/bin/firefox",
        "/var/lib/flatpak/app/org.example.Runner",
        "/home/alice/.local/bin/tool",
        "/tmp/systemd-resolved",
        "/usr/bin/../tmp/tool",
        "/usr/bin",
        "usr/bin/firefox",
    ] {
        assert!(!is_protected_linux_exe_path(path), "{path}");
    }
    assert!(is_protected_catalog_exe_path("linux", "/usr/bin/firefox"));
    assert!(!is_protected_catalog_exe_path("any", "/usr/bin/firefox"));
}
