//! Shared catalog executable-path normalization and protected-location rules.
//!
//! These helpers are platform-independent data normalization only. They do not
//! inspect the local filesystem and make no claim about code signatures.

/// Normalize an executable path for a catalog identifier whose target platform
/// is known. Windows catalog paths use lowercase ASCII and forward slashes so
/// builder output is independent of the host that rebuilds the catalog.
pub fn normalize_catalog_exe_path(platform: &str, path: &str) -> String {
    let trimmed = path.trim();
    if platform.eq_ignore_ascii_case("windows") {
        normalize_windows_exe_path(trimmed)
    } else {
        normalize_posix_exe_path(trimmed)
    }
}

/// Normalize a runtime executable path when the process platform is not part
/// of the lookup API. Only explicit drive-letter Windows paths are folded;
/// POSIX paths keep their case because case-sensitive APFS volumes exist.
pub fn normalize_runtime_exe_path(path: &str) -> String {
    let trimmed = path.trim();
    if looks_like_windows_drive_path(trimmed) {
        normalize_windows_exe_path(trimmed)
    } else {
        normalize_posix_exe_path(trimmed)
    }
}

fn normalize_posix_exe_path(path: &str) -> String {
    collapse_posix_slashes(path)
}

fn normalize_windows_exe_path(path: &str) -> String {
    let mut value = path.trim().replace('\\', "/");
    if let Some(rest) = value
        .strip_prefix("//?/")
        .or_else(|| value.strip_prefix("//./"))
    {
        value = rest.to_string();
    }
    collapse_posix_slashes(&value).to_lowercase()
}

fn collapse_posix_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut last_was_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !last_was_slash {
                out.push(ch);
            }
            last_was_slash = true;
        } else {
            out.push(ch);
            last_was_slash = false;
        }
    }
    out
}

fn looks_like_windows_drive_path(path: &str) -> bool {
    let slashes = path.replace('\\', "/");
    let without_device_prefix = slashes
        .strip_prefix("//?/")
        .or_else(|| slashes.strip_prefix("//./"))
        .unwrap_or(&slashes);
    let bytes = without_device_prefix.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

fn has_component_traversal_or_control(path: &str) -> bool {
    path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|component| component == "." || component == "..")
}

fn under_posix_directory(path: &str, directory: &str) -> bool {
    path.strip_prefix(directory)
        .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/'))
}

/// True only for the macOS locations CAT-61 treats as protected by System
/// Integrity Protection. The input must already be normalized.
pub fn is_protected_macos_exe_path(path: &str) -> bool {
    if has_component_traversal_or_control(path) || !path.starts_with('/') {
        return false;
    }
    [
        "/System",
        "/usr/libexec",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ]
    .iter()
    .any(|directory| under_posix_directory(path, directory))
}

/// True only for root-owned Linux system executable locations. The input must
/// already be normalized. This remains path-shape evidence only: user,
/// portable, Homebrew, distributionless `/opt`, snap, Flatpak, and `/usr/local`
/// installations are deliberately outside the protected boundary.
pub fn is_protected_linux_exe_path(path: &str) -> bool {
    if has_component_traversal_or_control(path) || !path.starts_with('/') {
        return false;
    }
    [
        "/usr/bin",
        "/usr/sbin",
        "/usr/libexec",
        "/usr/lib",
        "/usr/games",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/libexec",
    ]
    .iter()
    .any(|directory| under_posix_directory(path, directory))
}

/// True only for the Windows System32/SysWOW64/direct-Windows locations
/// allowed by CAT-61. The input must already be normalized to lowercase
/// forward-slash form.
pub fn is_protected_windows_exe_path(path: &str) -> bool {
    if has_component_traversal_or_control(path) {
        return false;
    }
    for directory in ["c:/windows/system32/", "c:/windows/syswow64/"] {
        if let Some(rest) = path.strip_prefix(directory) {
            return !rest.is_empty() && !rest.starts_with('/');
        }
    }
    if let Some(rest) = path.strip_prefix("c:/windows/") {
        return !rest.is_empty() && !rest.contains('/');
    }
    false
}

/// Validate a normalized catalog path for its explicit identifier platform.
pub fn is_protected_catalog_exe_path(platform: &str, normalized_path: &str) -> bool {
    if platform.eq_ignore_ascii_case("macos") {
        is_protected_macos_exe_path(normalized_path)
    } else if platform.eq_ignore_ascii_case("windows") {
        is_protected_windows_exe_path(normalized_path)
    } else if platform.eq_ignore_ascii_case("linux") {
        is_protected_linux_exe_path(normalized_path)
    } else {
        false
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-core/catalog_path.rs"]
mod tests;
