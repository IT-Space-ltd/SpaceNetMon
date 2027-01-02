use crate::catalog::CatalogLocationHintFact;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparedInstallFolders {
    /// Concrete current-system install folders after approved variable/home
    /// expansion. These are explanatory review facts only.
    pub folders: Vec<String>,
    /// Number of catalog location hints declared for the current system before
    /// expansion. Zero means PB-C03 must not fire for lack of a system list.
    pub current_os_hint_count: usize,
    /// Hints that could not be made concrete without guessing. Their presence
    /// suppresses mismatch detection because absence from the resolved subset
    /// cannot prove absence from the complete owner-approved list.
    pub unresolved_hint_count: usize,
}

pub fn current_catalog_os() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(target_os = "freebsd")]
    {
        "freebsd"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "linux"
    )))]
    {
        "unsupported"
    }
}

pub fn prepare_install_folder_hints(
    hints: &[CatalogLocationHintFact],
    os: &str,
    variable_value: impl Fn(&str) -> Option<String>,
    home: Option<&str>,
) -> PreparedInstallFolders {
    let mut folders = BTreeSet::new();
    let mut current_os_hint_count = 0;
    let mut unresolved_hint_count = 0;
    for hint in hints.iter().filter(|hint| hint.os == os) {
        current_os_hint_count += 1;
        match expand_install_folder(&hint.install_folder, os, &variable_value, home)
            .filter(|folder| path_is_lexically_concrete_for_os(folder, os))
        {
            Some(folder) => {
                folders.insert(folder);
            }
            None => unresolved_hint_count += 1,
        }
    }
    PreparedInstallFolders {
        folders: folders.into_iter().collect(),
        current_os_hint_count,
        unresolved_hint_count,
    }
}

fn expand_install_folder(
    folder: &str,
    os: &str,
    variable_value: &impl Fn(&str) -> Option<String>,
    home: Option<&str>,
) -> Option<String> {
    let folder = folder.trim();
    if folder.is_empty() {
        return None;
    }
    if os == "windows" {
        let normalized = folder.replace('/', "\\");
        if windows_absolute_path(&normalized) {
            return Some(trim_trailing_windows_separators(&normalized));
        }
        let lower = normalized.to_ascii_lowercase();
        for (variable, env_names) in [
            ("%programfiles%\\", &["ProgramFiles"][..]),
            ("%programfiles(x86)%\\", &["ProgramFiles(x86)"][..]),
            ("%programdata%\\", &["ProgramData"][..]),
            ("%localappdata%\\", &["LocalAppData"][..]),
            ("%appdata%\\", &["AppData"][..]),
            ("%userprofile%\\", &["UserProfile"][..]),
        ] {
            if lower.starts_with(variable) {
                let rest = &normalized[variable.len()..];
                let base = env_names
                    .iter()
                    .find_map(|name| variable_value(name))
                    .or_else(|| {
                        if variable == "%userprofile%\\" {
                            home.map(str::to_string)
                        } else {
                            None
                        }
                    })?;
                let base = base.trim().replace('/', "\\");
                if !windows_absolute_path(&base) {
                    return None;
                }
                let base = trim_trailing_windows_separators(&base);
                return Some(if base.ends_with('\\') {
                    format!("{base}{rest}")
                } else {
                    format!("{base}\\{rest}")
                });
            }
        }
        return None;
    }

    if let Some(rest) = folder.strip_prefix("~/") {
        let home = home?.trim().trim_end_matches('/');
        if !home.starts_with('/') || home.len() <= 1 || rest.is_empty() {
            return None;
        }
        return Some(format!("{home}/{rest}"));
    }
    folder
        .starts_with('/')
        .then(|| trim_trailing_posix_separators(folder))
}

fn trim_trailing_posix_separators(value: &str) -> String {
    let trimmed = value.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn trim_trailing_windows_separators(value: &str) -> String {
    let trimmed = value.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    }
}

fn windows_absolute_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

fn posix_segments(value: &str) -> Option<Vec<&str>> {
    if !value.starts_with('/') {
        return None;
    }
    let mut segments = Vec::new();
    for segment in value.split('/').filter(|segment| !segment.is_empty()) {
        if segment == ".." {
            return None;
        }
        if segment != "." {
            segments.push(segment);
        }
    }
    Some(segments)
}

fn windows_segments(value: &str) -> Option<Vec<String>> {
    let normalized = value.trim().replace('/', "\\");
    if !windows_absolute_path(&normalized) {
        return None;
    }
    let mut segments = Vec::new();
    for segment in normalized.split('\\').filter(|segment| !segment.is_empty()) {
        if segment == ".." {
            return None;
        }
        if segment != "." {
            segments.push(segment.to_ascii_lowercase());
        }
    }
    Some(segments)
}

fn descendant_segments<T: PartialEq>(path: &[T], folder: &[T]) -> bool {
    path.len() > folder.len() && path.starts_with(folder)
}

/// Lexical folder membership only. Symlinks are deliberately not resolved:
/// resolving them would change the meaning of the catalog's factual install
/// folder and could overclaim identity. Paths containing traversal segments do
/// not match because a lexical comparison cannot prove their filesystem target.
pub fn path_within_install_folder(exe_path: &str, install_folder: &str, os: &str) -> bool {
    if os == "windows" {
        let Some(path) = windows_segments(exe_path) else {
            return false;
        };
        let Some(folder) = windows_segments(install_folder) else {
            return false;
        };
        descendant_segments(&path, &folder)
    } else {
        let Some(path) = posix_segments(exe_path.trim()) else {
            return false;
        };
        let Some(folder) = posix_segments(install_folder.trim()) else {
            return false;
        };
        descendant_segments(&path, &folder)
    }
}

/// Whether the observed path is absolute and lexically concrete enough for a
/// boundary comparison. Dot segments and repeated separators are harmless;
/// traversal, relative paths, and malformed Windows paths are unproven.
pub fn path_is_lexically_concrete_for_os(path: &str, os: &str) -> bool {
    if os == "windows" {
        windows_segments(path).is_some()
    } else {
        posix_segments(path.trim()).is_some()
    }
}

/// Parent folder used only to fill the owner-approved `{folder}` placeholder.
/// It preserves the observed path spelling instead of canonicalizing it.
pub fn parent_folder_for_os(exe_path: &str, os: &str) -> Option<String> {
    let value = exe_path.trim();
    if value.is_empty() {
        return None;
    }
    if os == "windows" {
        let normalized = value.replace('/', "\\");
        let index = normalized.rfind('\\')?;
        if index == 2 && normalized.as_bytes().get(1) == Some(&b':') {
            return Some(normalized[..=index].to_string());
        }
        (index > 0).then(|| normalized[..index].to_string())
    } else {
        let index = value.rfind('/')?;
        if index == 0 {
            Some("/".to_string())
        } else {
            Some(value[..index].to_string())
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-app/catalog_install.rs"]
mod tests;
