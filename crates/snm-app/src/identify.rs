use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct ItemIdentity {
    pub pid: u32,
    pub app_name: String,
    pub exe_path: String,
    pub exe_name: String,
    pub service_identifiers: Vec<(String, String)>,
    pub service_descriptions: Vec<(String, String)>,
    pub publisher: String,
    pub signing_identity: String,
    pub package: String,
    pub package_summary: String,
    pub desktop_name: String,
    pub desktop_comment: String,
    pub unexpected_location: bool,
}

impl ItemIdentity {
    pub fn strongest_key(&self) -> String {
        if let Some((kind, value)) = self.service_identifiers.first() {
            return format!("{kind}:{value}");
        }
        if !self.exe_path.is_empty() {
            return format!("exe_path:{}", self.exe_path);
        }
        if !self.exe_name.is_empty() {
            return format!("exe_name:{}", self.exe_name);
        }
        format!("app:{}", self.app_name)
    }

    pub fn identifiers_text(&self) -> String {
        let mut lines = Vec::new();
        if self.pid != 0 {
            lines.push(format!("pid={}", self.pid));
        }
        if !self.exe_name.is_empty() {
            lines.push(format!("exe_name={}", self.exe_name));
        }
        if !self.exe_path.is_empty() {
            lines.push(format!("exe_path={}", self.exe_path));
        }
        for (kind, value) in &self.service_identifiers {
            lines.push(format!("{kind}={value}"));
        }
        if !self.publisher.is_empty() {
            lines.push(format!("publisher={}", self.publisher));
        }
        if !self.package.is_empty() {
            lines.push(format!("package={}", self.package));
        }
        lines.join("\n")
    }
}

pub fn collect_identity(pid: u32, app_name: &str, exe_path: &str) -> ItemIdentity {
    let file_name = Path::new(exe_path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let stem = Path::new(exe_path)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or(app_name);
    let mut identity = ItemIdentity {
        pid,
        app_name: app_name.to_string(),
        exe_path: exe_path.to_string(),
        exe_name: if file_name.is_empty() {
            stem.to_lowercase()
        } else {
            file_name.to_lowercase()
        },
        ..Default::default()
    };
    collect_service_identity(&mut identity);
    collect_signing_identity(&mut identity);
    collect_package_identity(&mut identity);
    collect_desktop_identity(&mut identity);
    mark_unexpected_location(&mut identity);
    identity
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn normalize_windows_service(value: &str) -> String {
    let lower = value.trim().to_lowercase();
    if let Some(pos) = lower.rfind('_') {
        let suffix = &lower[pos + 1..];
        if suffix.len() >= 4 && suffix.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return lower[..pos].to_string();
        }
    }
    lower
}

pub fn normalize_exe_name(value: &str) -> String {
    value
        .trim()
        .to_lowercase()
        .trim_end_matches(".exe")
        .to_string()
}

pub fn normalize_domain(value: &str) -> String {
    let lower = value.trim().trim_end_matches('.').to_lowercase();
    idna::domain_to_ascii(&lower).unwrap_or(lower)
}

pub fn systemd_template(value: &str) -> Option<String> {
    let (prefix, rest) = value.split_once('@')?;
    let (_, suffix) = rest.split_once('.')?;
    if prefix.is_empty() || suffix.is_empty() {
        return None;
    }
    Some(format!("{prefix}@.{suffix}"))
}

fn collect_service_identity(identity: &mut ItemIdentity) {
    #[cfg(target_os = "linux")]
    linux_service_identity(identity);
    #[cfg(target_os = "windows")]
    windows_service_identity(identity);
    #[cfg(target_os = "macos")]
    macos_service_identity(identity);
}

#[cfg(target_os = "linux")]
fn linux_service_identity(identity: &mut ItemIdentity) {
    if identity.pid == 0 {
        return;
    }
    if let Ok(cgroup) = std::fs::read_to_string(format!("/proc/{}/cgroup", identity.pid)) {
        for line in cgroup.lines() {
            if let Some(name) = line
                .rsplit('/')
                .next()
                .filter(|name| name.ends_with(".service"))
            {
                identity
                    .service_identifiers
                    .push(("systemd_unit".into(), name.to_string()));
                if let Some(template) = systemd_template(name) {
                    identity
                        .service_identifiers
                        .push(("systemd_unit".into(), template));
                }
                break;
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_service_identity(identity: &mut ItemIdentity) {
    if identity.pid == 0 {
        return;
    }
    let script = format!(
        "Get-CimInstance Win32_Service -Filter \"ProcessId={}\" | ForEach-Object {{ $_.Name }}",
        identity.pid
    );
    if let Ok(output) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let service = line.trim();
            if !service.is_empty() {
                identity
                    .service_identifiers
                    .push(("win_service".into(), normalize_windows_service(service)));
                if let Ok(description_output) = std::process::Command::new("sc.exe")
                    .args(["qdescription", service])
                    .output()
                {
                    let text = String::from_utf8_lossy(&description_output.stdout);
                    if let Some(line) = text
                        .lines()
                        .find(|line| line.trim_start().starts_with("DESCRIPTION"))
                    {
                        let description = line
                            .split_once(':')
                            .map(|(_, value)| value.trim().to_string())
                            .unwrap_or_default();
                        let description = resolve_windows_indirect_string(&description);
                        if !description.is_empty() {
                            identity
                                .service_descriptions
                                .push((normalize_windows_service(service), description));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn resolve_windows_indirect_string(value: &str) -> String {
    let trimmed = value.trim();
    if !trimmed.starts_with('@') {
        return value.to_string();
    }
    let escaped = trimmed.replace('\'', "''");
    let script = format!(
        "$source='{}';          Add-Type -Namespace NativeMethods -Name ShlwApiIndirect -MemberDefinition '[DllImport(\"shlwapi.dll\", CharSet=CharSet.Unicode)] public static extern uint SHLoadIndirectString(string source, System.Text.StringBuilder buffer, int bufferSize, System.IntPtr reserved);' -ErrorAction SilentlyContinue;          $buffer=New-Object System.Text.StringBuilder 2048;          $result=[NativeMethods.ShlwApiIndirect]::SHLoadIndirectString($source,$buffer,2048,[IntPtr]::Zero);          if ($result -eq 0 -and $buffer.Length -gt 0) {{ Write-Output $buffer.ToString() }}",
        escaped
    );
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .map(str::to_string)
        })
        .filter(|resolved| !resolved.trim().is_empty())
        .unwrap_or_else(|| value.to_string())
}

#[cfg(target_os = "macos")]
fn macos_service_identity(identity: &mut ItemIdentity) {
    if identity.pid == 0 {
        return;
    }
    if let Ok(output) = std::process::Command::new("launchctl")
        .args(["procinfo", &identity.pid.to_string()])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let line = line.trim();
            if let Some(label) = line
                .strip_prefix("label =")
                .or_else(|| line.strip_prefix("\"label\" ="))
            {
                let label = label.trim().trim_matches('"').trim_end_matches(';');
                if !label.is_empty() {
                    identity
                        .service_identifiers
                        .push(("launchd_label".into(), label.to_lowercase()));
                    break;
                }
            }
        }
    }
    if identity.service_identifiers.is_empty()
        && let Some(label) = macos_launchd_label_for_program(&identity.exe_path)
    {
        identity
            .service_identifiers
            .push(("launchd_label".into(), label));
    }
}

#[cfg(target_os = "macos")]
fn macos_launchd_label_for_program(program: &str) -> Option<String> {
    if program.is_empty() {
        return None;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let dirs = [
        "/System/Library/LaunchDaemons".to_string(),
        "/System/Library/LaunchAgents".to_string(),
        "/Library/LaunchDaemons".to_string(),
        "/Library/LaunchAgents".to_string(),
        format!("{home}/Library/LaunchAgents"),
    ];
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("plist") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if !text.contains(program) {
                continue;
            }
            if let Some(label) = plist_string_after_key(&text, "Label") {
                return Some(label.to_lowercase());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn plist_string_after_key(text: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let open = rest.find("<string>")? + 8;
    let close = rest[open..].find("</string>")?;
    Some(rest[open..open + close].trim().to_string())
}

pub fn local_system_text(identity: &ItemIdentity) -> (String, String) {
    let mut systemd_description = String::new();
    #[cfg(target_os = "linux")]
    {
        let unit = identity
            .service_identifiers
            .iter()
            .find(|(kind, _)| kind == "systemd_unit")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        if !unit.is_empty() {
            systemd_description = command_output(
                "systemctl",
                &["show", &unit, "-p", "Description", "--value"],
            )
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
            if systemd_description.is_empty() {
                systemd_description = systemd_unit_file_description(&unit);
            }
        }
    }
    let stem = normalize_exe_name(&identity.exe_name);
    let man_summary = if stem.is_empty() {
        String::new()
    } else {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            command_output("whatis", &[&stem])
                .lines()
                .find_map(|line| {
                    line.split_once(" - ")
                        .map(|(_, summary)| summary.trim().to_string())
                })
                .unwrap_or_default()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            String::new()
        }
    };
    (systemd_description, man_summary)
}

#[cfg(target_os = "linux")]
pub fn systemd_unit_property(unit: &str, property: &str) -> String {
    if unit.is_empty() {
        return String::new();
    }
    command_output("systemctl", &["show", unit, "-p", property, "--value"])
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[cfg(not(target_os = "linux"))]
pub fn systemd_unit_property(_unit: &str, _property: &str) -> String {
    String::new()
}

#[cfg(target_os = "linux")]
fn systemd_unit_file_description(unit: &str) -> String {
    [
        format!("/etc/systemd/system/{unit}"),
        format!("/usr/local/lib/systemd/system/{unit}"),
        format!("/usr/lib/systemd/system/{unit}"),
        format!("/lib/systemd/system/{unit}"),
    ]
    .into_iter()
    .find_map(|path| {
        std::fs::read_to_string(path)
            .ok()?
            .lines()
            .find_map(|line| line.trim().strip_prefix("Description=").map(str::to_string))
    })
    .unwrap_or_default()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_output(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).to_string())
        .unwrap_or_default()
}

fn collect_signing_identity(identity: &mut ItemIdentity) {
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = identity;
    #[cfg(target_os = "windows")]
    {
        if identity.exe_path.is_empty() {
            return;
        }
        let escaped = identity.exe_path.replace('\'', "''");
        let script = format!(
            "$s=Get-AuthenticodeSignature '{}'; Write-Output (\"{{0}}|{{1}}\" -f $s.Status, $s.SignerCertificate.Subject)",
            escaped
        );
        if let Ok(output) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let (status, subject) = text.split_once('|').unwrap_or((text.as_str(), ""));
            identity.signing_identity = format!("{} {}", status.trim(), subject.trim())
                .trim()
                .to_string();
            if status.trim().eq_ignore_ascii_case("valid") && !subject.trim().is_empty() {
                identity.publisher = subject.trim().to_string();
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if identity.exe_path.is_empty() {
            return;
        }
        if let Ok(output) = std::process::Command::new("codesign")
            .args(["-dv", "--verbose=4", &identity.exe_path])
            .output()
        {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            for line in text.lines() {
                if let Some(value) = line.strip_prefix("Identifier=") {
                    identity.signing_identity = value.trim().into();
                }
                if let Some(value) = line.strip_prefix("TeamIdentifier=") {
                    identity.publisher = value.trim().into();
                }
                if let Some(value) = line.strip_prefix("Authority=") {
                    if value.contains("Apple") {
                        identity.publisher = "Apple".into();
                    }
                }
            }
        }
    }
}

fn collect_package_identity(identity: &mut ItemIdentity) {
    #[cfg(target_os = "linux")]
    {
        if identity.exe_path.is_empty() {
            return;
        }
        for (program, args) in [
            ("dpkg", vec!["-S", identity.exe_path.as_str()]),
            ("rpm", vec!["-qf", identity.exe_path.as_str()]),
            ("pacman", vec!["-Qo", identity.exe_path.as_str()]),
        ] {
            if let Ok(output) = std::process::Command::new(program).args(args).output()
                && output.status.success()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(line) = text.lines().next() {
                    identity.package = line
                        .rsplit_once(':')
                        .map(|(package, _)| package.trim())
                        .unwrap_or(line)
                        .trim()
                        .trim_matches(|ch: char| ch == ':' || ch.is_whitespace())
                        .to_string();
                    if !identity.package.is_empty() {
                        break;
                    }
                }
            }
        }
        if !identity.package.is_empty() {
            identity.package_summary = linux_package_summary(&identity.package);
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_package_summary(package: &str) -> String {
    if let Ok(output) = std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${binary:Summary}\n", package])
        .output()
        && output.status.success()
    {
        let summary = String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        if !summary.is_empty() {
            return summary;
        }
    }
    if let Ok(output) = std::process::Command::new("rpm")
        .args(["-q", "--qf", "%{SUMMARY}\n", package])
        .output()
        && output.status.success()
    {
        let summary = String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        if !summary.is_empty() && !summary.contains("not installed") {
            return summary;
        }
    }
    if let Ok(output) = std::process::Command::new("pacman")
        .args(["-Qi", package])
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        if let Some(line) = text.lines().find(|line| line.starts_with("Description")) {
            return line
                .split_once(':')
                .map(|(_, value)| value.trim().to_string())
                .unwrap_or_default();
        }
    }
    String::new()
}

#[cfg(not(target_os = "linux"))]
fn linux_package_summary(_package: &str) -> String {
    String::new()
}

fn collect_desktop_identity(identity: &mut ItemIdentity) {
    #[cfg(target_os = "linux")]
    {
        let stem = normalize_exe_name(&identity.exe_name);
        if stem.is_empty() {
            return;
        }
        let home = std::env::var("HOME").unwrap_or_default();
        let directories = [
            "/usr/share/applications".to_string(),
            "/usr/local/share/applications".to_string(),
            format!("{home}/.local/share/applications"),
            "/var/lib/snapd/desktop/applications".to_string(),
            "/var/lib/flatpak/exports/share/applications".to_string(),
            format!("{home}/.local/share/flatpak/exports/share/applications"),
        ];
        let mut fallback: Option<(String, String)> = None;
        for directory in directories {
            let Ok(entries) = std::fs::read_dir(directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|value| value.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let exec = desktop_value(&text, "Exec");
                let exec_name = desktop_executable_name(&exec);
                let file_stem = path
                    .file_stem()
                    .and_then(|value| value.to_str())
                    .unwrap_or_default()
                    .to_lowercase();
                let matches = normalize_exe_name(&exec_name) == stem
                    || file_stem == stem
                    || file_stem.replace('.', "-") == stem
                    || file_stem.replace('.', "") == stem.replace('-', "");
                if !matches {
                    continue;
                }
                let name = desktop_value(&text, "Name");
                let comment = desktop_value(&text, "Comment");
                if name.is_empty() && comment.is_empty() {
                    continue;
                }
                if file_stem == stem || normalize_exe_name(&exec_name) == stem {
                    identity.desktop_name = name;
                    identity.desktop_comment = comment;
                    return;
                }
                fallback = Some((name, comment));
            }
        }
        if let Some((name, comment)) = fallback {
            identity.desktop_name = name;
            identity.desktop_comment = comment;
        }
    }
}

#[cfg(target_os = "linux")]
fn desktop_value(text: &str, key: &str) -> String {
    let mut in_desktop_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_desktop_entry = line.eq_ignore_ascii_case("[desktop entry]");
            continue;
        }
        if !in_desktop_entry || line.contains('[') {
            continue;
        }
        if let Some((name, value)) = line.split_once('=')
            && name == key
        {
            return value.trim().to_string();
        }
    }
    String::new()
}

#[cfg(target_os = "linux")]
fn desktop_executable_name(exec: &str) -> String {
    let mut token = exec
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches('"');
    if token == "env" {
        token = exec
            .split_whitespace()
            .find(|part| *part != "env" && !part.contains('='))
            .unwrap_or_default()
            .trim_matches('"');
    }
    Path::new(token)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(token)
        .to_string()
}

fn mark_unexpected_location(identity: &mut ItemIdentity) {
    let name = normalize_exe_name(&identity.exe_name);
    if cfg!(windows) {
        let path = identity.exe_path.to_lowercase().replace('/', "\\");
        if name == "svchost" && !path.starts_with("c:\\windows\\system32\\") {
            identity.unexpected_location = true;
        }
    } else if matches!(
        name.as_str(),
        "systemd" | "systemd-resolved" | "sshd" | "dbus-daemon"
    ) && !identity.exe_path.starts_with("/usr/")
        && !identity.exe_path.starts_with("/lib/")
        && !identity.exe_path.starts_with("/sbin/")
    {
        identity.unexpected_location = true;
    }
}

#[cfg(test)]
mod tests {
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
}
