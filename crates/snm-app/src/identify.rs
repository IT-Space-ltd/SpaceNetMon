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
    pub system_description: String,
    pub manual_summary: String,
    pub service_documentation: String,
    pub service_file: String,
    pub unexpected_location: bool,
    pub enriched: bool,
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

fn base_identity(pid: u32, app_name: &str, exe_path: &str) -> ItemIdentity {
    let file_name = Path::new(exe_path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let stem = Path::new(exe_path)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or(app_name);
    ItemIdentity {
        pid,
        app_name: app_name.to_string(),
        exe_path: exe_path.to_string(),
        exe_name: if file_name.is_empty() {
            stem.to_lowercase()
        } else {
            file_name.to_lowercase()
        },
        ..Default::default()
    }
}

pub fn collect_identity_fast(pid: u32, app_name: &str, exe_path: &str) -> ItemIdentity {
    let mut identity = base_identity(pid, app_name, exe_path);
    collect_lightweight_service_identity(&mut identity);
    mark_unexpected_location(&mut identity);
    identity
}

pub fn collect_identity(pid: u32, app_name: &str, exe_path: &str) -> ItemIdentity {
    let mut identity = base_identity(pid, app_name, exe_path);
    collect_lightweight_service_identity(&mut identity);
    collect_service_identity(&mut identity);
    collect_signing_identity(&mut identity);
    collect_package_identity(&mut identity);
    collect_desktop_identity(&mut identity);
    mark_unexpected_location(&mut identity);
    let (system_description, manual_summary) = local_system_text(&identity);
    identity.system_description = system_description;
    identity.manual_summary = manual_summary;
    if let Some((kind, unit)) = identity.service_identifiers.first()
        && kind == "systemd_unit"
    {
        identity.service_documentation = systemd_unit_property(unit, "Documentation");
        identity.service_file = systemd_unit_property(unit, "FragmentPath");
    }
    identity.enriched = true;
    identity
}

fn push_service_identifier(identity: &mut ItemIdentity, kind: &str, value: String) {
    if value.is_empty()
        || identity
            .service_identifiers
            .iter()
            .any(|(existing_kind, existing_value)| {
                existing_kind == kind && existing_value == &value
            })
    {
        return;
    }
    identity.service_identifiers.push((kind.to_string(), value));
}

fn collect_lightweight_service_identity(identity: &mut ItemIdentity) {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = identity;
    #[cfg(target_os = "linux")]
    linux_service_identity(identity);
    #[cfg(target_os = "macos")]
    {
        if let Some(bundle_id) = macos_bundle_identity(&identity.exe_path) {
            push_service_identifier(identity, "bundle_id", bundle_id);
        }
    }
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

fn normalized_exe_trimmed_end(trimmed: &str) -> usize {
    let mut end = trimmed.len();
    while end >= 4
        && trimmed
            .get(end - 4..end)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe"))
    {
        end -= 4;
    }
    end
}

pub(crate) fn normalize_exe_name_limited(value: &str, max_bytes: usize) -> String {
    let trimmed = value.trim();
    let end = normalized_exe_trimmed_end(trimmed);
    let mut output = String::with_capacity(end.min(max_bytes));
    'lowercase: for ch in trimmed[..end].chars() {
        for lowercase in ch.to_lowercase() {
            if output.len() + lowercase.len_utf8() > max_bytes {
                break 'lowercase;
            }
            output.push(lowercase);
        }
    }
    output
}

pub fn normalize_exe_name(value: &str) -> String {
    normalize_exe_name_limited(value, usize::MAX)
}

pub fn outermost_app_bundle(exe_path: &str) -> Option<String> {
    if exe_path.is_empty() {
        return None;
    }
    Path::new(exe_path)
        .ancestors()
        .filter(|ancestor| {
            ancestor
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
        })
        .last()
        .map(|path| path.to_string_lossy().into_owned())
}

pub fn plist_string_value(text: &str, key: &str) -> Option<String> {
    let key_token = format!("<key>{key}</key>");
    let key_pos = text.find(&key_token)? + key_token.len();
    let after_key = &text[key_pos..];
    let string_start = after_key.find("<string>")? + "<string>".len();
    let value_text = &after_key[string_start..];
    let string_end = value_text.find("</string>")?;
    let value = value_text[..string_end].trim();
    if value.is_empty() {
        return None;
    }
    Some(
        value
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

pub fn macos_bundle_identity(exe_path: &str) -> Option<String> {
    let bundle = outermost_app_bundle(exe_path)?;
    static IDENTITIES: std::sync::OnceLock<
        std::sync::Mutex<snm_core::cache::LruCache<String, Option<String>>>,
    > = std::sync::OnceLock::new();
    let identities =
        IDENTITIES.get_or_init(|| std::sync::Mutex::new(snm_core::cache::LruCache::new(512)));
    if let Ok(mut entries) = identities.lock()
        && let Some(cached) = entries.get_cloned(&bundle)
    {
        return cached;
    }
    let plist = Path::new(&bundle).join("Contents/Info.plist");
    let identity = std::fs::read_to_string(plist)
        .ok()
        .and_then(|text| plist_string_value(&text, "CFBundleIdentifier"))
        .map(|value| value.to_lowercase());
    if let Ok(mut entries) = identities.lock() {
        entries.insert(bundle, identity.clone());
    }
    identity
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
                push_service_identifier(identity, "systemd_unit", name.to_string());
                if let Some(template) = systemd_template(name) {
                    push_service_identifier(identity, "systemd_unit", template);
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
                push_service_identifier(
                    identity,
                    "win_service",
                    normalize_windows_service(service),
                );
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
    let pid = identity.pid.to_string();
    if let Ok(output) =
        crate::macos_identity::run_identity_command_output("launchctl", &["procinfo", &pid])
    {
        for line in output.stdout.lines() {
            let line = line.trim();
            if let Some(label) = line
                .strip_prefix("label =")
                .or_else(|| line.strip_prefix("\"label\" ="))
            {
                let label = label.trim().trim_matches('"').trim_end_matches(';');
                if !label.is_empty() {
                    push_service_identifier(identity, "launchd_label", label.to_string());
                    break;
                }
            }
        }
    }
    if !identity
        .service_identifiers
        .iter()
        .any(|(kind, _)| kind == "launchd_label")
        && let Some(label) = macos_launchd_label_for_program(&identity.exe_path)
    {
        push_service_identifier(identity, "launchd_label", label);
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
            if let Some(label) = plist_string_value(&text, "Label") {
                return Some(label);
            }
        }
    }
    None
}

pub fn local_system_text(identity: &ItemIdentity) -> (String, String) {
    #[cfg(target_os = "linux")]
    let mut systemd_description = String::new();
    #[cfg(not(target_os = "linux"))]
    let systemd_description = String::new();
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
        if let Some(signing) = crate::macos_identity::signing_identity_for_path(&identity.exe_path)
        {
            identity.signing_identity = signing.signing_identity;
            identity.publisher = signing.publisher;
        }
    }
}

fn collect_package_identity(identity: &mut ItemIdentity) {
    #[cfg(not(target_os = "linux"))]
    let _ = identity;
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

fn collect_desktop_identity(identity: &mut ItemIdentity) {
    #[cfg(not(target_os = "linux"))]
    let _ = identity;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedLocationPlatform {
    Windows,
    Linux,
    MacOs,
    FreeBsd,
}

#[derive(Clone, Copy, Debug)]
struct ExpectedLocationRule {
    process_name: &'static str,
    allowed_path_prefixes: &'static [&'static str],
}

impl ExpectedLocationRule {
    const fn new(
        process_name: &'static str,
        allowed_path_prefixes: &'static [&'static str],
    ) -> Self {
        Self {
            process_name,
            allowed_path_prefixes,
        }
    }
}

const WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES: &[&str] =
    &["c:\\windows\\system32\\", "c:\\windows\\syswow64\\"];
const WINDOWS_SYSTEM32_SYSWOW64_OR_UUS_PREFIXES: &[&str] = &[
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\uus\\",
];
const WINDOWS_SERVICING_OR_WINSXS_PREFIXES: &[&str] =
    &["c:\\windows\\servicing\\", "c:\\windows\\winsxs\\"];
const WINDOWS_SERVICING_PREFIXES: &[&str] = &["c:\\windows\\servicing\\"];
const WINDOWS_SYSTEMAPPS_PREFIXES: &[&str] = &["c:\\windows\\systemapps\\"];
const WINDOWS_EXPLORER_PREFIXES: &[&str] = &[
    "c:\\windows\\explorer.exe",
    "c:\\windows\\syswow64\\explorer.exe",
];

static WINDOWS_EXPECTED_LOCATION_RULES: &[ExpectedLocationRule] = &[
    ExpectedLocationRule::new(
        "applicationframehost",
        WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES,
    ),
    ExpectedLocationRule::new("audiodg", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("backgroundtaskhost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("bitsadmin", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("certutil", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("conhost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("consent", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("csrss", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("ctfmon", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("dashost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("dllhost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("dwm", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("fontdrvhost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("logonui", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("lsass", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("mscopilot", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("msdtc", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("msiexec", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("mstsc", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("musnotification", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("netsh", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("nslookup", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("rdpclip", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("runtimebroker", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new(
        "securityhealthservice",
        WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES,
    ),
    ExpectedLocationRule::new("services", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("sgrmbroker", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("sihost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("smss", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("spoolsv", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("sppsvc", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("svchost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("taskhostw", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("usoclient", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("usocoreworker", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("w32tm", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("werfault", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("wininit", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("winlogon", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("wmiprvse", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("wudfhost", WINDOWS_SYSTEM32_OR_SYSWOW64_PREFIXES),
    ExpectedLocationRule::new("mousocoreworker", WINDOWS_SYSTEM32_SYSWOW64_OR_UUS_PREFIXES),
    ExpectedLocationRule::new("wuauclt", WINDOWS_SYSTEM32_SYSWOW64_OR_UUS_PREFIXES),
    ExpectedLocationRule::new("tiworker", WINDOWS_SERVICING_OR_WINSXS_PREFIXES),
    ExpectedLocationRule::new("trustedinstaller", WINDOWS_SERVICING_PREFIXES),
    ExpectedLocationRule::new("searchapp", WINDOWS_SYSTEMAPPS_PREFIXES),
    ExpectedLocationRule::new("searchhost", WINDOWS_SYSTEMAPPS_PREFIXES),
    ExpectedLocationRule::new("sechealthui", WINDOWS_SYSTEMAPPS_PREFIXES),
    ExpectedLocationRule::new("shellexperiencehost", WINDOWS_SYSTEMAPPS_PREFIXES),
    ExpectedLocationRule::new("startmenuexperiencehost", WINDOWS_SYSTEMAPPS_PREFIXES),
    ExpectedLocationRule::new("textinputhost", WINDOWS_SYSTEMAPPS_PREFIXES),
    ExpectedLocationRule::new("explorer", WINDOWS_EXPLORER_PREFIXES),
];

const LINUX_SYSTEM_DAEMON_PREFIXES: &[&str] = &[
    "/usr/",
    "/lib/",
    "/lib64/",
    "/sbin/",
    "/bin/",
    "/nix/store/",
    "/run/current-system/",
    "/gnu/store/",
    "/snap/",
    "/var/lib/flatpak/",
];

static LINUX_EXPECTED_LOCATION_RULES: &[ExpectedLocationRule] = &[
    ExpectedLocationRule::new("accounts-daemon", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("avahi-daemon", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("bluetoothd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("chronyd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("cron", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("cups-browsed", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("cupsd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("dbus-daemon", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("dnsmasq", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("fwupd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("modemmanager", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("networkmanager", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("packagekitd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("polkitd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("rsyslogd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("snapd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("sshd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd-journald", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd-logind", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd-networkd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd-resolved", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd-timesyncd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("systemd-udevd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("udisksd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("upowerd", LINUX_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("wpa_supplicant", LINUX_SYSTEM_DAEMON_PREFIXES),
];

const MACOS_SYSTEM_DAEMON_PREFIXES: &[&str] = &[
    "/System/",
    "/usr/libexec/",
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/Library/Apple/",
];

static MACOS_EXPECTED_LOCATION_RULES: &[ExpectedLocationRule] = &[
    ExpectedLocationRule::new("airportd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("apsd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("cloudd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("configd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("locationd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("mdnsresponder", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("netbiosd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("networkserviceproxy", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("nsurlsessiond", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("rapportd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("sharingd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("sshd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("softwareupdated", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("symptomsd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("syspolicyd", MACOS_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("trustd", MACOS_SYSTEM_DAEMON_PREFIXES),
];

const FREEBSD_SYSTEM_DAEMON_PREFIXES: &[&str] = &["/usr/", "/sbin/", "/bin/", "/libexec/"];

static FREEBSD_EXPECTED_LOCATION_RULES: &[ExpectedLocationRule] = &[
    ExpectedLocationRule::new("avahi-daemon", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("chronyd", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("cron", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("cupsd", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("dbus-daemon", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("dhclient", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("nfsd", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("rpcbind", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("rsyslogd", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("sshd", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("syslogd", FREEBSD_SYSTEM_DAEMON_PREFIXES),
    ExpectedLocationRule::new("wpa_supplicant", FREEBSD_SYSTEM_DAEMON_PREFIXES),
];

static EXPECTED_LOCATION_RULES_BY_PLATFORM: &[(
    ExpectedLocationPlatform,
    &[ExpectedLocationRule],
)] = &[
    (
        ExpectedLocationPlatform::Windows,
        WINDOWS_EXPECTED_LOCATION_RULES,
    ),
    (
        ExpectedLocationPlatform::Linux,
        LINUX_EXPECTED_LOCATION_RULES,
    ),
    (
        ExpectedLocationPlatform::MacOs,
        MACOS_EXPECTED_LOCATION_RULES,
    ),
    (
        ExpectedLocationPlatform::FreeBsd,
        FREEBSD_EXPECTED_LOCATION_RULES,
    ),
];

fn expected_location_rules(platform: ExpectedLocationPlatform) -> &'static [ExpectedLocationRule] {
    EXPECTED_LOCATION_RULES_BY_PLATFORM
        .iter()
        .find_map(|(candidate, rules)| (*candidate == platform).then_some(*rules))
        .unwrap_or(&[])
}

fn expected_location_prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix.ends_with('/') || prefix.ends_with('\\') {
        path.starts_with(prefix)
    } else {
        path == prefix
    }
}

fn system_process_outside_expected_location(
    platform: ExpectedLocationPlatform,
    process_name: &str,
    exe_path: &str,
) -> bool {
    let process_name = normalize_exe_name(process_name);
    let normalized_windows_path;
    let exe_path = if platform == ExpectedLocationPlatform::Windows {
        normalized_windows_path = exe_path.to_lowercase().replace('/', "\\");
        normalized_windows_path.as_str()
    } else {
        exe_path
    };
    expected_location_rules(platform)
        .iter()
        .find(|rule| rule.process_name == process_name.as_str())
        .is_some_and(|rule| {
            !rule
                .allowed_path_prefixes
                .iter()
                .any(|prefix| expected_location_prefix_matches(prefix, exe_path))
        })
}

#[cfg(test)]
fn windows_system_process_outside_expected_location(name: &str, path: &str) -> bool {
    system_process_outside_expected_location(ExpectedLocationPlatform::Windows, name, path)
}

fn current_expected_location_platform() -> Option<ExpectedLocationPlatform> {
    if cfg!(target_os = "windows") {
        Some(ExpectedLocationPlatform::Windows)
    } else if cfg!(target_os = "linux") {
        Some(ExpectedLocationPlatform::Linux)
    } else if cfg!(target_os = "macos") {
        Some(ExpectedLocationPlatform::MacOs)
    } else if cfg!(target_os = "freebsd") {
        Some(ExpectedLocationPlatform::FreeBsd)
    } else {
        None
    }
}

fn mark_unexpected_location(identity: &mut ItemIdentity) {
    if let Some(platform) = current_expected_location_platform()
        && system_process_outside_expected_location(
            platform,
            &identity.exe_name,
            &identity.exe_path,
        )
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
                !system_process_outside_expected_location(
                    ExpectedLocationPlatform::Linux,
                    name,
                    path
                ),
                "{name} at {path}"
            );
            let fake = format!("/tmp/{name}");
            assert!(
                system_process_outside_expected_location(
                    ExpectedLocationPlatform::Linux,
                    name,
                    &fake
                ),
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
                !system_process_outside_expected_location(
                    ExpectedLocationPlatform::MacOs,
                    name,
                    path
                ),
                "{name} at {path}"
            );
            let fake = format!("/tmp/{name}");
            assert!(
                system_process_outside_expected_location(
                    ExpectedLocationPlatform::MacOs,
                    name,
                    &fake
                ),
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
}
