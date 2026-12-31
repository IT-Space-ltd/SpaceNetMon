use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const BACKUP_FILE: &str = "system-dns-backup.json";
const BACKUP_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SystemDnsBackend {
    LinuxSystemdResolved,
    LinuxNetworkManager,
    LinuxResolvConf,
    WindowsPowerShell,
    MacNetworkSetup,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkManagerConnectionBackup {
    pub name: String,
    pub ipv4_dns: String,
    pub ipv4_ignore_auto_dns: String,
    pub ipv6_dns: String,
    pub ipv6_ignore_auto_dns: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsInterfaceBackup {
    pub name: String,
    pub servers: Vec<String>,
    pub dhcp: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacServiceBackup {
    pub name: String,
    pub servers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemDnsBackup {
    pub version: u32,
    pub created_unix_ms: u64,
    pub backend: SystemDnsBackend,
    pub resolved_links: Vec<String>,
    pub nm_connections: Vec<NetworkManagerConnectionBackup>,
    pub resolv_conf: Option<Vec<u8>>,
    #[serde(default)]
    pub network_dns_servers: Vec<String>,
    pub windows_interfaces: Vec<WindowsInterfaceBackup>,
    pub mac_services: Vec<MacServiceBackup>,
}

impl SystemDnsBackup {
    fn empty(backend: SystemDnsBackend) -> Self {
        Self {
            version: BACKUP_VERSION,
            created_unix_ms: now_unix_ms(),
            backend,
            resolved_links: Vec::new(),
            nm_connections: Vec::new(),
            resolv_conf: None,
            network_dns_servers: Vec::new(),
            windows_interfaces: Vec::new(),
            mac_services: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DnsChangeReport {
    pub backend: String,
    pub changed: bool,
    pub warnings: Vec<String>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn default_dns_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("SNM_DAEMON_STATE_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        return base.join("SpaceNetMon");
    }
    #[cfg(not(windows))]
    {
        if unsafe { libc::geteuid() } == 0 {
            PathBuf::from("/var/lib/spacenetmon")
        } else {
            let base = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
                .unwrap_or_else(|| PathBuf::from("."));
            base.join("spacenetmon")
        }
    }
}

fn backup_path_in(state_dir: &Path) -> PathBuf {
    state_dir.join(BACKUP_FILE)
}

fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn write_backup(path: &Path, backup: &SystemDnsBackup) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(backup).map_err(|e| e.to_string())?;
    atomic_write(path, &json)
        .map_err(|e| format!("cannot write DNS backup {}: {e}", path.display()))
}

fn read_backup(path: &Path) -> Result<Option<SystemDnsBackup>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read DNS backup {}: {e}", path.display())),
    };
    let backup: SystemDnsBackup = serde_json::from_slice(&bytes)
        .map_err(|e| format!("cannot parse DNS backup {}: {e}", path.display()))?;
    if backup.version != BACKUP_VERSION {
        return Err(format!(
            "unsupported DNS backup version {} in {}",
            backup.version,
            path.display()
        ));
    }
    Ok(Some(backup))
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("cannot execute {program}: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        Err(format!("{program} {} failed: {detail}", args.join(" ")))
    }
}

#[cfg(target_os = "windows")]
fn run_with_env(program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|e| format!("cannot execute {program}: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("{program} failed: {}", stderr.trim()))
    }
}

fn collect_results<I>(operations: I, warnings: &mut Vec<String>) -> Result<(), String>
where
    I: IntoIterator<Item = Result<(), String>>,
{
    let mut errors = Vec::new();
    for result in operations {
        if let Err(error) = result {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        let joined = errors.join("; ");
        warnings.push(joined.clone());
        Err(joined)
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_backend() -> Result<SystemDnsBackend, String> {
    if run("resolvectl", &["--no-pager", "status"]).is_ok() {
        return Ok(SystemDnsBackend::LinuxSystemdResolved);
    }
    if run("nmcli", &["-t", "-f", "RUNNING", "general", "status"])
        .map(|out| out.trim() == "running")
        .unwrap_or(false)
    {
        return Ok(SystemDnsBackend::LinuxNetworkManager);
    }
    if Path::new("/etc/resolv.conf").exists() {
        if fs::symlink_metadata("/etc/resolv.conf")
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(
                "/etc/resolv.conf is a symlink but neither systemd-resolved nor NetworkManager is active"
                    .into(),
            );
        }
        return Ok(SystemDnsBackend::LinuxResolvConf);
    }
    Err("no supported Linux DNS configuration mechanism was found".into())
}

fn push_unique_dns_server(out: &mut Vec<String>, value: &str) {
    let value = value
        .trim()
        .trim_matches(|c| c == ',' || c == ';')
        .split('%')
        .next()
        .unwrap_or_default()
        .trim();
    if value.is_empty() || out.iter().any(|existing| existing == value) {
        return;
    }
    if value.parse::<IpAddr>().is_ok() {
        out.push(value.to_string());
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_resolvectl_dns_servers(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        for prefix in ["Current DNS Server:", "DNS Servers:"] {
            if let Some(rest) = line.strip_prefix(prefix) {
                for value in rest.split_whitespace() {
                    push_unique_dns_server(&mut out, value);
                }
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_resolv_conf_dns_servers(contents: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(contents).lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some(value) = line.strip_prefix("nameserver") else {
            continue;
        };
        let value = value.trim();
        if value.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback()) {
            push_unique_dns_server(&mut out, value);
        }
    }
    out
}

fn network_servers_socket_addrs(servers: &[String]) -> Vec<SocketAddr> {
    servers
        .iter()
        .filter_map(|server| server.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .take(4)
        .map(|ip| SocketAddr::from((ip, 53)))
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn parse_resolved_links(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            if !line.starts_with("Link ") {
                return None;
            }
            let open = line.find('(')?;
            let close = line[open + 1..].find(')')? + open + 1;
            Some(line[open + 1..close].to_string())
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn parse_default_route_interfaces(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        while let Some(part) = parts.next() {
            if part == "dev" {
                if let Some(dev) = parts.next()
                    && !out.iter().any(|existing| existing == dev)
                {
                    out.push(dev.to_string());
                }
                break;
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn default_route_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    for args in [
        &["route", "show", "default"][..],
        &["-6", "route", "show", "default"][..],
    ] {
        if let Ok(output) = run("ip", args) {
            for dev in parse_default_route_interfaces(&output) {
                if !out.contains(&dev) {
                    out.push(dev);
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn capture_systemd_backup() -> Result<SystemDnsBackup, String> {
    let status = run("resolvectl", &["--no-pager", "status"])?;
    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
    backup.network_dns_servers = parse_resolvectl_dns_servers(&status);
    let links = parse_resolved_links(&status);
    #[cfg(target_os = "linux")]
    {
        let defaults = default_route_interfaces();
        backup.resolved_links = if defaults.is_empty() {
            links
        } else {
            links
                .into_iter()
                .filter(|link| defaults.contains(link))
                .collect()
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        backup.resolved_links = links;
    }
    if backup.resolved_links.is_empty() {
        return Err("systemd-resolved reported no default-route network links".into());
    }
    Ok(backup)
}

fn apply_systemd_links(links: &[String]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        links.iter().map(|link| {
            run("resolvectl", &["dns", link, "127.0.0.1", "::1"]).map(|_| ())?;
            // The default route domain is required when several links exist;
            // otherwise systemd-resolved may keep using a link's original DNS
            // for names outside that link's search domains.
            run("resolvectl", &["domain", link, "~."]).map(|_| ())
        }),
        &mut warnings,
    )
}

fn restore_systemd_links(links: &[String]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        links
            .iter()
            .map(|link| run("resolvectl", &["revert", link]).map(|_| ())),
        &mut warnings,
    )
}

#[cfg(any(target_os = "linux", test))]
fn parse_nm_active_connections(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|line| {
            let (name, ty) = line.rsplit_once(':')?;
            Some((name.replace("\\:", ":"), ty.to_string()))
        })
        .collect()
}

fn nm_connection_settings(name: &str) -> Result<NetworkManagerConnectionBackup, String> {
    let output = run(
        "nmcli",
        &[
            "-g",
            "ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns",
            "connection",
            "show",
            name,
        ],
    )?;
    let mut lines = output.lines().map(str::to_string);
    Ok(NetworkManagerConnectionBackup {
        name: name.into(),
        ipv4_dns: lines.next().unwrap_or_default(),
        ipv4_ignore_auto_dns: lines.next().unwrap_or_else(|| "no".into()),
        ipv6_dns: lines.next().unwrap_or_default(),
        ipv6_ignore_auto_dns: lines.next().unwrap_or_else(|| "no".into()),
    })
}

#[cfg(target_os = "linux")]
fn capture_nm_backup() -> Result<SystemDnsBackup, String> {
    let output = run(
        "nmcli",
        &["-t", "-f", "NAME,TYPE", "connection", "show", "--active"],
    )?;
    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxNetworkManager);
    for (name, ty) in parse_nm_active_connections(&output) {
        // VPN/tunnel connections often require their own DNS for split DNS.
        // The first implementation manages only ordinary physical interfaces.
        if !(ty.contains("ethernet") || ty.contains("wifi")) {
            continue;
        }
        let connection = nm_connection_settings(&name)?;
        for value in connection
            .ipv4_dns
            .split([',', ' '])
            .chain(connection.ipv6_dns.split([',', ' ']))
        {
            push_unique_dns_server(&mut backup.network_dns_servers, value);
        }
        backup.nm_connections.push(connection);
    }
    if backup.nm_connections.is_empty() {
        return Err("NetworkManager reported no active Ethernet or Wi-Fi connections".into());
    }
    Ok(backup)
}

fn nm_modify(
    connection: &str,
    ipv4_dns: &str,
    ipv4_ignore: &str,
    ipv6_dns: &str,
    ipv6_ignore: &str,
) -> Result<(), String> {
    run(
        "nmcli",
        &[
            "connection",
            "modify",
            connection,
            "ipv4.dns",
            ipv4_dns,
            "ipv4.ignore-auto-dns",
            ipv4_ignore,
            "ipv6.dns",
            ipv6_dns,
            "ipv6.ignore-auto-dns",
            ipv6_ignore,
        ],
    )
    .map(|_| ())?;
    run("nmcli", &["connection", "up", connection]).map(|_| ())
}

fn apply_nm_connections(connections: &[NetworkManagerConnectionBackup]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        connections.iter().map(|conn| {
            let current = nm_connection_settings(&conn.name)?;
            if current.ipv4_dns.split(',').any(|v| v.trim() == "127.0.0.1")
                && current.ipv6_dns.split(',').any(|v| v.trim() == "::1")
            {
                return Ok(());
            }
            nm_modify(&conn.name, "127.0.0.1", "yes", "::1", "yes")
        }),
        &mut warnings,
    )
}

fn restore_nm_connections(connections: &[NetworkManagerConnectionBackup]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        connections.iter().map(|conn| {
            nm_modify(
                &conn.name,
                &conn.ipv4_dns,
                if conn.ipv4_ignore_auto_dns.eq_ignore_ascii_case("yes") {
                    "yes"
                } else {
                    "no"
                },
                &conn.ipv6_dns,
                if conn.ipv6_ignore_auto_dns.eq_ignore_ascii_case("yes") {
                    "yes"
                } else {
                    "no"
                },
            )
        }),
        &mut warnings,
    )
}

fn loopback_resolv_conf(original: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(original);
    let mut out = String::from("nameserver 127.0.0.1\nnameserver ::1\n");
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("nameserver") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.into_bytes()
}

#[cfg(target_os = "linux")]
fn capture_resolv_conf_backup() -> Result<SystemDnsBackup, String> {
    let original =
        fs::read("/etc/resolv.conf").map_err(|e| format!("cannot read /etc/resolv.conf: {e}"))?;
    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxResolvConf);
    backup.network_dns_servers = parse_resolv_conf_dns_servers(&original);
    backup.resolv_conf = Some(original);
    Ok(backup)
}

fn apply_resolv_conf(original: &[u8]) -> Result<(), String> {
    let content = loopback_resolv_conf(original);
    if fs::read("/etc/resolv.conf").ok().as_deref() == Some(content.as_slice()) {
        return Ok(());
    }
    atomic_write(Path::new("/etc/resolv.conf"), &content)
        .map_err(|e| format!("cannot write /etc/resolv.conf: {e}"))
}

fn restore_resolv_conf(original: &[u8]) -> Result<(), String> {
    atomic_write(Path::new("/etc/resolv.conf"), original)
        .map_err(|e| format!("cannot restore /etc/resolv.conf: {e}"))
}

#[cfg(any(target_os = "macos", test))]
fn parse_networksetup_services(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_string)
        .collect()
}

#[cfg(target_os = "macos")]
fn mac_dns_servers(service: &str) -> Result<Vec<String>, String> {
    let output = run("networksetup", &["-getdnsservers", service])?;
    Ok(output
        .lines()
        .map(str::trim)
        .filter(|line| line.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect())
}

#[cfg(target_os = "macos")]
fn capture_mac_backup() -> Result<SystemDnsBackup, String> {
    let services = parse_networksetup_services(&run("networksetup", &["-listallnetworkservices"])?);
    if services.is_empty() {
        return Err("networksetup reported no enabled network services".into());
    }
    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::MacNetworkSetup);
    for service in services {
        let servers = mac_dns_servers(&service)?;
        for server in &servers {
            push_unique_dns_server(&mut backup.network_dns_servers, server);
        }
        backup.mac_services.push(MacServiceBackup {
            servers,
            name: service,
        });
    }
    Ok(backup)
}

#[cfg(target_os = "macos")]
fn apply_mac_services(services: &[MacServiceBackup]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        services.iter().map(|service| {
            let current = mac_dns_servers(&service.name)?;
            if current.iter().any(|v| v == "127.0.0.1") && current.iter().any(|v| v == "::1") {
                return Ok(());
            }
            run(
                "networksetup",
                &["-setdnsservers", &service.name, "127.0.0.1", "::1"],
            )
            .map(|_| ())
        }),
        &mut warnings,
    )
}

#[cfg(target_os = "macos")]
fn restore_mac_services(services: &[MacServiceBackup]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        services.iter().map(|service| {
            if service.servers.is_empty() {
                run("networksetup", &["-setdnsservers", &service.name, "Empty"]).map(|_| ())
            } else {
                let mut args = vec!["-setdnsservers", service.name.as_str()];
                args.extend(service.servers.iter().map(String::as_str));
                run("networksetup", &args).map(|_| ())
            }
        }),
        &mut warnings,
    )
}

#[cfg(target_os = "windows")]
fn decode_base64_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            let bytes = base64_decode(line)?;
            String::from_utf8(bytes).ok()
        })
        .collect()
}

#[cfg(any(target_os = "windows", test))]
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0u32;
    for byte in input.bytes().filter(|b| *b != b'=') {
        let v = u32::from(value(byte)?);
        bits = (bits << 6) | v;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(((bits >> count) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(target_os = "windows")]
fn windows_interface_names() -> Result<Vec<String>, String> {
    let script = "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Name))}";
    let output = run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )?;
    let names = decode_base64_lines(&output);
    if names.is_empty() {
        Err("Windows reported no active network interfaces".into())
    } else {
        Ok(names)
    }
}

#[cfg(target_os = "windows")]
fn windows_interface_backup(name: &str) -> Result<WindowsInterfaceBackup, String> {
    let script = "$a=Get-DnsClientServerAddress -InterfaceAlias $env:SNM_IF_ALIAS; $servers=@($a | ForEach-Object {$_.ServerAddresses} | Where-Object {$_}); $ip=Get-NetIPInterface -InterfaceAlias $env:SNM_IF_ALIAS -ErrorAction SilentlyContinue; $dhcp=@($ip | Where-Object {$_.Dhcp -eq 'Enabled'}).Count -gt 0; Write-Output (($servers -join ',') + '`t' + $dhcp)";
    let output = run_with_env(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[("SNM_IF_ALIAS", name)],
    )?;
    let line = output.lines().next().unwrap_or_default();
    let mut parts = line.split('\t');
    let servers = parts
        .next()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| v.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect();
    let dhcp = parts.next().is_some_and(|v| v.eq_ignore_ascii_case("true"));
    Ok(WindowsInterfaceBackup {
        name: name.into(),
        servers,
        dhcp,
    })
}

#[cfg(target_os = "windows")]
fn capture_windows_backup() -> Result<SystemDnsBackup, String> {
    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::WindowsPowerShell);
    for name in windows_interface_names()? {
        let interface = windows_interface_backup(&name)?;
        for server in &interface.servers {
            push_unique_dns_server(&mut backup.network_dns_servers, server);
        }
        backup.windows_interfaces.push(interface);
    }
    Ok(backup)
}

#[cfg(target_os = "windows")]
fn windows_set_servers(name: &str, servers: &[&str]) -> Result<(), String> {
    let quoted = servers
        .iter()
        .map(|server| format!("'{server}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "Set-DnsClientServerAddress -InterfaceAlias $env:SNM_IF_ALIAS -ServerAddresses @({quoted})"
    );
    run_with_env(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        &[("SNM_IF_ALIAS", name)],
    )
    .map(|_| ())
}

#[cfg(target_os = "windows")]
fn windows_reset_servers(name: &str) -> Result<(), String> {
    let script =
        "Set-DnsClientServerAddress -InterfaceAlias $env:SNM_IF_ALIAS -ResetServerAddresses";
    run_with_env(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[("SNM_IF_ALIAS", name)],
    )
    .map(|_| ())
}

#[cfg(target_os = "windows")]
fn apply_windows_interfaces(interfaces: &[WindowsInterfaceBackup]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        interfaces
            .iter()
            .map(|interface| windows_set_servers(&interface.name, &["127.0.0.1", "::1"])),
        &mut warnings,
    )
}

#[cfg(target_os = "windows")]
fn restore_windows_interfaces(interfaces: &[WindowsInterfaceBackup]) -> Result<(), String> {
    let mut warnings = Vec::new();
    collect_results(
        interfaces.iter().map(|interface| {
            if interface.dhcp {
                windows_reset_servers(&interface.name)
            } else {
                let servers = interface
                    .servers
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                if servers.is_empty() {
                    windows_reset_servers(&interface.name)
                } else {
                    windows_set_servers(&interface.name, &servers)
                }
            }
        }),
        &mut warnings,
    )
}

fn capture_backup() -> Result<SystemDnsBackup, String> {
    #[cfg(target_os = "linux")]
    {
        match detect_linux_backend()? {
            SystemDnsBackend::LinuxSystemdResolved => capture_systemd_backup(),
            SystemDnsBackend::LinuxNetworkManager => capture_nm_backup(),
            SystemDnsBackend::LinuxResolvConf => capture_resolv_conf_backup(),
            _ => unreachable!(),
        }
    }
    #[cfg(target_os = "windows")]
    {
        capture_windows_backup()
    }
    #[cfg(target_os = "macos")]
    {
        capture_mac_backup()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err("system DNS control is not implemented on this platform".into())
    }
}

fn apply_backup(backup: &SystemDnsBackup) -> Result<(), String> {
    match backup.backend {
        SystemDnsBackend::LinuxSystemdResolved => apply_systemd_links(&backup.resolved_links),
        SystemDnsBackend::LinuxNetworkManager => apply_nm_connections(&backup.nm_connections),
        SystemDnsBackend::LinuxResolvConf => apply_resolv_conf(
            backup
                .resolv_conf
                .as_deref()
                .ok_or("missing resolv.conf backup data")?,
        ),
        #[cfg(target_os = "windows")]
        SystemDnsBackend::WindowsPowerShell => apply_windows_interfaces(&backup.windows_interfaces),
        #[cfg(not(target_os = "windows"))]
        SystemDnsBackend::WindowsPowerShell => {
            Err("DNS backup was created by the Windows backend".into())
        }
        #[cfg(target_os = "macos")]
        SystemDnsBackend::MacNetworkSetup => apply_mac_services(&backup.mac_services),
        #[cfg(not(target_os = "macos"))]
        SystemDnsBackend::MacNetworkSetup => {
            Err("DNS backup was created by the macOS backend".into())
        }
    }
}

fn restore_backup(backup: &SystemDnsBackup) -> Result<(), String> {
    match backup.backend {
        SystemDnsBackend::LinuxSystemdResolved => restore_systemd_links(&backup.resolved_links),
        SystemDnsBackend::LinuxNetworkManager => restore_nm_connections(&backup.nm_connections),
        SystemDnsBackend::LinuxResolvConf => restore_resolv_conf(
            backup
                .resolv_conf
                .as_deref()
                .ok_or("missing resolv.conf backup data")?,
        ),
        #[cfg(target_os = "windows")]
        SystemDnsBackend::WindowsPowerShell => {
            restore_windows_interfaces(&backup.windows_interfaces)
        }
        #[cfg(not(target_os = "windows"))]
        SystemDnsBackend::WindowsPowerShell => {
            Err("DNS backup was created by the Windows backend".into())
        }
        #[cfg(target_os = "macos")]
        SystemDnsBackend::MacNetworkSetup => restore_mac_services(&backup.mac_services),
        #[cfg(not(target_os = "macos"))]
        SystemDnsBackend::MacNetworkSetup => {
            Err("DNS backup was created by the macOS backend".into())
        }
    }
}

pub fn apply_loopback_dns() -> Result<DnsChangeReport, String> {
    apply_loopback_dns_in_state_dir(&default_dns_state_dir())
}

/// Whether the operating system's current DNS configuration points every
/// resolver at loopback — the state `apply_loopback_dns` is supposed to
/// produce. The DNS-bypass firewall rules use this as a safety gate: blocking
/// external port 53/853 while system DNS does not resolve through the daemon
/// resolver would cut client resolution, so enforcement stays off whenever
/// this check fails. It intentionally errs toward `false`.
#[cfg(target_os = "linux")]
pub fn system_dns_points_to_loopback() -> bool {
    if let Ok(output) = run("resolvectl", &["--no-pager", "status"]) {
        let servers = parse_resolvectl_dns_servers(&output);
        return !servers.is_empty()
            && servers
                .iter()
                .all(|server| server.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    }
    if let Ok(contents) = fs::read("/etc/resolv.conf") {
        let mut nameservers = 0_usize;
        let mut all_loopback = true;
        for line in String::from_utf8_lossy(&contents).lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let Some(value) = line.strip_prefix("nameserver") else {
                continue;
            };
            let Ok(ip) = value.trim().parse::<IpAddr>() else {
                continue;
            };
            nameservers += 1;
            if !ip.is_loopback() {
                all_loopback = false;
            }
        }
        return nameservers > 0 && all_loopback;
    }
    false
}

/// Packet-level DNS-bypass enforcement only exists on Linux; the gate mirrors
/// that and reports false everywhere else.
#[cfg(not(target_os = "linux"))]
pub fn system_dns_points_to_loopback() -> bool {
    false
}

/// Save the existing DNS configuration exactly once, then point the operating
/// system at the local filtering resolver. If the backup already exists it is
/// never overwritten; that original copy is what makes crash recovery safe.
pub fn apply_loopback_dns_in_state_dir(state_dir: &Path) -> Result<DnsChangeReport, String> {
    let path = backup_path_in(state_dir);
    let backup = match read_backup(&path)? {
        Some(existing) => existing,
        None => {
            let captured = capture_backup()?;
            write_backup(&path, &captured)?;
            captured
        }
    };
    let backend = format!("{:?}", backup.backend);
    if let Err(apply_error) = apply_backup(&backup) {
        // A partial DNS change must not strand the machine. Restoration is
        // attempted immediately and both outcomes are reported accurately.
        let rollback = restore_backup(&backup);
        return Err(match rollback {
            Ok(()) => {
                format!("could not apply loopback DNS; original DNS was restored: {apply_error}")
            }
            Err(restore_error) => format!(
                "could not apply loopback DNS and rollback also failed: {apply_error}; rollback: {restore_error}"
            ),
        });
    }
    Ok(DnsChangeReport {
        backend,
        changed: true,
        warnings: Vec::new(),
    })
}

/// Re-apply ownership using the original backup. NetworkManager and macOS
/// implementations first inspect the current settings and avoid connection
/// churn when they are already correct; systemd-resolved and resolv.conf
/// operations are naturally idempotent.
pub fn ensure_loopback_dns() -> Result<DnsChangeReport, String> {
    let path = backup_path_in(&default_dns_state_dir());
    let Some(backup) = read_backup(&path)? else {
        return Ok(DnsChangeReport {
            backend: "none".into(),
            changed: false,
            warnings: Vec::new(),
        });
    };
    let backend = format!("{:?}", backup.backend);
    apply_backup(&backup)?;
    Ok(DnsChangeReport {
        backend,
        changed: true,
        warnings: Vec::new(),
    })
}

/// Discover the network's plaintext DNS servers before loopback ownership is
/// applied. Saved backup data wins because it is the only trustworthy source
/// after the system has already been pointed at the local resolver.
pub fn discover_network_dns_servers() -> Vec<SocketAddr> {
    let saved = saved_network_dns_servers();
    if !saved.is_empty() {
        return saved;
    }
    capture_backup()
        .map(|backup| network_servers_socket_addrs(&backup.network_dns_servers))
        .unwrap_or_default()
}

/// DNS servers used by the network before SpaceNetMon pointed the system at
/// loopback. They are used only for explicit local-name exceptions and the
/// time-limited captive-portal mode; ordinary encrypted queries never use them.
pub fn saved_network_dns_servers() -> Vec<SocketAddr> {
    let path = backup_path_in(&default_dns_state_dir());
    read_backup(&path)
        .ok()
        .flatten()
        .map(|backup| network_servers_socket_addrs(&backup.network_dns_servers))
        .unwrap_or_default()
}

pub fn restore_owned_dns_configuration() -> Result<DnsChangeReport, String> {
    restore_owned_dns_configuration_in_state_dir(&default_dns_state_dir())
}

pub fn restore_owned_dns_configuration_in_state_dir(
    state_dir: &Path,
) -> Result<DnsChangeReport, String> {
    let path = backup_path_in(state_dir);
    let Some(backup) = read_backup(&path)? else {
        return Ok(DnsChangeReport {
            backend: "none".into(),
            changed: false,
            warnings: Vec::new(),
        });
    };
    let backend = format!("{:?}", backup.backend);
    restore_backup(&backup)?;
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot remove DNS backup {}: {e}", path.display())),
    }
    Ok(DnsChangeReport {
        backend,
        changed: true,
        warnings: Vec::new(),
    })
}

/// Compatibility wrapper used by recovery and uninstall paths. It is
/// intentionally idempotent: no backup means there is nothing owned by us to
/// restore, which is success rather than an error.
pub fn remove_owned_dns_configuration_detailed() -> Result<Vec<String>, String> {
    let report = restore_owned_dns_configuration()?;
    Ok(report.warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_links_are_parsed() {
        let output = "Global\n  Protocols: -DNSSEC\nLink 2 (enp0s3)\n  Current DNS Server: 192.168.1.1\nLink 12 (wg0)\n";
        assert_eq!(parse_resolved_links(output), vec!["enp0s3", "wg0"]);
    }

    #[test]
    fn default_route_interfaces_are_parsed() {
        assert_eq!(
            parse_default_route_interfaces(
                "default via 192.168.1.1 dev wlp0s20f3 proto dhcp metric 600\ndefault dev virbr0 proto static\n"
            ),
            vec!["wlp0s20f3", "virbr0"]
        );
    }

    #[test]
    fn nm_connection_rows_are_parsed_from_the_rightmost_separator() {
        assert_eq!(
            parse_nm_active_connections("Home\\: Fiber:802-3-ethernet\nWiFi:wifi\nVPN:wireguard\n"),
            vec![
                ("Home: Fiber".to_string(), "802-3-ethernet".to_string()),
                ("WiFi".to_string(), "wifi".to_string()),
                ("VPN".to_string(), "wireguard".to_string())
            ]
        );
    }

    #[test]
    fn resolv_conf_rewrite_preserves_non_nameserver_options() {
        let input = b"search home.arpa\nnameserver 192.168.1.1\noptions edns0\n# comment\n";
        let output = loopback_resolv_conf(input);
        let text = String::from_utf8(output).unwrap();
        assert!(text.starts_with("nameserver 127.0.0.1\nnameserver ::1\n"));
        assert!(text.contains("search home.arpa"));
        assert!(text.contains("options edns0"));
        assert!(!text.contains("192.168.1.1"));
    }

    #[test]
    fn resolvectl_network_dns_servers_are_parsed_without_duplicates() {
        let output = "Global\nLink 2 (wlp0s20f3)\n  Current DNS Server: 192.168.1.1\n  DNS Servers: 192.168.1.1 1.1.1.1 fe80::1%wlp0s20f3\nLink 3 (wg0)\n  DNS Servers: 10.2.0.1\n";
        assert_eq!(
            parse_resolvectl_dns_servers(output),
            vec!["192.168.1.1", "1.1.1.1", "fe80::1", "10.2.0.1"]
        );
    }

    #[test]
    fn resolv_conf_network_dns_servers_skip_loopback() {
        let servers = parse_resolv_conf_dns_servers(
            b"nameserver 127.0.0.53\nnameserver 192.168.1.1 # router\nnameserver fe80::1\n",
        );
        assert_eq!(servers, vec!["192.168.1.1", "fe80::1"]);
        let addrs = network_servers_socket_addrs(&servers);
        assert_eq!(addrs[0].port(), 53);
    }

    #[test]
    fn networksetup_services_skip_header_and_disabled_rows() {
        let output = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Ethernet\nThunderbolt Bridge\n";
        assert_eq!(
            parse_networksetup_services(output),
            vec!["Wi-Fi", "Thunderbolt Bridge"]
        );
    }

    #[test]
    fn tiny_base64_decoder_handles_windows_names() {
        assert_eq!(base64_decode("V2ktRmk="), Some(b"Wi-Fi".to_vec()));
    }

    #[test]
    fn missing_backup_recovery_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("snm-dns-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let first = restore_owned_dns_configuration_in_state_dir(&dir).unwrap();
        let second = restore_owned_dns_configuration_in_state_dir(&dir).unwrap();
        assert!(!first.changed);
        assert!(!second.changed);
        let _ = fs::remove_dir_all(&dir);
    }

    fn unique_test_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "snm-dns-system-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    #[test]
    fn empty_backup_carries_version_backend_and_timestamp() {
        let backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
        assert_eq!(backup.version, BACKUP_VERSION);
        assert_eq!(backup.backend, SystemDnsBackend::LinuxSystemdResolved);
        assert!(backup.created_unix_ms > 0);
        assert!(now_unix_ms() >= backup.created_unix_ms);
        assert!(backup.network_dns_servers.is_empty());
    }

    #[test]
    fn atomic_write_and_backup_roundtrip_preserve_the_complete_snapshot() {
        let dir = unique_test_dir("roundtrip");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("backup.json");
        atomic_write(&path, b"payload").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"payload");

        let mut backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxResolvConf);
        backup.network_dns_servers = vec!["192.0.2.1".into()];
        backup.resolv_conf = Some(b"nameserver 192.0.2.1\n".to_vec());
        write_backup(&path, &backup).unwrap();
        let loaded = read_backup(&path).unwrap().unwrap();
        assert_eq!(loaded.backend, SystemDnsBackend::LinuxResolvConf);
        assert_eq!(loaded.network_dns_servers, vec!["192.0.2.1"]);
        assert_eq!(
            loaded.resolv_conf.as_deref(),
            Some(b"nameserver 192.0.2.1\n".as_slice())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_backup_json_is_reported_as_a_parse_error() {
        let dir = unique_test_dir("malformed");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(BACKUP_FILE);
        fs::write(&path, b"not json").unwrap();
        let error = read_backup(&path).unwrap_err();
        assert!(error.contains("cannot parse DNS backup"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_write_failure_identifies_the_target_path() {
        let blocked = if cfg!(windows) {
            Path::new("C:\\Windows\\System32\\drivers\\snm-cov02\\backup.json").to_path_buf()
        } else {
            Path::new("/proc/snm-cov02/backup.json").to_path_buf()
        };
        let backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
        let error = write_backup(&blocked, &backup).unwrap_err();
        assert!(error.contains("cannot write DNS backup"), "{error}");
    }

    #[test]
    fn process_runner_captures_success_failure_and_missing_program_errors() {
        let (program, success_args, failure_args): (&str, Vec<&str>, Vec<&str>) = if cfg!(windows) {
            ("cmd", vec!["/C", "exit 0"], vec!["/C", "exit 7"])
        } else {
            (
                "sh",
                vec!["-c", "exit 0"],
                vec!["-c", "echo failure-detail >&2; exit 7"],
            )
        };
        assert_eq!(run(program, &success_args).unwrap(), "");
        let failure = run(program, &failure_args).unwrap_err();
        assert!(failure.contains("failed"), "{failure}");
        let missing = run("snm-cov02-missing-test-binary", &[]).unwrap_err();
        assert!(missing.contains("cannot execute"), "{missing}");
    }

    #[test]
    fn collect_results_aggregates_errors_without_dropping_warnings() {
        let mut warnings = Vec::new();
        let error = collect_results(
            vec![
                Ok(()),
                Err("first failure".to_string()),
                Err("second failure".to_string()),
            ],
            &mut warnings,
        )
        .unwrap_err();
        assert!(error.contains("first failure"));
        assert!(error.contains("second failure"));
        assert_eq!(warnings, vec![error]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dns_capture_probes_are_read_only_and_report_host_state() {
        let _backend = detect_linux_backend();
        let _routes = default_route_interfaces();
        let _systemd = capture_systemd_backup();
        let _network_manager = capture_nm_backup();
        let resolv = capture_resolv_conf_backup().unwrap();
        assert_eq!(resolv.backend, SystemDnsBackend::LinuxResolvConf);
        assert!(resolv.resolv_conf.is_some());
        let _captured = capture_backup();
        let _points_to_loopback = system_dns_points_to_loopback();
        let _missing_connection = nm_connection_settings("snm-cov02-missing-connection");
    }

    #[test]
    fn empty_linux_apply_and_restore_operation_sets_are_explicit_noops() {
        apply_systemd_links(&[]).unwrap();
        restore_systemd_links(&[]).unwrap();
        apply_nm_connections(&[]).unwrap();
        restore_nm_connections(&[]).unwrap();
        let backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
        apply_backup(&backup).unwrap();
        restore_backup(&backup).unwrap();
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    #[test]
    fn foreign_platform_backups_are_never_applied_on_linux() {
        let mut windows = SystemDnsBackup::empty(SystemDnsBackend::WindowsPowerShell);
        windows.windows_interfaces.push(WindowsInterfaceBackup {
            name: "Ethernet".into(),
            servers: vec!["192.0.2.1".into()],
            dhcp: false,
        });
        let error = apply_backup(&windows).unwrap_err();
        assert!(error.contains("Windows backend"), "{error}");
        let error = restore_backup(&windows).unwrap_err();
        assert!(error.contains("Windows backend"), "{error}");

        let mac = SystemDnsBackup::empty(SystemDnsBackend::MacNetworkSetup);
        let error = apply_backup(&mac).unwrap_err();
        assert!(error.contains("macOS backend"), "{error}");
        let error = restore_backup(&mac).unwrap_err();
        assert!(error.contains("macOS backend"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn foreign_backup_apply_failure_reports_rollback_failure_without_touching_dns() {
        let dir = unique_test_dir("foreign-apply");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup = SystemDnsBackup::empty(SystemDnsBackend::WindowsPowerShell);
        write_backup(&backup_path_in(&dir), &backup).unwrap();
        let error = apply_loopback_dns_in_state_dir(&dir).unwrap_err();
        assert!(error.contains("could not apply loopback DNS"), "{error}");
        assert!(error.contains("rollback also failed"), "{error}");
        assert!(backup_path_in(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    static DNS_STATE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct DnsStateEnvGuard {
        original: Option<std::ffi::OsString>,
    }

    impl DnsStateEnvGuard {
        fn replace(dir: &Path) -> Self {
            let original = std::env::var_os("SNM_DAEMON_STATE_DIR");
            unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", dir) };
            Self { original }
        }
    }

    impl Drop for DnsStateEnvGuard {
        fn drop(&mut self) {
            if let Some(original) = self.original.take() {
                unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", original) };
            } else {
                unsafe { std::env::remove_var("SNM_DAEMON_STATE_DIR") };
            }
        }
    }

    #[test]
    fn default_state_empty_recovery_and_discovery_are_idempotent_and_bounded() {
        let _serialization = DNS_STATE_ENV_LOCK.lock().unwrap();
        let dir = unique_test_dir("default-state");
        let _ = fs::remove_dir_all(&dir);
        let _guard = DnsStateEnvGuard::replace(&dir);
        assert_eq!(default_dns_state_dir(), dir);

        let report = ensure_loopback_dns().unwrap();
        assert!(!report.changed);
        assert_eq!(report.backend, "none");
        assert!(saved_network_dns_servers().is_empty());
        assert!(!restore_owned_dns_configuration().unwrap().changed);
        assert!(
            remove_owned_dns_configuration_detailed()
                .unwrap()
                .is_empty()
        );
        assert!(crate::remove_owned_dns_configuration().unwrap().is_empty());
        let discovered = discover_network_dns_servers();
        assert!(discovered.len() <= 4);

        unsafe { std::env::remove_var("SNM_DAEMON_STATE_DIR") };
        let default_dir = default_dns_state_dir();
        assert!(!default_dir.as_os_str().is_empty());
        assert_ne!(default_dir, dir);
        drop(_guard);
        let _ = fs::remove_dir_all(&dir);
    }
}
