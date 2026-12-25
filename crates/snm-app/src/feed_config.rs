use crate::*;

pub(crate) fn restricted_feed_marker(url: &str) -> Option<&'static str> {
    let url = url.to_ascii_lowercase();
    RESTRICTED_FEED_MARKERS
        .iter()
        .copied()
        .find(|marker| url.contains(marker))
}

pub(crate) fn stable_adblock_list_id(url: &str) -> u32 {
    // FNV-1a; stable across releases so refreshing the same URL replaces the
    // same user-imported list.
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in url.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    // Keep user imports outside the small built-in ID range.
    1000 + (hash % 2_000_000_000) as u32
}

pub(crate) fn adblock_http_cache_key(url: &str, kind: &str) -> String {
    format!("adblock_http_{kind}:{url}")
}

/// Download a list with a hard byte/time cap. `Ok(None)` means the remote
/// server confirmed the unchanged copy with HTTP 304; callers keep the
/// existing daemon-side version in that case.
pub(crate) fn download_text_capped(url: &str, db: &Db) -> Result<Option<String>, String> {
    download_text_capped_with_cache(url, db, true)
}

pub(crate) fn download_text_capped_fresh(url: &str, db: &Db) -> Result<Option<String>, String> {
    download_text_capped_with_cache(url, db, false)
}

pub(crate) fn download_text_capped_with_cache(
    url: &str,
    db: &Db,
    use_cache: bool,
) -> Result<Option<String>, String> {
    use std::io::Read;
    const MAX_LIST_BYTES: u64 = 50 * 1024 * 1024;
    let mut request = snm_app::http::agent(Duration::from_secs(45)).get(url);
    let etag_key = adblock_http_cache_key(url, "etag");
    let modified_key = adblock_http_cache_key(url, "last_modified");
    let etag = if use_cache {
        db.get_setting(&etag_key, "")
    } else {
        String::new()
    };
    let last_modified = if use_cache {
        db.get_setting(&modified_key, "")
    } else {
        String::new()
    };
    if !etag.is_empty() {
        request = request.header("If-None-Match", &etag);
    }
    if !last_modified.is_empty() {
        request = request.header("If-Modified-Since", &last_modified);
    }
    let response = match request.call() {
        Ok(response) if response.status().as_u16() == 304 => return Ok(None),
        Ok(response) => response,
        Err(e) => return Err(e.to_string()),
    };
    let new_etag = response
        .headers()
        .get("ETag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let new_modified = response
        .headers()
        .get("Last-Modified")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let mut body = String::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_LIST_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_LIST_BYTES {
        return Err("list exceeds the 50 MiB safety limit".into());
    }
    if let Some(value) = new_etag.filter(|value| !value.is_empty()) {
        db.set_setting(&etag_key, &value);
    }
    if let Some(value) = new_modified.filter(|value| !value.is_empty()) {
        db.set_setting(&modified_key, &value);
    }
    Ok(Some(body))
}

pub(crate) fn default_adblock_category(list_id: u32) -> &'static str {
    match list_id {
        1 => "Ads & trackers",
        2 => "Malware & phishing",
        _ => "Custom",
    }
}

pub(crate) fn seed_missing_bundled_adblock_lists(
    status: &snm_core::AdblockStatus,
) -> Result<usize, String> {
    let mut inserted = 0usize;
    for feed in ADBLOCK_DEFAULT_FEEDS {
        if status.lists.iter().any(|list| list.list_id == feed.list_id) {
            continue;
        }
        let Some(compressed) = feed.bundled else {
            continue;
        };
        let content = decode_embedded_feed(compressed)
            .map_err(|e| format!("embedded {} snapshot is invalid: {e}", feed.name))?;
        adblock_client::replace_list(
            feed.list_id,
            feed.name,
            feed.license,
            default_adblock_category(feed.list_id),
            Some(feed.url.into()),
            content,
        )?;
        inserted += 1;
    }
    Ok(inserted)
}

pub(crate) fn daemon_binary_path() -> Result<std::path::PathBuf, String> {
    if let Ok(path) = std::env::var("SPACENETMON_DAEMON_BINARY") {
        let path = std::path::PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "SPACENETMON_DAEMON_BINARY does not exist: {}",
            path.display()
        ));
    }
    let current = std::env::current_exe()
        .map_err(|e| format!("cannot locate the application executable: {e}"))?;
    let binary_name = if cfg!(windows) {
        "spacenetmond.exe"
    } else {
        "spacenetmond"
    };
    let mut candidates = Vec::new();
    if let Some(parent) = current.parent() {
        candidates.push(parent.join(binary_name));
        candidates.push(parent.join("../sbin").join(binary_name));
        candidates.push(parent.join("../libexec").join(binary_name));
    }
    #[cfg(target_os = "linux")]
    candidates.push(std::path::PathBuf::from("/usr/local/sbin/spacenetmond"));
    #[cfg(target_os = "macos")]
    candidates.push(std::path::PathBuf::from("/usr/local/libexec/spacenetmond"));
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| {
            "spacenetmond was not found beside the application; install or rebuild the complete package".into()
        })
}

#[cfg(target_os = "linux")]
pub(crate) fn run_daemon_installer(daemon: &std::path::Path) -> Result<String, String> {
    let output = std::process::Command::new("pkexec")
        .arg(daemon)
        .arg("install")
        .output()
        .map_err(|e| format!("cannot start the system authorization prompt (pkexec): {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "service installation was not completed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn run_daemon_installer(daemon: &std::path::Path) -> Result<String, String> {
    fn shell_single_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
    fn applescript_escape(value: &str) -> String {
        value.replace('\\', "\\\\").replace('"', "\\\"")
    }
    let command = format!("{} install", shell_single_quote(&daemon.to_string_lossy()));
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&command)
    );
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .output()
        .map_err(|e| format!("cannot start the macOS administrator prompt: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "service installation was not completed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(windows)]
pub(crate) fn run_daemon_installer(daemon: &std::path::Path) -> Result<String, String> {
    let path = daemon.to_string_lossy().replace('\'', "''");
    let script = format!(
        "Start-Process -FilePath '{}' -ArgumentList 'install' -Verb RunAs -Wait",
        path
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("cannot start the Windows UAC prompt: {e}"))?;
    if output.status.success() {
        Ok("service installation finished".into())
    } else {
        Err(format!(
            "service installation was not completed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn run_daemon_installer(_daemon: &std::path::Path) -> Result<String, String> {
    Err("service installation is not supported on this platform".into())
}

pub(crate) fn install_daemon_service() -> Result<String, String> {
    let daemon = daemon_binary_path()?;
    run_daemon_installer(&daemon)
}

pub(crate) fn encrypted_dns_custom_text(config: &EncryptedDnsConfig) -> String {
    config
        .servers
        .iter()
        .map(|server| {
            format!(
                "{} | {} | {} | {}",
                server.name, server.server_name, server.address, server.path
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

pub(crate) fn encrypted_dns_index(config: &EncryptedDnsConfig) -> i32 {
    if !config.enabled {
        return 0;
    }
    let provider = config
        .servers
        .first()
        .map(|server| server.server_name.as_str())
        .unwrap_or_default();
    match (provider, config.protocol) {
        ("cloudflare-dns.com", EncryptedDnsProtocol::Tls) => 1,
        ("cloudflare-dns.com", EncryptedDnsProtocol::Https) => 2,
        ("dns.quad9.net", EncryptedDnsProtocol::Tls) => 3,
        ("dns.quad9.net", EncryptedDnsProtocol::Https) => 4,
        (_, EncryptedDnsProtocol::Tls) => 5,
        (_, EncryptedDnsProtocol::Https) => 6,
    }
}

pub(crate) fn parse_encrypted_custom_servers(
    text: &str,
) -> Result<Vec<EncryptedDnsServer>, String> {
    let mut servers = Vec::new();
    for (index, raw) in text
        .split([';', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .enumerate()
    {
        let parts = raw.split('|').map(str::trim).collect::<Vec<_>>();
        if parts.len() < 3 || parts.len() > 4 {
            return Err(format!(
                "custom resolver {} must use name | TLS host | IP:port | /dns-query",
                index + 1
            ));
        }
        let address = parts[2].parse().map_err(|_| {
            format!(
                "custom resolver {} has invalid IP:port {}",
                index + 1,
                parts[2]
            )
        })?;
        servers.push(EncryptedDnsServer {
            name: parts[0].into(),
            server_name: parts[1].into(),
            address,
            path: parts.get(3).copied().unwrap_or("/dns-query").into(),
        });
    }
    if servers.len() > 2 {
        servers.truncate(2);
    }
    if servers.is_empty() {
        Err("enter at least one custom encrypted resolver".into())
    } else {
        Ok(servers)
    }
}

pub(crate) fn encrypted_config_for_index(
    index: i32,
    base: &EncryptedDnsConfig,
    custom_text: &str,
) -> Result<EncryptedDnsConfig, String> {
    let mut config = base.clone();
    config.enabled = index != 0;
    let (protocol, mut servers, preset_ports) = match index {
        0 => return Ok(config),
        1 => (
            EncryptedDnsProtocol::Tls,
            cloudflare_encrypted_dns_servers(),
            true,
        ),
        2 => (
            EncryptedDnsProtocol::Https,
            cloudflare_encrypted_dns_servers(),
            true,
        ),
        3 => (
            EncryptedDnsProtocol::Tls,
            quad9_encrypted_dns_servers(),
            true,
        ),
        4 => (
            EncryptedDnsProtocol::Https,
            quad9_encrypted_dns_servers(),
            true,
        ),
        5 => (
            EncryptedDnsProtocol::Tls,
            parse_encrypted_custom_servers(custom_text)?,
            false,
        ),
        6 => (
            EncryptedDnsProtocol::Https,
            parse_encrypted_custom_servers(custom_text)?,
            false,
        ),
        _ => return Err("unsupported encrypted DNS selection".into()),
    };
    if preset_ports {
        for server in &mut servers {
            server
                .address
                .set_port(if protocol == EncryptedDnsProtocol::Https {
                    443
                } else {
                    853
                });
        }
    }
    config.protocol = protocol;
    config.servers = servers;
    Ok(config)
}

pub(crate) fn apply_encrypted_detail_text(
    config: &mut EncryptedDnsConfig,
    exceptions_text: &str,
    timeout_text: &str,
) -> Result<(), String> {
    let exceptions = exceptions_text
        .split([',', ';'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.trim_start_matches('.')
                .trim_end_matches('.')
                .to_string()
        })
        .collect::<Vec<_>>();
    if exceptions
        .iter()
        .any(|part| part.len() > 253 || part.contains(char::is_whitespace))
    {
        return Err("encrypted DNS exceptions must be domain suffixes".into());
    }
    let timeout = timeout_text
        .trim()
        .parse::<u32>()
        .map_err(|_| "encrypted DNS failover timeout must be milliseconds".to_string())?;
    if !(250..=10_000).contains(&timeout) {
        return Err("encrypted DNS failover timeout must be 250–10000 ms".into());
    }
    config.exceptions = exceptions;
    config.failover_timeout_ms = timeout;
    Ok(())
}
