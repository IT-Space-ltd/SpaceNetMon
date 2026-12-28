use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use snm_core::DaemonConfig;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const SETTINGS: TableDefinition<&str, &str> = TableDefinition::new("settings");
const AUTHORIZED_UNIX_UIDS: TableDefinition<u32, u8> = TableDefinition::new("authorized_unix_uids");
const AUTHORIZED_WINDOWS_SIDS: TableDefinition<&str, u8> =
    TableDefinition::new("authorized_windows_sids");
const AUDIT: TableDefinition<u64, &str> = TableDefinition::new("audit");
const ADBLOCK_LISTS: TableDefinition<u32, &str> = TableDefinition::new("adblock_lists");
const ADBLOCK_LIST_META: TableDefinition<u32, &str> = TableDefinition::new("adblock_list_meta");
static DB_OPERATION_LOCK: Mutex<()> = Mutex::new(());

pub struct DaemonState {
    pub config: DaemonConfig,
    pub started_unix_ms: u64,
    pub adblock: crate::adblock::AdblockManager,
    pub firewall: crate::firewall::FirewallManager,
    pub tls: crate::tls::TlsInspectionManager,
    /// Runtime-only result of the macOS daemon-start root-ownership self-check.
    /// It is deliberately not persisted: the executable location can change
    /// between service installations and must be re-evaluated on every start.
    pub install_path_insecure: bool,
    threat_domain_sync_key: Option<(bool, bool, u64, usize)>,
    doh_bypass_domain_sync_key: Option<(bool, bool, bool, bool)>,
}

impl DaemonState {
    pub fn load() -> Self {
        let config = read_config().unwrap_or_else(|e| {
            eprintln!("spacenetmond: using default configuration: {e}");
            DaemonConfig::default()
        });
        let adblock = crate::adblock::AdblockManager::load();
        let tls_runtime = adblock.filter_runtime();
        #[cfg(target_os = "macos")]
        let install_path_insecure = match crate::service::check_own_install_path() {
            Ok(()) => false,
            Err(error) => {
                eprintln!(
                    "spacenetmond: warning: daemon install path failed the root-ownership check; continuing without stopping protection: {error}"
                );
                true
            }
        };
        #[cfg(not(target_os = "macos"))]
        let install_path_insecure = false;
        let mut state = Self {
            config,
            started_unix_ms: now_unix_ms(),
            adblock,
            firewall: crate::firewall::FirewallManager::load(),
            tls: crate::tls::TlsInspectionManager::load(tls_runtime),
            install_path_insecure,
            threat_domain_sync_key: None,
            doh_bypass_domain_sync_key: None,
        };
        state.sync_threat_domain_runtime(true);
        state.sync_dns_bypass_runtime();
        state
    }

    /// Keep the resolver/TLS shared runtime synchronized with the persisted
    /// firewall threat policy. The key is cheap to evaluate in the maintenance
    /// loop; compiling the domain FST happens only when policy state changes.
    pub fn sync_threat_domain_runtime(&mut self, force: bool) {
        let key = self.firewall.threat_domain_sync_key();
        if !force && self.threat_domain_sync_key == Some(key) {
            return;
        }
        let domains = self.firewall.threat_runtime_domains();
        self.adblock.replace_threat_domains(&domains);
        self.threat_domain_sync_key = Some(key);
    }

    /// Keep the resolver-side DoH bypass domain index and the upstream socket
    /// mark synchronized with the persisted bypass policy. The key is cheap
    /// to evaluate in the maintenance loop; the mark is armed whenever the
    /// opt-in is stored as enabled so marked upstream sockets already exist
    /// before the nftables rejects can appear.
    pub fn sync_doh_bypass_domain_runtime(&mut self, force: bool) {
        let key = self.firewall.doh_bypass_domain_sync_key();
        self.adblock
            .set_dns_bypass_upstream_mark(if self.firewall.dns_bypass_enabled() {
                snm_core::DNS_BYPASS_UPSTREAM_MARK
            } else {
                0
            });
        if !force && self.doh_bypass_domain_sync_key == Some(key) {
            return;
        }
        let domains = self.firewall.doh_bypass_runtime_domains();
        self.adblock.replace_doh_bypass_domains(&domains);
        self.doh_bypass_domain_sync_key = Some(key);
    }

    /// Probe the two halves of the DNS-bypass readiness gate — resolver bound
    /// on loopback and system DNS verified to point at it — and push the
    /// result into the firewall manager, then re-sync the domain index. The
    /// probe may spawn `resolvectl`, so callers are load, resolver state
    /// changes, and the slow maintenance cadence — never the 100 ms tick.
    pub fn sync_dns_bypass_runtime(&mut self) {
        let ready =
            self.adblock.resolver_running() && snm_dns::system::system_dns_points_to_loopback();
        self.firewall.set_local_dns_ready(ready);
        self.sync_doh_bypass_domain_runtime(false);
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("SNM_DAEMON_STATE_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("SpaceNetMon")
    }
    #[cfg(not(windows))]
    {
        if is_root() {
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

pub fn config_path() -> PathBuf {
    state_dir().join("policy.redb")
}

#[cfg(windows)]
fn secure_windows_state_dir(dir: &std::path::Path) -> io::Result<()> {
    // The GUI never reads the daemon policy database directly. Restrict it to
    // LocalSystem and Administrators; access for the installing user is mediated
    // through the authenticated named pipe instead.
    let path = dir.to_string_lossy().into_owned();
    let status = std::process::Command::new("icacls")
        .args([
            path.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "/t",
        ])
        .output()
        .map_err(|e| io::Error::other(format!("cannot execute icacls: {e}")))?;
    if status.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "cannot restrict daemon policy directory ACL: {}",
            String::from_utf8_lossy(&status.stderr).trim()
        )))
    }
}

fn io_db_error(context: &str, error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{context}: {error}"))
}

fn open_database() -> io::Result<Database> {
    let dir = state_dir();
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(windows)]
    secure_windows_state_dir(&dir)?;
    let path = config_path();
    let db = if path.exists() {
        Database::open(&path)
    } else {
        Database::create(&path)
    }
    .map_err(|e| io_db_error("cannot open daemon policy database", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(db)
}

pub fn read_config() -> io::Result<DaemonConfig> {
    if !config_path().exists() {
        return Ok(DaemonConfig::default());
    }
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    let db = open_database()?;
    let txn = db
        .begin_read()
        .map_err(|e| io_db_error("cannot read daemon policy database", e))?;
    let mut config = DaemonConfig::default();

    if let Ok(settings) = txn.open_table(SETTINGS) {
        if let Ok(Some(value)) = settings.get("schema_version") {
            config.schema_version = value.value().parse().unwrap_or(config.schema_version);
        }
        if let Ok(Some(value)) = settings.get("protection_enabled") {
            config.protection_enabled = value.value() == "true";
        }
    }
    if let Ok(table) = txn.open_table(AUTHORIZED_UNIX_UIDS)
        && let Ok(rows) = table.iter()
    {
        for row in rows.flatten() {
            config.authorized_unix_uids.push(row.0.value());
        }
    }
    if let Ok(table) = txn.open_table(AUTHORIZED_WINDOWS_SIDS)
        && let Ok(rows) = table.iter()
    {
        for row in rows.flatten() {
            config
                .authorized_windows_sids
                .push(row.0.value().to_string());
        }
    }
    Ok(config)
}

pub fn write_config(config: &DaemonConfig) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    write_config_locked(config, None)
}

pub fn write_config_with_audit(
    config: &DaemonConfig,
    actor: Actor,
    action: &str,
    detail: &str,
) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    write_config_locked(config, Some((actor, action, detail)))
}

fn write_config_locked(
    config: &DaemonConfig,
    audit: Option<(Actor, &str, &str)>,
) -> io::Result<()> {
    let db = open_database()?;
    let txn = db
        .begin_write()
        .map_err(|e| io_db_error("cannot write daemon policy database", e))?;
    {
        let mut settings = txn
            .open_table(SETTINGS)
            .map_err(|e| io_db_error("cannot open settings table", e))?;
        settings
            .insert("schema_version", config.schema_version.to_string().as_str())
            .map_err(|e| io_db_error("cannot write schema version", e))?;
        settings
            .insert(
                "protection_enabled",
                if config.protection_enabled {
                    "true"
                } else {
                    "false"
                },
            )
            .map_err(|e| io_db_error("cannot write protection state", e))?;

        let mut unix = txn
            .open_table(AUTHORIZED_UNIX_UIDS)
            .map_err(|e| io_db_error("cannot open Unix authorization table", e))?;
        unix.retain(|_, _| false)
            .map_err(|e| io_db_error("cannot replace Unix authorization table", e))?;
        for uid in &config.authorized_unix_uids {
            unix.insert(*uid, 0u8)
                .map_err(|e| io_db_error("cannot write authorized Unix uid", e))?;
        }

        let mut windows = txn
            .open_table(AUTHORIZED_WINDOWS_SIDS)
            .map_err(|e| io_db_error("cannot open Windows authorization table", e))?;
        windows
            .retain(|_, _| false)
            .map_err(|e| io_db_error("cannot replace Windows authorization table", e))?;
        for sid in &config.authorized_windows_sids {
            windows
                .insert(sid.as_str(), 0u8)
                .map_err(|e| io_db_error("cannot write authorized Windows SID", e))?;
        }

        if let Some((actor, action, detail)) = audit {
            insert_audit_in_transaction(&txn, actor, action, detail)?;
        }
    }
    txn.commit()
        .map_err(|e| io_db_error("cannot commit daemon policy database", e))
}

pub fn append_audit(actor: Actor, action: &str, detail: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .map_err(|e| io_db_error("cannot write daemon audit database", e))?;
    insert_audit_in_transaction(&txn, actor, action, detail)?;
    txn.commit()
        .map_err(|e| io_db_error("cannot commit daemon audit entry", e))
}

pub fn read_setting(key: &str) -> io::Result<Option<String>> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    if !config_path().exists() {
        return Ok(None);
    }
    let db = open_database()?;
    let txn = db
        .begin_read()
        .map_err(|e| io_db_error("cannot read daemon policy database", e))?;
    let settings = match txn.open_table(SETTINGS) {
        Ok(table) => table,
        Err(_) => return Ok(None),
    };
    settings
        .get(key)
        .map(|value| value.map(|v| v.value().to_string()))
        .map_err(|e| io_db_error("cannot read daemon setting", e))
}

pub fn write_setting(key: &str, value: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .map_err(|e| io_db_error("cannot write daemon policy database", e))?;
    {
        let mut settings = txn
            .open_table(SETTINGS)
            .map_err(|e| io_db_error("cannot open settings table", e))?;
        settings
            .insert(key, value)
            .map_err(|e| io_db_error("cannot write daemon setting", e))?;
    }
    txn.commit()
        .map_err(|e| io_db_error("cannot commit daemon setting", e))
}

pub fn replace_adblock_list(list_id: u32, metadata_json: &str, content: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .map_err(|e| io_db_error("cannot write adblock list", e))?;
    {
        let mut lists = txn
            .open_table(ADBLOCK_LISTS)
            .map_err(|e| io_db_error("cannot open adblock list table", e))?;
        lists
            .insert(list_id, content)
            .map_err(|e| io_db_error("cannot write adblock list content", e))?;
        let mut meta = txn
            .open_table(ADBLOCK_LIST_META)
            .map_err(|e| io_db_error("cannot open adblock metadata table", e))?;
        meta.insert(list_id, metadata_json)
            .map_err(|e| io_db_error("cannot write adblock metadata", e))?;
    }
    txn.commit()
        .map_err(|e| io_db_error("cannot commit adblock list", e))
}

pub fn update_adblock_list_metadata(list_id: u32, metadata_json: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .map_err(|e| io_db_error("cannot write adblock metadata", e))?;
    {
        let mut meta = txn
            .open_table(ADBLOCK_LIST_META)
            .map_err(|e| io_db_error("cannot open adblock metadata table", e))?;
        meta.insert(list_id, metadata_json)
            .map_err(|e| io_db_error("cannot write adblock metadata", e))?;
    }
    txn.commit()
        .map_err(|e| io_db_error("cannot commit adblock metadata", e))
}

pub fn remove_adblock_list(list_id: u32) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .map_err(|e| io_db_error("cannot write adblock list", e))?;
    {
        let mut lists = txn
            .open_table(ADBLOCK_LISTS)
            .map_err(|e| io_db_error("cannot open adblock list table", e))?;
        lists
            .remove(list_id)
            .map_err(|e| io_db_error("cannot remove adblock list content", e))?;
        let mut meta = txn
            .open_table(ADBLOCK_LIST_META)
            .map_err(|e| io_db_error("cannot open adblock metadata table", e))?;
        meta.remove(list_id)
            .map_err(|e| io_db_error("cannot remove adblock metadata", e))?;
    }
    txn.commit()
        .map_err(|e| io_db_error("cannot commit adblock list removal", e))
}

pub fn adblock_lists() -> io::Result<Vec<(u32, String, String)>> {
    let _serialization = DB_OPERATION_LOCK
        .lock()
        .map_err(|_| io::Error::other("daemon policy database lock is poisoned"))?;
    if !config_path().exists() {
        return Ok(Vec::new());
    }
    let db = open_database()?;
    let txn = db
        .begin_read()
        .map_err(|e| io_db_error("cannot read adblock lists", e))?;
    let lists = match txn.open_table(ADBLOCK_LISTS) {
        Ok(table) => table,
        Err(_) => return Ok(Vec::new()),
    };
    let meta = match txn.open_table(ADBLOCK_LIST_META) {
        Ok(table) => table,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    let rows = lists
        .iter()
        .map_err(|e| io_db_error("cannot scan adblock lists", e))?;
    for row in rows.flatten() {
        let id = row.0.value();
        let content = row.1.value().to_string();
        let metadata = meta
            .get(id)
            .ok()
            .flatten()
            .map(|value| value.value().to_string())
            .unwrap_or_else(|| "{}".into());
        out.push((id, metadata, content));
    }
    Ok(out)
}

#[cfg(unix)]
pub fn is_root() -> bool {
    (unsafe { libc::geteuid() }) == 0
}

#[cfg(unix)]
pub fn current_uid() -> Option<u32> {
    Some(unsafe { libc::geteuid() })
}

#[cfg(unix)]
pub fn installer_user_ids() -> Vec<u32> {
    let mut out = Vec::new();
    for key in ["SUDO_UID", "PKEXEC_UID"] {
        if let Ok(raw) = std::env::var(key)
            && let Ok(uid) = raw.parse::<u32>()
            && uid != 0
            && !out.contains(&uid)
        {
            out.push(uid);
        }
    }
    out
}

#[cfg(windows)]
fn sid_from_token(token: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};

    unsafe {
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 || text.is_null() {
            return None;
        }
        let mut len16 = 0usize;
        while *text.add(len16) != 0 {
            len16 += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len16));
        let _ = LocalFree(text as HLOCAL);
        Some(sid)
    }
}

#[cfg(windows)]
pub fn current_user_sid() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let result = sid_from_token(token);
        let _ = CloseHandle(token);
        result
    }
}

#[cfg(windows)]
pub fn user_sid_for_pid(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let result = (|| {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let sid = sid_from_token(token);
            let _ = CloseHandle(token);
            sid
        })();
        let _ = CloseHandle(process);
        result
    }
}

#[derive(Clone, Debug)]
pub enum Actor {
    #[cfg(unix)]
    Unix { uid: u32 },
    #[cfg(windows)]
    Windows { pid: u32, sid: Option<String> },
    #[cfg(not(any(unix, windows)))]
    Unknown,
}

pub fn local_cli_actor() -> Actor {
    #[cfg(unix)]
    {
        let uid = installer_user_ids()
            .first()
            .copied()
            .or_else(current_uid)
            .unwrap_or(0);
        Actor::Unix { uid }
    }
    #[cfg(windows)]
    {
        Actor::Windows {
            pid: std::process::id(),
            sid: current_user_sid(),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        Actor::Unknown
    }
}

impl Actor {
    pub fn audit_label(self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix { uid } => format!("unix-uid:{uid}"),
            #[cfg(windows)]
            Self::Windows { pid, sid } => sid
                .as_ref()
                .map(|sid| format!("windows-sid:{sid}"))
                .unwrap_or_else(|| format!("windows-pid:{pid}")),
            #[cfg(not(any(unix, windows)))]
            Self::Unknown => "unknown".into(),
        }
    }
}

fn audit_json(actor: Actor, action: &str, detail: &str) -> String {
    serde_json::json!({
        "time_unix_ms": now_unix_ms(),
        "actor": actor.audit_label(),
        "action": action,
        "detail": detail,
    })
    .to_string()
}

fn insert_audit_in_transaction(
    txn: &redb::WriteTransaction,
    actor: Actor,
    action: &str,
    detail: &str,
) -> io::Result<()> {
    let line = audit_json(actor, action, detail);
    let mut table = txn
        .open_table(AUDIT)
        .map_err(|e| io_db_error("cannot open audit table", e))?;
    let mut key = now_unix_ns();
    while table
        .get(key)
        .map_err(|e| io_db_error("cannot check audit key", e))?
        .is_some()
    {
        key = key.saturating_add(1);
    }
    table
        .insert(key, line.as_str())
        .map_err(|e| io_db_error("cannot append audit entry", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_serializes_as_domain_data() {
        let cfg = DaemonConfig::default();
        let text = serde_json::to_string(&cfg).unwrap();
        let decoded: DaemonConfig = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded.schema_version, cfg.schema_version);
        assert!(!decoded.protection_enabled);
    }
}
