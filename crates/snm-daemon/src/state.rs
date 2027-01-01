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

pub(crate) trait ErrorContextExt<T> {
    fn err_context(self, context: &str) -> Result<T, String>;
    fn err_to_string(self) -> Result<T, String>;
    fn err_message(self, message: &str) -> Result<T, String>;
    fn io_db_context(self, context: &str) -> io::Result<T>;
    fn db_lock_error(self) -> io::Result<T>;
}

impl<T, E: std::fmt::Display> ErrorContextExt<T> for Result<T, E> {
    fn err_context(self, context: &str) -> Result<T, String> {
        self.map_err(|error| format!("{context}: {error}"))
    }

    fn err_to_string(self) -> Result<T, String> {
        self.map_err(|error| error.to_string())
    }

    fn err_message(self, message: &str) -> Result<T, String> {
        self.map_err(|_| message.to_string())
    }

    fn io_db_context(self, context: &str) -> io::Result<T> {
        self.map_err(|error| io_db_error(context, error))
    }

    fn db_lock_error(self) -> io::Result<T> {
        self.map_err(|_| io::Error::other("daemon policy database lock is poisoned"))
    }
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
    .io_db_context("cannot open daemon policy database")?;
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
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    let db = open_database()?;
    let txn = db
        .begin_read()
        .io_db_context("cannot read daemon policy database")?;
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
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    write_config_locked(config, None)
}

pub fn write_config_with_audit(
    config: &DaemonConfig,
    actor: Actor,
    action: &str,
    detail: &str,
) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    write_config_locked(config, Some((actor, action, detail)))
}

fn write_config_locked(
    config: &DaemonConfig,
    audit: Option<(Actor, &str, &str)>,
) -> io::Result<()> {
    let db = open_database()?;
    let txn = db
        .begin_write()
        .io_db_context("cannot write daemon policy database")?;
    {
        let mut settings = txn
            .open_table(SETTINGS)
            .io_db_context("cannot open settings table")?;
        settings
            .insert("schema_version", config.schema_version.to_string().as_str())
            .io_db_context("cannot write schema version")?;
        settings
            .insert(
                "protection_enabled",
                if config.protection_enabled {
                    "true"
                } else {
                    "false"
                },
            )
            .io_db_context("cannot write protection state")?;

        let mut unix = txn
            .open_table(AUTHORIZED_UNIX_UIDS)
            .io_db_context("cannot open Unix authorization table")?;
        unix.retain(|_, _| false)
            .io_db_context("cannot replace Unix authorization table")?;
        for uid in &config.authorized_unix_uids {
            unix.insert(*uid, 0u8)
                .io_db_context("cannot write authorized Unix uid")?;
        }

        let mut windows = txn
            .open_table(AUTHORIZED_WINDOWS_SIDS)
            .io_db_context("cannot open Windows authorization table")?;
        windows
            .retain(|_, _| false)
            .io_db_context("cannot replace Windows authorization table")?;
        for sid in &config.authorized_windows_sids {
            windows
                .insert(sid.as_str(), 0u8)
                .io_db_context("cannot write authorized Windows SID")?;
        }

        if let Some((actor, action, detail)) = audit {
            insert_audit_in_transaction(&txn, actor, action, detail)?;
        }
    }
    txn.commit()
        .io_db_context("cannot commit daemon policy database")
}

pub fn append_audit(actor: Actor, action: &str, detail: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .io_db_context("cannot write daemon audit database")?;
    insert_audit_in_transaction(&txn, actor, action, detail)?;
    txn.commit()
        .io_db_context("cannot commit daemon audit entry")
}

pub fn read_setting(key: &str) -> io::Result<Option<String>> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    if !config_path().exists() {
        return Ok(None);
    }
    let db = open_database()?;
    let txn = db
        .begin_read()
        .io_db_context("cannot read daemon policy database")?;
    let settings = match txn.open_table(SETTINGS) {
        Ok(table) => table,
        Err(_) => return Ok(None),
    };
    settings
        .get(key)
        .map(|value| value.map(|v| v.value().to_string()))
        .io_db_context("cannot read daemon setting")
}

pub fn write_setting(key: &str, value: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .io_db_context("cannot write daemon policy database")?;
    {
        let mut settings = txn
            .open_table(SETTINGS)
            .io_db_context("cannot open settings table")?;
        settings
            .insert(key, value)
            .io_db_context("cannot write daemon setting")?;
    }
    txn.commit().io_db_context("cannot commit daemon setting")
}

pub fn replace_adblock_list(list_id: u32, metadata_json: &str, content: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .io_db_context("cannot write adblock list")?;
    {
        let mut lists = txn
            .open_table(ADBLOCK_LISTS)
            .io_db_context("cannot open adblock list table")?;
        lists
            .insert(list_id, content)
            .io_db_context("cannot write adblock list content")?;
        let mut meta = txn
            .open_table(ADBLOCK_LIST_META)
            .io_db_context("cannot open adblock metadata table")?;
        meta.insert(list_id, metadata_json)
            .io_db_context("cannot write adblock metadata")?;
    }
    txn.commit().io_db_context("cannot commit adblock list")
}

pub fn update_adblock_list_metadata(list_id: u32, metadata_json: &str) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .io_db_context("cannot write adblock metadata")?;
    {
        let mut meta = txn
            .open_table(ADBLOCK_LIST_META)
            .io_db_context("cannot open adblock metadata table")?;
        meta.insert(list_id, metadata_json)
            .io_db_context("cannot write adblock metadata")?;
    }
    txn.commit().io_db_context("cannot commit adblock metadata")
}

pub fn remove_adblock_list(list_id: u32) -> io::Result<()> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    let db = open_database()?;
    let txn = db
        .begin_write()
        .io_db_context("cannot write adblock list")?;
    {
        let mut lists = txn
            .open_table(ADBLOCK_LISTS)
            .io_db_context("cannot open adblock list table")?;
        lists
            .remove(list_id)
            .io_db_context("cannot remove adblock list content")?;
        let mut meta = txn
            .open_table(ADBLOCK_LIST_META)
            .io_db_context("cannot open adblock metadata table")?;
        meta.remove(list_id)
            .io_db_context("cannot remove adblock metadata")?;
    }
    txn.commit()
        .io_db_context("cannot commit adblock list removal")
}

pub fn adblock_lists() -> io::Result<Vec<(u32, String, String)>> {
    let _serialization = DB_OPERATION_LOCK.lock().db_lock_error()?;
    if !config_path().exists() {
        return Ok(Vec::new());
    }
    let db = open_database()?;
    let txn = db.begin_read().io_db_context("cannot read adblock lists")?;
    let lists = match txn.open_table(ADBLOCK_LISTS) {
        Ok(table) => table,
        Err(_) => return Ok(Vec::new()),
    };
    let meta = match txn.open_table(ADBLOCK_LIST_META) {
        Ok(table) => table,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    let rows = lists.iter().io_db_context("cannot scan adblock lists")?;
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
        .io_db_context("cannot open audit table")?;
    let mut key = now_unix_ns();
    while table
        .get(key)
        .io_db_context("cannot check audit key")?
        .is_some()
    {
        key = key.saturating_add(1);
    }
    table
        .insert(key, line.as_str())
        .io_db_context("cannot append audit entry")?;
    Ok(())
}

#[cfg(test)]
pub(crate) static STATE_ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) struct StateDirTestGuard {
    previous: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl StateDirTestGuard {
    pub(crate) fn set(dir: &std::path::Path) -> Self {
        let lock = STATE_ENV_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = std::env::var_os("SNM_DAEMON_STATE_DIR");
        unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", dir) };
        Self {
            previous,
            _lock: lock,
        }
    }
}

#[cfg(test)]
impl Drop for StateDirTestGuard {
    fn drop(&mut self) {
        if let Some(previous) = &self.previous {
            unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", previous) };
        } else {
            unsafe { std::env::remove_var("SNM_DAEMON_STATE_DIR") };
        }
    }
}

#[cfg(test)]
pub(crate) fn isolated_state_dir(test_name: &str) -> (StateDirTestGuard, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "snm-daemon-state-{test_name}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    (StateDirTestGuard::set(&dir), dir)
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

    #[test]
    fn missing_policy_database_reads_are_empty_defaults() {
        let (_guard, dir) = isolated_state_dir("missing-defaults");
        assert_eq!(state_dir(), dir);
        assert_eq!(
            read_config().unwrap().schema_version,
            DaemonConfig::default().schema_version
        );
        assert!(!read_config().unwrap().protection_enabled);
        assert_eq!(read_setting("missing").unwrap(), None);
        assert!(adblock_lists().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(state_dir());
    }

    #[test]
    fn config_settings_and_audit_entries_roundtrip_through_redb() {
        let (_guard, dir) = isolated_state_dir("config-roundtrip");
        let mut config = DaemonConfig {
            protection_enabled: true,
            ..Default::default()
        };
        config.authorized_unix_uids = vec![1000, 1001];
        config.authorized_windows_sids = vec!["S-1-5-21-test".into()];
        write_config(&config).unwrap();
        write_setting("custom-key", "custom-value").unwrap();
        assert_eq!(
            read_setting("custom-key").unwrap().as_deref(),
            Some("custom-value")
        );
        let decoded = read_config().unwrap();
        assert!(decoded.protection_enabled);
        assert_eq!(decoded.authorized_unix_uids, vec![1000, 1001]);
        assert_eq!(decoded.authorized_windows_sids, vec!["S-1-5-21-test"]);

        write_config_with_audit(&config, local_cli_actor(), "test_action", "first detail").unwrap();
        append_audit(local_cli_actor(), "test_append", "second detail").unwrap();
        let db = Database::open(config_path()).unwrap();
        let read = db.begin_read().unwrap();
        let audit = read.open_table(AUDIT).unwrap();
        let entries: Vec<String> = audit
            .iter()
            .unwrap()
            .flatten()
            .map(|(_, value)| value.value().to_string())
            .collect();
        assert!(
            entries
                .iter()
                .any(|entry| entry.contains("test_action") && entry.contains("first detail"))
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.contains("test_append") && entry.contains("second detail"))
        );
        assert!(entries.iter().all(|entry| entry.contains("time_unix_ms")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn adblock_list_crud_preserves_content_and_metadata_order() {
        let (_guard, dir) = isolated_state_dir("adblock-crud");
        replace_adblock_list(7, r#"{"name":"Seven"}"#, "seven.example\n").unwrap();
        replace_adblock_list(3, r#"{"name":"Three"}"#, "three.example\n").unwrap();
        update_adblock_list_metadata(7, r#"{"name":"Seven updated","enabled":false}"#).unwrap();
        let rows = adblock_lists().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, 3);
        assert_eq!(rows[0].2, "three.example\n");
        assert_eq!(rows[1].0, 7);
        assert_eq!(rows[1].1, r#"{"name":"Seven updated","enabled":false}"#);
        assert_eq!(rows[1].2, "seven.example\n");
        remove_adblock_list(3).unwrap();
        let rows = adblock_lists().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 7);
        remove_adblock_list(7).unwrap();
        assert!(adblock_lists().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_policy_database_path_surfaces_an_explicit_error() {
        let (_guard, dir) = isolated_state_dir("invalid-db");
        std::fs::create_dir_all(config_path()).unwrap();
        let error = write_setting("key", "value").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot open daemon policy database"),
            "{error}"
        );
        let error = read_config().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot open daemon policy database"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn error_context_helpers_preserve_exact_failure_text() {
        let error = Err::<(), &str>("backend failed")
            .err_context("operation context")
            .unwrap_err();
        assert_eq!(error, "operation context: backend failed");
        let error = Err::<(), &str>("backend failed")
            .err_to_string()
            .unwrap_err();
        assert_eq!(error, "backend failed");
        let error = Err::<(), &str>("backend failed")
            .err_message("fixed failure")
            .unwrap_err();
        assert_eq!(error, "fixed failure");
        let error = Err::<(), &str>("database failed")
            .io_db_context("database context")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "database context: database failed");
        let error = Err::<(), &str>("poisoned").db_lock_error().unwrap_err();
        assert_eq!(error.to_string(), "daemon policy database lock is poisoned");
    }

    #[cfg(unix)]
    #[test]
    fn unix_identity_helpers_report_real_user_and_filter_installer_uids() {
        let (_guard, dir) = isolated_state_dir("unix-identity");
        let previous_sudo = std::env::var_os("SUDO_UID");
        let previous_pkexec = std::env::var_os("PKEXEC_UID");
        unsafe {
            std::env::set_var("SUDO_UID", "0");
            std::env::set_var("PKEXEC_UID", "0");
        }
        assert_eq!(installer_user_ids(), Vec::<u32>::new());
        unsafe {
            std::env::set_var("SUDO_UID", "1001");
            std::env::set_var("PKEXEC_UID", "1002");
        }
        assert_eq!(installer_user_ids(), vec![1001, 1002]);
        assert_eq!(current_uid(), Some(unsafe { libc::geteuid() }));
        assert_eq!(is_root(), unsafe { libc::geteuid() } == 0);
        if let Some(value) = previous_sudo {
            unsafe { std::env::set_var("SUDO_UID", value) };
        } else {
            unsafe { std::env::remove_var("SUDO_UID") };
        }
        if let Some(value) = previous_pkexec {
            unsafe { std::env::set_var("PKEXEC_UID", value) };
        } else {
            unsafe { std::env::remove_var("PKEXEC_UID") };
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
