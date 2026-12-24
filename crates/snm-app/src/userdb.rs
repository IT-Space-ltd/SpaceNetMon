use crate::network::{DeviceKind, NetworkDevice, normalize_mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const LOCAL_CACHE_ENTRIES: usize = 4096;
const LOCAL_CACHE_RETENTION_SECS: i64 = 90 * 24 * 60 * 60;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS user_note (
    item_key TEXT PRIMARY KEY,
    note TEXT NOT NULL,
    updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS user_override (
    item_key TEXT NOT NULL,
    field TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(item_key, field));
CREATE TABLE IF NOT EXISTS user_entry (
    item_key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    platform TEXT NOT NULL,
    name TEXT NOT NULL,
    display_name TEXT,
    summary TEXT,
    description TEXT,
    publisher TEXT,
    category TEXT,
    homepage_url TEXT,
    os_versions TEXT,
    default_startup TEXT,
    recommendation TEXT,
    source_id TEXT NOT NULL DEFAULT 'user',
    source_url TEXT NOT NULL DEFAULT 'local:user',
    source_version TEXT NOT NULL DEFAULT '',
    licence TEXT NOT NULL DEFAULT 'user data',
    attribution TEXT NOT NULL DEFAULT 'User-provided information',
    updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS user_identifier (
    item_key TEXT NOT NULL,
    id_type TEXT NOT NULL,
    value TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT '',
    platform TEXT,
    PRIMARY KEY(item_key, id_type, value, protocol));
CREATE INDEX IF NOT EXISTS idx_user_identifier ON user_identifier(id_type, value);
CREATE TABLE IF NOT EXISTS local_cache (
    item_key TEXT PRIMARY KEY,
    systemd_description TEXT,
    man_summary TEXT,
    collected_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS network_device (
    id TEXT PRIMARY KEY,
    ipv4_addresses TEXT NOT NULL DEFAULT '[]',
    ipv6_addresses TEXT NOT NULL DEFAULT '[]',
    mac TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    mdns_name TEXT NOT NULL DEFAULT '',
    mdns_model TEXT NOT NULL DEFAULT '',
    mdns_services TEXT NOT NULL DEFAULT '[]',
    open_ports TEXT NOT NULL DEFAULT '[]',
    ssdp_server TEXT NOT NULL DEFAULT '',
    ssdp_type TEXT NOT NULL DEFAULT '',
    interface_name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'unknown',
    confidence INTEGER NOT NULL DEFAULT 0,
    kind_reason TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0,
    online INTEGER NOT NULL DEFAULT 0,
    presence_since INTEGER NOT NULL DEFAULT 0,
    user_label TEXT NOT NULL DEFAULT '',
    user_kind TEXT NOT NULL DEFAULT '',
    gateway INTEGER NOT NULL DEFAULT 0,
    cluster_key TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0);
"#;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserEntry {
    pub item_key: String,
    pub kind: String,
    pub platform: String,
    pub name: String,
    pub display_name: String,
    pub summary: String,
    pub description: String,
    pub publisher: String,
    pub category: String,
    pub homepage_url: String,
    pub os_versions: String,
    pub default_startup: String,
    pub recommendation: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserIdentifier {
    pub item_key: String,
    pub id_type: String,
    pub value: String,
    pub protocol: String,
    pub platform: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserNote {
    pub item_key: String,
    pub note: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserOverride {
    pub item_key: String,
    pub field: String,
    pub value: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserDataExport {
    pub notes: Vec<UserNote>,
    pub overrides: Vec<UserOverride>,
    pub entries: Vec<UserEntry>,
    pub identifiers: Vec<UserIdentifier>,
}

pub struct UserDb {
    conn: Mutex<Connection>,
    catalog_revision: AtomicU64,
}

impl UserDb {
    pub fn open() -> rusqlite::Result<Self> {
        let path = user_db_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::initialize(conn)
    }

    /// In-memory user database for tests; never touches `user_db_path`.
    #[cfg(test)]
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(SCHEMA)?;
        for (table, column, definition) in [
            (
                "user_entry",
                "source_id",
                "ALTER TABLE user_entry ADD COLUMN source_id TEXT NOT NULL DEFAULT 'user'",
            ),
            (
                "user_entry",
                "source_url",
                "ALTER TABLE user_entry ADD COLUMN source_url TEXT NOT NULL DEFAULT 'local:user'",
            ),
            (
                "user_entry",
                "source_version",
                "ALTER TABLE user_entry ADD COLUMN source_version TEXT NOT NULL DEFAULT ''",
            ),
            (
                "user_entry",
                "licence",
                "ALTER TABLE user_entry ADD COLUMN licence TEXT NOT NULL DEFAULT 'user data'",
            ),
            (
                "user_entry",
                "attribution",
                "ALTER TABLE user_entry ADD COLUMN attribution TEXT NOT NULL DEFAULT 'User-provided information'",
            ),
            (
                "network_device",
                "ipv4_addresses",
                "ALTER TABLE network_device ADD COLUMN ipv4_addresses TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "network_device",
                "ipv6_addresses",
                "ALTER TABLE network_device ADD COLUMN ipv6_addresses TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "network_device",
                "mac",
                "ALTER TABLE network_device ADD COLUMN mac TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "vendor",
                "ALTER TABLE network_device ADD COLUMN vendor TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "hostname",
                "ALTER TABLE network_device ADD COLUMN hostname TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "mdns_name",
                "ALTER TABLE network_device ADD COLUMN mdns_name TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "mdns_model",
                "ALTER TABLE network_device ADD COLUMN mdns_model TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "mdns_services",
                "ALTER TABLE network_device ADD COLUMN mdns_services TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "network_device",
                "open_ports",
                "ALTER TABLE network_device ADD COLUMN open_ports TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "network_device",
                "ssdp_server",
                "ALTER TABLE network_device ADD COLUMN ssdp_server TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "ssdp_type",
                "ALTER TABLE network_device ADD COLUMN ssdp_type TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "interface_name",
                "ALTER TABLE network_device ADD COLUMN interface_name TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "kind",
                "ALTER TABLE network_device ADD COLUMN kind TEXT NOT NULL DEFAULT 'unknown'",
            ),
            (
                "network_device",
                "confidence",
                "ALTER TABLE network_device ADD COLUMN confidence INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "network_device",
                "kind_reason",
                "ALTER TABLE network_device ADD COLUMN kind_reason TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "first_seen",
                "ALTER TABLE network_device ADD COLUMN first_seen INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "network_device",
                "last_seen",
                "ALTER TABLE network_device ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "network_device",
                "online",
                "ALTER TABLE network_device ADD COLUMN online INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "network_device",
                "presence_since",
                "ALTER TABLE network_device ADD COLUMN presence_since INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "network_device",
                "user_label",
                "ALTER TABLE network_device ADD COLUMN user_label TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "user_kind",
                "ALTER TABLE network_device ADD COLUMN user_kind TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "gateway",
                "ALTER TABLE network_device ADD COLUMN gateway INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "network_device",
                "cluster_key",
                "ALTER TABLE network_device ADD COLUMN cluster_key TEXT NOT NULL DEFAULT ''",
            ),
            (
                "network_device",
                "updated_at",
                "ALTER TABLE network_device ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0",
            ),
        ] {
            let exists = conn
                .prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name=?2")?
                .exists(params![table, column])?;
            if !exists {
                conn.execute(definition, [])?;
            }
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_network_device_seen ON network_device(last_seen)",
            [],
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            catalog_revision: AtomicU64::new(0),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("user database mutex poisoned")
    }

    pub fn catalog_revision(&self) -> u64 {
        self.catalog_revision.load(Ordering::Relaxed)
    }

    fn bump_catalog_revision(&self) {
        self.catalog_revision.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note(&self, item_key: &str) -> String {
        self.lock()
            .query_row(
                "SELECT note FROM user_note WHERE item_key=?1",
                [item_key],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    pub fn set_note(&self, item_key: &str, note: &str) {
        let conn = self.lock();
        if note.trim().is_empty() {
            let _ = conn.execute("DELETE FROM user_note WHERE item_key=?1", [item_key]);
        } else {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO user_note (item_key,note,updated_at) VALUES (?1,?2,?3)",
                params![item_key, note.trim(), now()],
            );
        }
    }

    pub fn overrides(&self, item_key: &str) -> HashMap<String, String> {
        let conn = self.lock();
        let mut stmt = match conn.prepare("SELECT field,value FROM user_override WHERE item_key=?1")
        {
            Ok(stmt) => stmt,
            Err(_) => return HashMap::new(),
        };
        stmt.query_map([item_key], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn set_override(&self, item_key: &str, field: &str, value: &str) {
        if !matches!(
            field,
            "display_name" | "category" | "summary" | "description"
        ) {
            return;
        }
        let _ = self.lock().execute(
            "INSERT OR REPLACE INTO user_override (item_key,field,value,updated_at) VALUES (?1,?2,?3,?4)",
            params![item_key, field, value, now()],
        );
        self.bump_catalog_revision();
    }

    pub fn reset_override(&self, item_key: &str, field: &str) {
        let _ = self.lock().execute(
            "DELETE FROM user_override WHERE item_key=?1 AND field=?2",
            params![item_key, field],
        );
        self.bump_catalog_revision();
    }

    pub fn reset_overrides(&self, item_key: &str) {
        let _ = self
            .lock()
            .execute("DELETE FROM user_override WHERE item_key=?1", [item_key]);
        self.bump_catalog_revision();
    }

    pub fn upsert_entry(&self, entry: &UserEntry, identifiers: &[UserIdentifier]) {
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO user_entry (item_key,kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'user','local:user','','user data','User-provided information',?14)",
            params![
                entry.item_key, entry.kind, entry.platform, normalize(&entry.name), entry.display_name, entry.summary,
                entry.description, entry.publisher, entry.category, entry.homepage_url, entry.os_versions,
                entry.default_startup, entry.recommendation, now()
            ],
        );
        let _ = conn.execute(
            "DELETE FROM user_identifier WHERE item_key=?1",
            [&entry.item_key],
        );
        for identifier in identifiers {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO user_identifier (item_key,id_type,value,protocol,platform) VALUES (?1,?2,?3,?4,?5)",
                params![entry.item_key, identifier.id_type, normalize_identifier(&identifier.id_type, &identifier.value), identifier.protocol, identifier.platform],
            );
        }
        drop(conn);
        self.bump_catalog_revision();
    }

    pub fn lookup_identifier(&self, id_type: &str, value: &str) -> Option<UserEntry> {
        let conn = self.lock();
        conn.query_row(
            "SELECT e.item_key,e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation
             FROM user_identifier i JOIN user_entry e ON e.item_key=i.item_key
             WHERE i.id_type=?1 AND i.value=?2 LIMIT 1",
            params![id_type, normalize_identifier(id_type, value)],
            |row| Ok(user_entry_from_row(row, 0)),
        ).optional().ok().flatten()
    }

    pub fn cache_local(&self, item_key: &str, systemd_description: &str, man_summary: &str) {
        let ts = now();
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO local_cache (item_key,systemd_description,man_summary,collected_at) VALUES (?1,?2,?3,?4)",
            params![item_key, systemd_description, man_summary, ts],
        );
        let cutoff = ts.saturating_sub(LOCAL_CACHE_RETENTION_SECS);
        let _ = conn.execute(
            "DELETE FROM local_cache WHERE collected_at < ?1",
            params![cutoff],
        );
        let _ = conn.execute(
            "DELETE FROM local_cache WHERE item_key IN (SELECT item_key FROM local_cache ORDER BY collected_at DESC,rowid DESC LIMIT -1 OFFSET ?1)",
            params![LOCAL_CACHE_ENTRIES as i64],
        );
    }

    pub fn local_cache(&self, item_key: &str) -> Option<(String, String)> {
        self.lock()
            .query_row(
                "SELECT systemd_description,man_summary FROM local_cache WHERE item_key=?1",
                [item_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Batch-upserts currently observed network devices. Automatic evidence
    /// is refreshed, while user labels/kinds and the earliest first-seen time
    /// are preserved by the upsert. Calls are intentionally batched so LAN
    /// discovery cannot turn into per-row UI database traffic.
    pub fn upsert_network_devices(&self, devices: &[NetworkDevice]) {
        if devices.is_empty() {
            return;
        }
        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else { return };
        let existing = network_devices_locked(&tx);
        for device in devices.iter().take(MAX_NETWORK_DEVICES) {
            let id = bounded_text(&device.id, 160);
            if id.is_empty() {
                continue;
            }
            for previous in &existing {
                let user_preserved = (previous.user_label.is_empty()
                    || previous.user_label == device.user_label)
                    && (previous.user_kind.is_none() || previous.user_kind == device.user_kind);
                if previous.id != id
                    && id.starts_with("mac:")
                    && normalize_mac(&previous.mac).is_empty()
                    && user_preserved
                    && network_devices_share_address(device, previous)
                {
                    let _ = tx.execute("DELETE FROM network_device WHERE id=?1", [&previous.id]);
                }
            }
            let ipv4 = encode_string_list(&device.ipv4_addresses, MAX_NETWORK_DEVICE_ADDRESSES);
            let ipv6 = encode_string_list(&device.ipv6_addresses, MAX_NETWORK_DEVICE_ADDRESSES);
            let services = encode_string_list(&device.mdns_services, MAX_NETWORK_DEVICE_SERVICES);
            let open_ports = serde_json::to_string(
                &device
                    .open_ports
                    .iter()
                    .take(MAX_NETWORK_DEVICE_OPEN_PORTS)
                    .copied()
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".into());
            let user_kind = device.user_kind.map(DeviceKind::as_str).unwrap_or("");
            let _ = tx.execute(
                "INSERT INTO network_device (
                    id,ipv4_addresses,ipv6_addresses,mac,vendor,hostname,mdns_name,mdns_model,mdns_services,
                    open_ports,ssdp_server,ssdp_type,interface_name,kind,confidence,kind_reason,first_seen,last_seen,online,user_label,user_kind,
                    gateway,cluster_key,updated_at,presence_since
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)
                 ON CONFLICT(id) DO UPDATE SET
                    ipv4_addresses=excluded.ipv4_addresses,
                    ipv6_addresses=excluded.ipv6_addresses,
                    mac=excluded.mac,
                    vendor=excluded.vendor,
                    hostname=excluded.hostname,
                    mdns_name=excluded.mdns_name,
                    mdns_model=excluded.mdns_model,
                    mdns_services=excluded.mdns_services,
                    open_ports=excluded.open_ports,
                    ssdp_server=excluded.ssdp_server,
                    ssdp_type=excluded.ssdp_type,
                    interface_name=excluded.interface_name,
                    kind=excluded.kind,
                    confidence=excluded.confidence,
                    kind_reason=excluded.kind_reason,
                    first_seen=CASE
                        WHEN network_device.first_seen<=0 THEN excluded.first_seen
                        ELSE MIN(network_device.first_seen, excluded.first_seen)
                    END,
                    last_seen=excluded.last_seen,
                    online=excluded.online,
                    presence_since=CASE
                        WHEN network_device.online=excluded.online AND network_device.presence_since>0 THEN network_device.presence_since
                        ELSE excluded.presence_since
                    END,
                    gateway=excluded.gateway,
                    cluster_key=excluded.cluster_key,
                    updated_at=excluded.updated_at",
                params![
                    id,
                    ipv4,
                    ipv6,
                    normalize_mac(&device.mac),
                    bounded_text(&device.vendor, 256),
                    bounded_text(&device.hostname, 256),
                    bounded_text(&device.mdns_name, 256),
                    bounded_text(&device.mdns_model, 256),
                    services,
                    open_ports,
                    bounded_text(&device.ssdp_server, 160),
                    bounded_text(&device.ssdp_type, 160),
                    bounded_text(&device.interface, 128),
                    device.kind.as_str(),
                    i64::from(device.confidence),
                    bounded_text(&device.kind_reason, 256),
                    device.first_seen,
                    device.last_seen,
                    i64::from(device.online),
                    bounded_text(&device.user_label, 256),
                    user_kind,
                    i64::from(device.gateway),
                    bounded_text(&device.cluster, 256),
                    now(),
                    device.presence_since,
                ],
            );
        }
        let _ = tx.execute(
            "DELETE FROM network_device WHERE id NOT IN (
                SELECT id FROM network_device
                ORDER BY online DESC,
                    CASE WHEN user_label <> '' OR user_kind <> '' THEN 0 ELSE 1 END,
                    last_seen DESC, id
                LIMIT ?1
            )",
            [MAX_NETWORK_DEVICES as i64],
        );
        let _ = tx.commit();
    }

    pub fn network_devices(&self) -> Vec<NetworkDevice> {
        network_devices_locked(&self.lock())
    }

    pub fn set_network_device_user_label(&self, id: &str, label: &str) {
        let _ = self.lock().execute(
            "UPDATE network_device SET user_label=?2, updated_at=?3 WHERE id=?1",
            params![id, bounded_text(label, 256), now()],
        );
    }

    pub fn set_network_device_user_kind(&self, id: &str, kind: &str) {
        let kind = kind.trim();
        let canonical = if kind.is_empty() {
            ""
        } else if let Some(parsed) = DeviceKind::parse(kind) {
            parsed.as_str()
        } else {
            return;
        };
        let _ = self.lock().execute(
            "UPDATE network_device SET user_kind=?2, updated_at=?3 WHERE id=?1",
            params![id, canonical, now()],
        );
    }

    pub fn forget_network_device(&self, id: &str) {
        let _ = self
            .lock()
            .execute("DELETE FROM network_device WHERE id=?1", [id]);
    }

    /// Removes offline LAN device rows older than the configured retention.
    /// A zero retention means keep forever; positive values are days. This is
    /// deliberately local deletion only and never transmits device identity.
    pub fn prune_offline_network_devices(&self, retention: u32, now_ts: i64) -> usize {
        if retention == 0 {
            return 0;
        }
        let cutoff = now_ts.saturating_sub(i64::from(retention) * 86_400);
        self.lock()
            .execute(
                "DELETE FROM network_device WHERE online=0 AND last_seen<?1",
                [cutoff],
            )
            .unwrap_or(0)
    }

    pub fn clear_network_devices(&self) -> usize {
        self.lock()
            .execute("DELETE FROM network_device", [])
            .unwrap_or(0)
    }

    pub fn export_network_devices_json(&self) -> String {
        #[derive(Serialize)]
        struct Export {
            version: u32,
            exported_at: i64,
            devices: Vec<NetworkDevice>,
        }
        serde_json::to_string_pretty(&Export {
            version: 1,
            exported_at: now(),
            devices: self.network_devices(),
        })
        .unwrap_or_else(|_| "{}".into())
    }

    pub fn export_json(&self) -> String {
        let data = self.export_data();
        serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".into())
    }

    pub fn import_json(&self, text: &str) -> Result<usize, String> {
        let data: UserDataExport = serde_json::from_str(text).map_err(|err| err.to_string())?;
        let mut count = 0;
        for note in &data.notes {
            self.set_note(&note.item_key, &note.note);
            count += 1;
        }
        for entry in &data.entries {
            let identifiers = data
                .identifiers
                .iter()
                .filter(|identifier| identifier.item_key == entry.item_key)
                .cloned()
                .collect::<Vec<_>>();
            self.upsert_entry(entry, &identifiers);
            count += 1;
        }
        for item in &data.overrides {
            self.set_override(&item.item_key, &item.field, &item.value);
            count += 1;
        }
        Ok(count)
    }

    fn export_data(&self) -> UserDataExport {
        let conn = self.lock();
        let notes = conn
            .prepare("SELECT item_key,note,updated_at FROM user_note ORDER BY item_key")
            .and_then(|mut stmt| {
                stmt.query_map([], |row| {
                    Ok(UserNote {
                        item_key: row.get(0)?,
                        note: row.get(1)?,
                        updated_at: row.get(2)?,
                    })
                })
                .map(|rows| rows.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default();
        let overrides = conn
            .prepare(
                "SELECT item_key,field,value,updated_at FROM user_override ORDER BY item_key,field",
            )
            .and_then(|mut stmt| {
                stmt.query_map([], |row| {
                    Ok(UserOverride {
                        item_key: row.get(0)?,
                        field: row.get(1)?,
                        value: row.get(2)?,
                        updated_at: row.get(3)?,
                    })
                })
                .map(|rows| rows.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default();
        let entries = conn.prepare("SELECT item_key,kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation FROM user_entry ORDER BY item_key").and_then(|mut stmt| {
            stmt.query_map([], |row| Ok(user_entry_from_row(row, 0))).map(|rows| rows.flatten().collect::<Vec<_>>())
        }).unwrap_or_default();
        let identifiers = conn.prepare("SELECT item_key,id_type,value,COALESCE(protocol,''),COALESCE(platform,'') FROM user_identifier ORDER BY item_key").and_then(|mut stmt| {
            stmt.query_map([], |row| Ok(UserIdentifier { item_key: row.get(0)?, id_type: row.get(1)?, value: row.get(2)?, protocol: row.get(3)?, platform: row.get(4)? })).map(|rows| rows.flatten().collect::<Vec<_>>())
        }).unwrap_or_default();
        UserDataExport {
            notes,
            overrides,
            entries,
            identifiers,
        }
    }
}

const MAX_NETWORK_DEVICES: usize = snm_core::MAX_NETWORK_INVENTORY_DEVICES;
const MAX_NETWORK_DEVICE_ADDRESSES: usize = 64;
const MAX_NETWORK_DEVICE_SERVICES: usize = 32;
const MAX_NETWORK_DEVICE_OPEN_PORTS: usize = 32;
const MAX_NETWORK_DEVICE_STRING_CHARS: usize = 256;

fn bounded_text(value: &str, max_chars: usize) -> String {
    value.trim().chars().take(max_chars).collect()
}

fn encode_string_list(values: &[String], max_items: usize) -> String {
    let bounded = values
        .iter()
        .take(max_items)
        .map(|value| bounded_text(value, MAX_NETWORK_DEVICE_STRING_CHARS))
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    serde_json::to_string(&bounded).unwrap_or_else(|_| "[]".into())
}

fn decode_string_list(text: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(text).unwrap_or_default()
}

fn network_devices_share_address(left: &NetworkDevice, right: &NetworkDevice) -> bool {
    left.ipv4_addresses
        .iter()
        .any(|address| right.ipv4_addresses.contains(address))
        || left
            .ipv6_addresses
            .iter()
            .any(|address| right.ipv6_addresses.contains(address))
}

fn network_device_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NetworkDevice> {
    let ipv4: String = row.get(1)?;
    let ipv6: String = row.get(2)?;
    let services: String = row.get(8)?;
    let open_ports: String = row.get(20)?;
    let kind: String = row.get(10)?;
    let user_kind: String = row.get(17)?;
    Ok(NetworkDevice {
        id: row.get(0)?,
        ipv4_addresses: decode_string_list(&ipv4),
        ipv6_addresses: decode_string_list(&ipv6),
        mac: row.get(3)?,
        vendor: row.get(4)?,
        hostname: row.get(5)?,
        mdns_name: row.get(6)?,
        mdns_model: row.get(7)?,
        mdns_services: decode_string_list(&services)
            .into_iter()
            .take(MAX_NETWORK_DEVICE_SERVICES)
            .collect(),
        open_ports: serde_json::from_str::<Vec<u16>>(&open_ports)
            .unwrap_or_default()
            .into_iter()
            .take(MAX_NETWORK_DEVICE_OPEN_PORTS)
            .collect(),
        ssdp_server: row.get(21)?,
        ssdp_type: row.get(22)?,
        interface: row.get(9)?,
        kind: DeviceKind::parse(&kind).unwrap_or_default(),
        confidence: row.get::<_, i64>(11)?.clamp(0, 100) as u8,
        kind_reason: row.get(12)?,
        first_seen: row.get(13)?,
        last_seen: row.get(14)?,
        online: row.get::<_, i64>(15)? != 0,
        user_label: row.get(16)?,
        user_kind: if user_kind.is_empty() {
            None
        } else {
            DeviceKind::parse(&user_kind)
        },
        gateway: row.get::<_, i64>(18)? != 0,
        cluster: row.get(19)?,
        presence_since: row.get(23)?,
    })
}

fn network_devices_locked(conn: &Connection) -> Vec<NetworkDevice> {
    let mut stmt = match conn.prepare(
        "SELECT id,ipv4_addresses,ipv6_addresses,mac,vendor,hostname,mdns_name,mdns_model,mdns_services,
                interface_name,kind,confidence,kind_reason,first_seen,last_seen,online,user_label,user_kind,
                gateway,cluster_key,open_ports,ssdp_server,ssdp_type,presence_since
         FROM network_device ORDER BY last_seen DESC, id LIMIT 1024",
    ) {
        Ok(stmt) => stmt,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], network_device_from_row)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

fn user_entry_from_row(row: &rusqlite::Row<'_>, offset: usize) -> UserEntry {
    let get = |index: usize| row.get::<_, String>(index + offset).unwrap_or_default();
    UserEntry {
        item_key: get(0),
        kind: get(1),
        platform: get(2),
        name: get(3),
        display_name: get(4),
        summary: get(5),
        description: get(6),
        publisher: get(7),
        category: get(8),
        homepage_url: get(9),
        os_versions: get(10),
        default_startup: get(11),
        recommendation: get(12),
    }
}

fn normalize(value: &str) -> String {
    value.trim().to_lowercase()
}

fn normalize_identifier(kind: &str, value: &str) -> String {
    match kind {
        "exe_name" | "win_service" | "bundle_id" | "domain" | "domain_suffix" => {
            value.trim().trim_end_matches('.').to_lowercase()
        }
        "exe_path" if cfg!(windows) => value.trim().to_lowercase(),
        _ => value.trim().to_string(),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn user_db_path() -> PathBuf {
    if let Ok(dir) = std::env::var("SPACENETMON_DATA_DIR") {
        return PathBuf::from(dir).join("user.sqlite");
    }
    dirs::data_dir()
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")))
        .join("spacenetmon")
        .join("user.sqlite")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_and_entries_round_trip() {
        let db = UserDb::open_in_memory().expect("open user db");
        let initial_revision = db.catalog_revision();
        db.set_note("exe:test", "hello");
        assert_eq!(db.catalog_revision(), initial_revision);
        db.set_override("exe:test", "summary", "custom");
        let override_revision = db.catalog_revision();
        assert!(override_revision > initial_revision);
        assert_eq!(db.note("exe:test"), "hello");
        assert_eq!(
            db.overrides("exe:test").get("summary").map(String::as_str),
            Some("custom")
        );
        let entry = UserEntry {
            item_key: "exe:test".into(),
            kind: "process".into(),
            platform: "any".into(),
            name: "test".into(),
            summary: "mine".into(),
            ..Default::default()
        };
        db.upsert_entry(
            &entry,
            &[UserIdentifier {
                item_key: "exe:test".into(),
                id_type: "exe_name".into(),
                value: "test".into(),
                ..Default::default()
            }],
        );
        assert!(db.catalog_revision() > override_revision);
        assert_eq!(
            db.lookup_identifier("exe_name", "test")
                .map(|entry| entry.summary),
            Some("mine".into())
        );
        let entry_revision = db.catalog_revision();
        db.reset_override("exe:test", "summary");
        assert!(db.catalog_revision() > entry_revision);
    }

    fn network_device(id: &str, ip: &str, mac: &str, first_seen: i64) -> NetworkDevice {
        NetworkDevice {
            id: id.into(),
            ipv4_addresses: vec![ip.into()],
            mac: mac.into(),
            first_seen,
            last_seen: first_seen,
            online: true,
            presence_since: first_seen,
            ..Default::default()
        }
    }

    #[test]
    fn network_devices_round_trip_preserves_user_metadata() {
        let db = UserDb::open_in_memory().expect("open user db");
        let mac = "aa:bb:cc:00:00:20";
        let id = format!("mac:{mac}");
        db.upsert_network_devices(&[network_device(&id, "192.168.1.20", mac, 100)]);
        db.set_network_device_user_label(&id, "Laptop");
        db.set_network_device_user_kind(&id, "laptop");

        let mut updated = network_device(&id, "192.168.1.20", mac, 200);
        updated.hostname = "laptop.local".into();
        updated.mdns_model = "MacBookPro18,3".into();
        updated.kind_reason = "mDNS workstation evidence".into();
        updated.last_seen = 300;
        updated.presence_since = 200;
        db.upsert_network_devices(&[updated]);

        let devices = db.network_devices();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].hostname, "laptop.local");
        assert_eq!(devices[0].mdns_model, "MacBookPro18,3");
        assert_eq!(devices[0].kind_reason, "mDNS workstation evidence");
        assert_eq!(devices[0].first_seen, 100);
        assert_eq!(devices[0].last_seen, 300);
        assert_eq!(devices[0].presence_since, 100);
        assert_eq!(devices[0].user_label, "Laptop");
        assert_eq!(devices[0].user_kind, Some(DeviceKind::Laptop));
        assert!(devices[0].online);
    }

    #[test]
    fn ip_identity_rekeys_to_mac_identity() {
        let db = UserDb::open_in_memory().expect("open user db");
        db.upsert_network_devices(&[network_device("ip:192.168.1.30", "192.168.1.30", "", 100)]);
        let mac = "aa:bb:cc:00:00:30";
        let mut rekeyed = network_device("mac:aa:bb:cc:00:00:30", "192.168.1.30", mac, 100);
        rekeyed.last_seen = 200;
        db.upsert_network_devices(&[rekeyed]);
        let devices = db.network_devices();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "mac:aa:bb:cc:00:00:30");
        assert_eq!(devices[0].mac, mac);
    }

    #[test]
    fn network_device_rows_are_bounded() {
        let db = UserDb::open_in_memory().expect("open user db");
        let devices = (0..(MAX_NETWORK_DEVICES + 8))
            .map(|index| {
                network_device(
                    &format!("ip:192.168.2.{index}"),
                    &format!("192.168.2.{index}"),
                    "",
                    100 + index as i64,
                )
            })
            .collect::<Vec<_>>();
        for chunk in devices.chunks(300) {
            db.upsert_network_devices(chunk);
        }
        assert_eq!(db.network_devices().len(), MAX_NETWORK_DEVICES);
    }

    #[test]
    fn local_identity_cache_has_time_and_count_bounds() {
        let db = UserDb::open_in_memory().expect("memory userdb");
        db.cache_local("old-item", "old description", "old summary");
        let old_ts = now() - LOCAL_CACHE_RETENTION_SECS - 1;
        db.lock()
            .execute(
                "UPDATE local_cache SET collected_at=?1 WHERE item_key='old-item'",
                params![old_ts],
            )
            .expect("age cache row");
        db.cache_local("new-item", "new description", "new summary");
        assert!(db.local_cache("old-item").is_none());
        assert!(db.local_cache("new-item").is_some());

        for index in 0..LOCAL_CACHE_ENTRIES + 2 {
            db.cache_local(&format!("item-{index}"), "description", "summary");
        }
        let count = db
            .lock()
            .query_row("SELECT COUNT(*) FROM local_cache", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0);
        assert!(count <= LOCAL_CACHE_ENTRIES as i64);
        assert!(db.local_cache("item-0").is_none());
    }

    #[test]
    fn network_device_schema_is_migrated_additively() {
        let conn = Connection::open_in_memory().expect("memory connection");
        conn.execute("CREATE TABLE network_device (id TEXT PRIMARY KEY)", [])
            .expect("legacy table");
        let db = UserDb::initialize(conn).expect("migrate user db");
        let columns = db
            .lock()
            .prepare("SELECT name FROM pragma_table_info('network_device')")
            .and_then(|mut stmt| {
                stmt.query_map([], |row| row.get::<_, String>(0))
                    .map(|rows| rows.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default();
        for column in [
            "ipv4_addresses",
            "ipv6_addresses",
            "mac",
            "vendor",
            "hostname",
            "mdns_name",
            "mdns_model",
            "mdns_services",
            "open_ports",
            "ssdp_server",
            "ssdp_type",
            "interface_name",
            "kind",
            "confidence",
            "kind_reason",
            "first_seen",
            "last_seen",
            "online",
            "presence_since",
            "user_label",
            "user_kind",
            "gateway",
            "cluster_key",
            "updated_at",
        ] {
            assert!(
                columns.iter().any(|name| name == column),
                "missing {column}"
            );
        }
    }

    #[test]
    fn network_device_retention_export_and_clear_stay_local() {
        let db = UserDb::open_in_memory().expect("memory userdb");
        let mut old = network_device(
            "mac:aa:bb:cc:00:00:40",
            "192.168.1.40",
            "aa:bb:cc:00:00:40",
            100,
        );
        old.online = false;
        old.last_seen = 1_000;
        old.open_ports = vec![9100];
        old.ssdp_server = "printer".into();
        let mut recent = network_device(
            "mac:aa:bb:cc:00:00:41",
            "192.168.1.41",
            "aa:bb:cc:00:00:41",
            100,
        );
        recent.online = false;
        recent.last_seen = 90_000;
        db.upsert_network_devices(&[old, recent]);
        assert_eq!(db.prune_offline_network_devices(1, 100_000), 1);
        let devices = db.network_devices();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ipv4_addresses, ["192.168.1.41"]);
        assert!(db.export_network_devices_json().contains("192.168.1.41"));
        assert_eq!(db.clear_network_devices(), 1);
        assert!(db.network_devices().is_empty());
        assert_eq!(db.prune_offline_network_devices(0, 100_000), 0);
    }
}
