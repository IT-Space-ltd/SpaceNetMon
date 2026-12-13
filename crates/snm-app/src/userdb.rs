use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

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
        for (column, definition) in [
            (
                "source_id",
                "ALTER TABLE user_entry ADD COLUMN source_id TEXT NOT NULL DEFAULT 'user'",
            ),
            (
                "source_url",
                "ALTER TABLE user_entry ADD COLUMN source_url TEXT NOT NULL DEFAULT 'local:user'",
            ),
            (
                "source_version",
                "ALTER TABLE user_entry ADD COLUMN source_version TEXT NOT NULL DEFAULT ''",
            ),
            (
                "licence",
                "ALTER TABLE user_entry ADD COLUMN licence TEXT NOT NULL DEFAULT 'user data'",
            ),
            (
                "attribution",
                "ALTER TABLE user_entry ADD COLUMN attribution TEXT NOT NULL DEFAULT 'User-provided information'",
            ),
        ] {
            let exists = conn
                .prepare("SELECT 1 FROM pragma_table_info('user_entry') WHERE name=?1")?
                .exists([column])?;
            if !exists {
                conn.execute(definition, [])?;
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("user database mutex poisoned")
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
    }

    pub fn reset_override(&self, item_key: &str, field: &str) {
        let _ = self.lock().execute(
            "DELETE FROM user_override WHERE item_key=?1 AND field=?2",
            params![item_key, field],
        );
    }

    pub fn reset_overrides(&self, item_key: &str) {
        let _ = self
            .lock()
            .execute("DELETE FROM user_override WHERE item_key=?1", [item_key]);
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
        let _ = self.lock().execute(
            "INSERT OR REPLACE INTO local_cache (item_key,systemd_description,man_summary,collected_at) VALUES (?1,?2,?3,?4)",
            params![item_key, systemd_description, man_summary, now()],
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
        db.set_note("exe:test", "hello");
        db.set_override("exe:test", "summary", "custom");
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
        assert_eq!(
            db.lookup_identifier("exe_name", "test")
                .map(|entry| entry.summary),
            Some("mine".into())
        );
    }
}
