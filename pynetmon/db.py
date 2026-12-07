"""SQLite storage: settings, DNS cache, favorites, notification rules, services.

Single connection guarded by a lock; small page cache to keep memory low.
DB lives in PYNETMON_DATA_DIR or ~/.pynetmon/pynetmon.db
"""
import os
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS dns_cache (ip TEXT PRIMARY KEY, host TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,          -- host | app | service
    value TEXT NOT NULL,
    note TEXT DEFAULT '',
    created REAL DEFAULT (strftime('%s','now')),
    UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS notify_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,          -- host | app | port | blacklist_hit | new_host
    value TEXT NOT NULL,         -- '' matches all for kinds like blacklist_hit
    enabled INTEGER DEFAULT 1,
    UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS services (
    port INTEGER NOT NULL,
    proto TEXT NOT NULL,         -- tcp | udp
    name TEXT,
    descr TEXT DEFAULT '',
    category TEXT DEFAULT '',    -- service | trojan | worm
    PRIMARY KEY (port, proto, name));
CREATE INDEX IF NOT EXISTS idx_services_port ON services(port);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL DEFAULT (strftime('%s','now')),
    kind TEXT, text TEXT);
"""


def data_dir():
    d = os.environ.get("PYNETMON_DATA_DIR") or os.path.join(
        os.path.expanduser("~"), ".pynetmon")
    os.makedirs(d, exist_ok=True)
    return d


class DB:
    def __init__(self, path=None):
        path = path or os.path.join(data_dir(), "pynetmon.db")
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA cache_size=-512")  # 512 KB page cache
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.lock = threading.Lock()
        with self.lock:
            self.conn.executescript(SCHEMA)

    def execute(self, sql, args=()):
        with self.lock:
            return self.conn.execute(sql, args)

    def executemany(self, sql, rows):
        with self.lock:
            self.conn.executemany(sql, rows)
            self.conn.commit()

    def commit(self):
        with self.lock:
            self.conn.commit()

    # settings
    def get(self, key, default=None):
        row = self.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set(self, key, value):
        self.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, str(value)))
        self.commit()

    # dns cache
    def dns_get(self, ip):
        row = self.execute("SELECT host FROM dns_cache WHERE ip=?", (ip,)).fetchone()
        return row[0] if row else None

    def dns_put(self, ip, host):
        self.execute("INSERT OR REPLACE INTO dns_cache (ip,host,ts) VALUES (?,?,strftime('%s','now'))",
                     (ip, host))
        # cap at 5000 rows to bound size
        self.execute("DELETE FROM dns_cache WHERE ip IN (SELECT ip FROM dns_cache "
                     "ORDER BY ts DESC LIMIT -1 OFFSET 5000)")
        self.commit()

    # favorites
    def favorites(self):
        return self.execute("SELECT id,kind,value,note FROM favorites ORDER BY kind,value").fetchall()

    def fav_add(self, kind, value, note=""):
        self.execute("INSERT OR IGNORE INTO favorites (kind,value,note) VALUES (?,?,?)",
                     (kind, value, note))
        self.commit()

    def fav_del(self, fid):
        self.execute("DELETE FROM favorites WHERE id=?", (fid,))
        self.commit()

    def fav_set(self):
        return {(k, v) for _, k, v, _ in self.favorites()}

    # services
    def service(self, port, proto="tcp"):
        rows = self.execute(
            "SELECT name,descr,category FROM services WHERE port=? AND proto=? LIMIT 3",
            (port, proto)).fetchall()
        return rows

    def services_count(self):
        return self.execute("SELECT COUNT(*) FROM services").fetchone()[0]

    # events
    def log_event(self, kind, text, limit=2000):
        self.execute("INSERT INTO events (kind,text) VALUES (?,?)", (kind, text))
        self.execute("DELETE FROM events WHERE id IN (SELECT id FROM events "
                     "ORDER BY id DESC LIMIT -1 OFFSET ?)", (limit,))
        self.commit()

    def close(self):
        with self.lock:
            self.conn.close()
