use rusqlite::{Connection, OptionalExtension, ffi, params, params_from_iter};
use serde_json::{Value, json};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const NOW: i64 = 1_800_000_000;
const TRAFFIC_ROWS: usize = 518_400;
const CONNECTION_ROWS: usize = 30_000;
const BEHAVIOUR_ROWS_PER_DAY: usize = 2_000;
const BEHAVIOUR_DAYS: usize = 90;
const BLACKLIST_NUMERIC_ROWS: usize = 20_000;
const BLACKLIST_DOMAIN_ROWS: usize = 80_000;
const FLOW_ROWS: usize = 50_000;
const EVENT_ROWS: usize = 10_000;
const SCORECARD_ITEMS: usize = 1_000;
const SCORECARD_HISTORY_DAYS_PER_ITEM: usize = 35;
const ASSISTANT_APPS: usize = 256;
const ASSISTANT_DESTINATIONS_PER_APP: usize = 120;
const ASSISTANT_HOURS_PER_APP: usize = 168;
const USER_DEVICES: usize = 512;

const DB_SOURCE: &str = include_str!("../../../crates/snm-app/src/db.rs");
const USERDB_SOURCE: &str = include_str!("../../../crates/snm-app/src/userdb.rs");

const ASSISTANT_LOGICAL_SIZE_SQL: &str = "SELECT
    COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(scope AS BLOB))+(CASE WHEN until IS NULL THEN 0 ELSE 8 END)) FROM assistant_dismissals),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(display AS BLOB))+8) FROM assistant_app_mutes),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(cache_key AS BLOB))+LENGTH(CAST(text AS BLOB))+8) FROM assistant_cache),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(vote AS BLOB))+8) FROM assistant_feedback),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(finding_kind AS BLOB))+16) FROM assistant_coverage),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+16) FROM assistant_finding_state),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(exe_path AS BLOB))+24+
        (CASE WHEN file_size IS NULL THEN 0 ELSE 8 END)+
        (CASE WHEN file_modified_ns IS NULL THEN 0 ELSE 8 END)+
        (CASE WHEN file_observed IS NULL THEN 0 ELSE 8 END)+
        LENGTH(CAST(file_change_conn_key AS BLOB))+LENGTH(CAST(file_change_item_key AS BLOB))+
        (CASE WHEN file_change_previous_size IS NULL THEN 0 ELSE 8 END)+
        (CASE WHEN file_change_previous_modified_ns IS NULL THEN 0 ELSE 8 END)+
        (CASE WHEN file_change_detected IS NULL THEN 0 ELSE 8 END)) FROM assistant_baseline_apps),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(destination AS BLOB))+16) FROM assistant_baseline_destinations),0) +
    COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+40) FROM assistant_baseline_hourly),0)";

type BenchResult<T> = Result<T, Box<dyn Error>>;

#[derive(Clone)]
struct OpMeasurement {
    name: &'static str,
    micros: u128,
    checksum: u64,
}

#[derive(Clone, Copy, Default)]
struct MemorySample {
    rss_kib: u64,
    rss_anon_kib: u64,
    hwm_kib: u64,
    sqlite_memory_bytes: u64,
    sqlite_cache_bytes: i32,
}

#[derive(Clone, Copy, Default)]
struct CacheCounters {
    hits: i32,
    misses: i32,
    writes: i32,
    spills: i32,
}

fn main() -> BenchResult<()> {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 3 {
        eprintln!(
            "usage: pf13-sqlite-bench populate <workdir> | preanalyze <workdir> <mask> | scenario <workdir> <cache-kib> <optimize 0|1> <output-json> [nostat|analyzed-0x10002|analyzed-0x10012]"
        );
        std::process::exit(64);
    }
    match args[1].as_str() {
        "populate" if args.len() == 3 => populate(Path::new(&args[2])),
        "preanalyze" if args.len() == 4 => preanalyze(Path::new(&args[2]), &args[3]),
        "scenario" if (6..=7).contains(&args.len()) => scenario(
            Path::new(&args[2]),
            args[3].parse::<i64>()?,
            args[4] == "1",
            Path::new(&args[5]),
            args.get(6).map(String::as_str),
        ),
        _ => {
            eprintln!("invalid arguments");
            std::process::exit(64);
        }
    }
}

fn extract_schema(source: &str) -> String {
    let marker = "const SCHEMA: &str = r#\"";
    let start = source
        .find(marker)
        .map(|index| index + marker.len())
        .expect("schema raw-string start exists");
    let end = source[start..]
        .find("\"#;")
        .map(|index| start + index)
        .expect("schema raw-string end exists");
    source[start..end].to_string()
}

fn configure_app_connection(conn: &Connection, cache_kib: i64) -> rusqlite::Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "cache_size", -cache_kib)?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(())
}

fn configure_user_connection(conn: &Connection) -> rusqlite::Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(())
}

fn unix_day(ts: i64) -> i64 {
    ts.div_euclid(86_400)
}

fn unix_hour(ts: i64) -> i64 {
    ts.div_euclid(3_600)
}

fn populate(workdir: &Path) -> BenchResult<()> {
    fs::create_dir_all(workdir)?;
    let main_path = workdir.join("fixture-main.db");
    let user_path = workdir.join("fixture-user.db");
    for path in [&main_path, &user_path] {
        for suffix in ["", "-wal", "-shm"] {
            let candidate = if suffix.is_empty() {
                path.clone()
            } else {
                PathBuf::from(format!("{}{}", path.display(), suffix))
            };
            if candidate.exists() {
                fs::remove_file(candidate)?;
            }
        }
    }

    let schema = extract_schema(DB_SOURCE);
    let user_schema = extract_schema(USERDB_SOURCE);
    populate_main(&main_path, &schema)?;
    populate_user(&user_path, &user_schema)?;

    let manifest = json!({
        "schema_version": 1,
        "fixture": "PF13 synthetic populated post-Scorecard/Network-graph local database",
        "now_unix": NOW,
        "row_counts_target": {
            "traffic_samples": TRAFFIC_ROWS,
            "connection_activity": CONNECTION_ROWS,
            "behaviour_daily": BEHAVIOUR_ROWS_PER_DAY * BEHAVIOUR_DAYS,
            "blacklists": BLACKLIST_NUMERIC_ROWS + BLACKLIST_DOMAIN_ROWS,
            "flow_records": FLOW_ROWS,
            "events": EVENT_ROWS,
            "scorecard_items": SCORECARD_ITEMS,
            "scorecard_history": SCORECARD_ITEMS * SCORECARD_HISTORY_DAYS_PER_ITEM,
            "assistant_apps": ASSISTANT_APPS,
            "assistant_destinations": ASSISTANT_APPS * ASSISTANT_DESTINATIONS_PER_APP,
            "assistant_hourly": ASSISTANT_APPS * ASSISTANT_HOURS_PER_APP,
            "network_devices": USER_DEVICES,
        },
        "main_database_bytes": fs::metadata(&main_path)?.len(),
        "user_database_bytes": fs::metadata(&user_path)?.len(),
    });
    fs::write(
        workdir.join("fixture-manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    println!(
        "populated fixture: main={} bytes user={} bytes",
        fs::metadata(&main_path)?.len(),
        fs::metadata(&user_path)?.len()
    );
    Ok(())
}

fn preanalyze(workdir: &Path, mask: &str) -> BenchResult<()> {
    if mask != "0x10002" && mask != "0x10012" {
        return Err(format!("unsupported optimize mask {mask}").into());
    }
    let source = workdir.join("fixture-main.db");
    let path = workdir.join(format!("fixture-main-analyzed-{mask}.db"));
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.clone()
        } else {
            PathBuf::from(format!("{}{}", path.display(), suffix))
        };
        if candidate.exists() {
            fs::remove_file(candidate)?;
        }
    }
    fs::copy(&source, &path)?;
    let conn = Connection::open(&path)?;
    configure_app_connection(&conn, 512)?;
    let started = Instant::now();
    conn.execute_batch(&format!("PRAGMA optimize={mask}"))?;
    let first_us = started.elapsed().as_micros();
    let started = Instant::now();
    conn.execute_batch(&format!("PRAGMA optimize={mask}"))?;
    let repeat_us = started.elapsed().as_micros();
    let stat1_rows = conn.query_row("SELECT COUNT(*) FROM sqlite_stat1", [], |row| {
        row.get::<_, i64>(0)
    })?;
    let stat4_rows = conn
        .query_row("SELECT COUNT(*) FROM sqlite_stat4", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap_or(0);
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    })?;
    let cache_status = counters_json(cache_counters(&conn, true));
    drop(conn);
    let artifact = json!({
        "schema_version": 1,
        "mask": mask,
        "first_us": first_us as u64,
        "repeat_us": repeat_us as u64,
        "sqlite_stat1_rows": stat1_rows,
        "sqlite_stat4_rows": stat4_rows,
        "database_bytes": file_size_or_zero(&path),
        "source_database_bytes": file_size_or_zero(&source),
        "cache_status_after_step": cache_status,
    });
    fs::write(
        workdir.join(format!("preanalyze-{mask}.json")),
        serde_json::to_string_pretty(&artifact)?,
    )?;
    println!("preanalyzed fixture with {mask}: first={first_us} us repeat={repeat_us} us");
    Ok(())
}

fn populate_main(path: &Path, schema: &str) -> BenchResult<()> {
    let mut conn = Connection::open(path)?;
    configure_app_connection(&conn, 512)?;
    conn.execute_batch(schema)?;

    conn.execute_batch(
        "INSERT OR REPLACE INTO settings VALUES
         ('scorecard_learn','1'),
         ('scorecard_days','90'),
         ('history_index','3'),
         ('blacklist_revision','1');",
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO settings VALUES ('scorecard_last_decay_day',?1)",
        params![(unix_day(NOW) - 1).to_string()],
    )?;
    let mut positions = String::from("{");
    for index in 0..500 {
        if index > 0 {
            positions.push(',');
        }
        positions.push_str(&format!(
            "\"mac:02:00:00:{:02x}:{:02x}:{:02x}\":[{},{}]",
            (index >> 8) & 0xff,
            index & 0xff,
            index % 251,
            (index % 23) * 37,
            (index % 17) * 29
        ));
    }
    positions.push('}');
    conn.execute(
        "INSERT OR REPLACE INTO settings VALUES ('network_graph_positions',?1)",
        params![positions],
    )?;

    {
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare("INSERT INTO dns_cache (ip,host,ts) VALUES (?1,?2,?3)")?;
        for index in 0..5_000 {
            stmt.execute(params![
                format!("198.51.{}.{}", index / 250 % 250, index % 250 + 1),
                format!("reverse-{index}.example"),
                NOW - (index as i64 % 3_600)
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO services (port,proto,name,descr,category) VALUES (?1,?2,?3,?4,?5)",
        )?;
        for index in 0..10_000 {
            stmt.execute(params![
                (index % 60_000 + 1) as i64,
                if index % 2 == 0 { "tcp" } else { "udp" },
                format!("service-{index}"),
                "synthetic service description",
                if index % 7 == 0 {
                    "system"
                } else {
                    "application"
                }
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare("INSERT INTO events (ts,kind,text) VALUES (?1,?2,?3)")?;
        for index in 0..EVENT_ROWS {
            stmt.execute(params![
                NOW - 45 * 86_400 + index as i64 * 120,
                match index % 5 {
                    0 => "lifecycle",
                    1 => "security",
                    2 => "assistant",
                    3 => "network",
                    _ => "settings",
                },
                format!("Synthetic populated event {index} with enough text to represent a normal local event row")
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "INSERT INTO blacklists (kind,value,source,enabled,usage_count,last_used,created) VALUES (?1,?2,?3,1,?4,?5,?6)",
        )?;
        for index in 0..BLACKLIST_NUMERIC_ROWS {
            stmt.execute(params![
                if index % 3 == 0 { "cidr" } else { "ip" },
                if index % 3 == 0 {
                    format!("203.{}.{}.0/24", 100 + (index / 250) % 100, index % 250)
                } else {
                    format!("203.0.{}.{}", index % 250, index / 250 % 250 + 1)
                },
                "https://feeds.example/phishing.txt",
                (index % 17) as i64,
                NOW - (index as i64 % 86_400),
                NOW - 20 * 86_400
            ])?;
        }
        for index in 0..BLACKLIST_DOMAIN_ROWS {
            stmt.execute(params![
                "domain",
                format!("bad-{index}.example"),
                "https://feeds.example/phishing.txt",
                (index % 11) as i64,
                NOW - (index as i64 % 86_400),
                NOW - 20 * 86_400
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let first_ts = NOW - TRAFFIC_ROWS as i64 * 5;
        let mut stmt = tx.prepare("INSERT INTO traffic_samples (ts,rx,tx) VALUES (?1,?2,?3)")?;
        for index in 0..TRAFFIC_ROWS {
            let rx = ((index * 37) % 8_000) as f64 + (index % 11) as f64 / 10.0;
            let txv = ((index * 19) % 4_000) as f64 + (index % 7) as f64 / 10.0;
            stmt.execute(params![first_ts + index as i64 * 5, rx, txv])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let first_hour = unix_hour(NOW - 30 * 86_400) * 3_600;
        let mut stmt = tx.prepare(
            "INSERT INTO traffic_hourly (hour,rx_bytes,tx_bytes,samples,peak_rx,peak_tx) VALUES (?1,?2,?3,?4,?5,?6)",
        )?;
        for index in 0..720 {
            stmt.execute(params![
                first_hour + index as i64 * 3_600,
                (index * 10_000) as f64,
                (index * 5_000) as f64,
                720_i64,
                8_000.0,
                4_000.0
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "INSERT INTO connection_activity (key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
        )?;
        for index in 0..CONNECTION_ROWS {
            let last_seen = NOW - (index as i64 % 35) * 86_400 - (index as i64 % 3_000);
            let app = format!("app-{:03}", index % 160);
            stmt.execute(params![
                format!("conn-{index}"),
                last_seen - 3600,
                last_seen,
                app,
                format!("/usr/bin/app-{:03}", index % 160),
                1_000 + index as i64 % 50_000,
                if index % 5 == 0 { "udp" } else { "tcp" },
                "192.168.1.20",
                30_000 + index as i64 % 20_000,
                format!("192.0.{}.{}", index % 250, index / 250 % 250 + 1),
                if index % 5 == 0 { 53 } else { 443 },
                format!("destination-{:04}.example", index % 4_000),
                "ESTABLISHED",
                0_i64,
                if index % 5 == 0 { "dns" } else { "https" },
                if index % 5 == 0 { "network" } else { "web" }
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut stmt =
            tx.prepare("INSERT INTO flows (ts,app,host,rx,tx) VALUES (?1,?2,?3,?4,?5)")?;
        for index in 0..5_000 {
            stmt.execute(params![
                NOW - index as i64 * 60,
                format!("app-{:03}", index % 160),
                format!("destination-{:04}.example", index % 4_000),
                index as i64 * 100,
                index as i64 * 40
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut daily = tx.prepare(
            "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,country,asn_org,conn_count,first_ts,last_ts,rx_bytes,tx_bytes) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        )?;
        for day_index in 0..BEHAVIOUR_DAYS {
            let day = unix_day(NOW) - 91 + day_index as i64;
            for app_index in 0..40_usize {
                for host_index in 0..50_usize {
                    let row_index =
                        day_index * BEHAVIOUR_ROWS_PER_DAY + app_index * 50 + host_index;
                    daily.execute(params![
                        day,
                        format!("app-{app_index:03}"),
                        format!("host-{:04}.example", app_index * 50 + host_index),
                        [443_i64, 80, 853, 123][app_index % 4],
                        if app_index % 4 == 3 { "udp" } else { "tcp" },
                        ["DE", "NL", "US", "FI"][row_index % 4],
                        format!("AS64{:03} Example Net", row_index % 500),
                        row_index as i64 % 9 + 1,
                        NOW - (90 - day_index) as i64 * 86_400,
                        NOW - (89 - day_index) as i64 * 86_400,
                        row_index as i64 % 100_000,
                        row_index as i64 % 70_000
                    ])?;
                }
            }
        }
        drop(daily);

        let mut hours =
            tx.prepare("INSERT INTO behaviour_app_hour (app_key,hour,count) VALUES (?1,?2,?3)")?;
        for app_index in 0..160_usize {
            for hour in 0..24_i64 {
                hours.execute(params![
                    format!("app-{app_index:03}"),
                    hour,
                    ((app_index * 13 + hour as usize) % 120) as f64 + 1.0
                ])?;
            }
        }
        drop(hours);

        let mut starts =
            tx.prepare("INSERT INTO behaviour_starts (app_key,host_key,starts) VALUES (?1,?2,?3)")?;
        for app_index in 0..160_usize {
            for pair_index in 0..50_usize {
                let values = (0..8)
                    .map(|start| (NOW - (pair_index + start) as i64 * 3_700).to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                starts.execute(params![
                    format!("app-{app_index:03}"),
                    format!("host-{:04}.example", app_index * 50 + pair_index),
                    values
                ])?;
            }
        }
        drop(starts);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut feedback = tx.prepare(
            "INSERT INTO score_feedback (item_key,app_key,host_key,label,features,ts) VALUES (?1,?2,?3,?4,?5,?6)",
        )?;
        for index in 0..SCORECARD_ITEMS {
            feedback.execute(params![
                format!("item-{index:04}"),
                format!("app-{:03}", index % 160),
                format!("host-{:04}.example", index % 2_000),
                index as i64 % 2,
                "[0.5,0.25,0.0,1.0,0.75,0.1,0.2,0.3]",
                NOW - (index as i64 % 20) * 86_400
            ])?;
        }
        drop(feedback);

        let mut marks = tx.prepare(
            "INSERT INTO scorecard_marks (scope,key,decision,expires_at,created_at) VALUES (?1,?2,?3,?4,?5)",
        )?;
        for index in 0..2_000 {
            let expired = index % 10 == 0;
            let app_scope = index < 160;
            marks.execute(params![
                if app_scope { "app" } else { "destination" },
                if app_scope {
                    format!("app-{index:03}")
                } else {
                    format!("host-{:04}.example", index - 160)
                },
                index as i64 % 2,
                if expired {
                    Some(NOW - 60)
                } else {
                    Some(NOW + 30 * 86_400)
                },
                NOW - 10 * 86_400
            ])?;
        }
        drop(marks);

        let mut history = tx.prepare(
            "INSERT INTO scorecard_history (item_key,day,score,band) VALUES (?1,?2,?3,?4)",
        )?;
        for item in 0..SCORECARD_ITEMS {
            for age in 0..SCORECARD_HISTORY_DAYS_PER_ITEM {
                history.execute(params![
                    format!("item-{item:04}"),
                    unix_day(NOW) - age as i64,
                    ((item * 7 + age * 3) % 100) as i64,
                    ((item + age) % 3) as i64
                ])?;
            }
        }
        drop(history);
        tx.commit()?;
    }

    {
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "INSERT INTO flow_records (ts,exporter,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        )?;
        for index in 0..FLOW_ROWS {
            stmt.execute(params![
                NOW - (index as i64 % 30) * 86_400 - index as i64 % 3_000,
                "192.168.1.1",
                format!("192.168.1.{}", index % 250 + 1),
                10_000 + index as i64 % 50_000,
                format!("198.51.{}.{}", index / 250 % 250, index % 250 + 1),
                if index % 2 == 0 { 443 } else { 53 },
                if index % 2 == 0 { "tcp" } else { "udp" },
                index as i64 * 137 % 900_000,
                index as i64 % 900
            ])?;
        }
        drop(stmt);
        tx.commit()?;
    }

    populate_assistant_rows(&mut conn)?;

    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    })?;
    drop(conn);
    Ok(())
}

fn populate_assistant_rows(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    let mut apps = tx.prepare(
        "INSERT INTO assistant_baseline_apps (app_key,first_seen,last_seen,total_connections,exe_path,file_size,file_modified_ns,file_observed) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
    )?;
    for index in 0..ASSISTANT_APPS {
        apps.execute(params![
            format!("app-{index:03}"),
            NOW - 45 * 86_400,
            NOW - index as i64 * 60,
            500 + index as i64,
            format!("/usr/bin/app-{index:03}"),
            100_000 + index as i64,
            NOW * 1_000_000_000,
            NOW - 3_600
        ])?;
    }
    drop(apps);

    let mut destinations = tx.prepare(
        "INSERT INTO assistant_baseline_destinations (app_key,destination,count,last_seen) VALUES (?1,?2,?3,?4)",
    )?;
    for app in 0..ASSISTANT_APPS {
        for destination in 0..ASSISTANT_DESTINATIONS_PER_APP {
            destinations.execute(params![
                format!("app-{app:03}"),
                format!(
                    "host-{:04}.example",
                    (app * ASSISTANT_DESTINATIONS_PER_APP + destination) % 2_000
                ),
                destination as i64 % 20 + 1,
                NOW - (destination as i64 % 30) * 86_400
            ])?;
        }
    }
    drop(destinations);

    let mut hours = tx.prepare(
        "INSERT INTO assistant_baseline_hourly (app_key,hour,rx_bytes,tx_bytes,conn_count) VALUES (?1,?2,?3,?4,?5)",
    )?;
    let current_hour = unix_hour(NOW);
    for app in 0..ASSISTANT_APPS {
        for offset in 0..ASSISTANT_HOURS_PER_APP {
            hours.execute(params![
                format!("app-{app:03}"),
                current_hour - offset as i64,
                (app * 31 + offset) as i64 % 50_000,
                (app * 17 + offset) as i64 % 20_000,
                (app + offset) as i64 % 8
            ])?;
        }
    }
    drop(hours);

    let mut dismissals =
        tx.prepare("INSERT INTO assistant_dismissals (finding_key,scope,until) VALUES (?1,?2,?3)")?;
    for index in 0..1_000 {
        dismissals.execute(params![
            format!("PB-X{:03}|subject-{index}", index % 160),
            if index % 3 == 0 {
                "once"
            } else {
                "thirty_days"
            },
            if index % 10 == 0 {
                Some(NOW - 30)
            } else {
                Some(NOW + 20 * 86_400)
            }
        ])?;
    }
    drop(dismissals);

    let mut mutes =
        tx.prepare("INSERT INTO assistant_app_mutes (app_key,display,created) VALUES (?1,?2,?3)")?;
    for index in 0..200 {
        mutes.execute(params![
            format!("muted-{index:03}"),
            format!("Muted application {index}"),
            NOW - index as i64 * 3_600
        ])?;
    }
    drop(mutes);

    let mut cache =
        tx.prepare("INSERT INTO assistant_cache (cache_key,text,created) VALUES (?1,?2,?3)")?;
    for index in 0..200 {
        cache.execute(params![
            format!("legacy-{index}"),
            format!("Obsolete generated text row {index} {}", "x".repeat(256)),
            NOW - 500 * 86_400
        ])?;
    }
    drop(cache);

    let mut feedback =
        tx.prepare("INSERT INTO assistant_feedback (finding_key,vote,created) VALUES (?1,?2,?3)")?;
    for index in 0..1_000 {
        feedback.execute(params![
            format!("PB-X{:03}|subject-{index}", index % 160),
            if index % 2 == 0 { "up" } else { "down" },
            NOW - (index as i64 % 365) * 86_400
        ])?;
    }
    drop(feedback);

    let mut coverage = tx.prepare(
        "INSERT INTO assistant_coverage (finding_kind,count,last_seen) VALUES (?1,?2,?3)",
    )?;
    for index in 0..160 {
        coverage.execute(params![
            format!("PB-X{index:03}"),
            index as i64 + 1,
            NOW - index as i64 * 60
        ])?;
    }
    drop(coverage);

    let mut states = tx.prepare("INSERT INTO assistant_finding_state (finding_key,first_seen_ms,last_seen_ms) VALUES (?1,?2,?3)")?;
    for index in 0..1_200 {
        states.execute(params![
            format!("PB-X{:03}|state-{index}", index % 160),
            (NOW - 30 * 86_400) * 1_000,
            (NOW - index as i64 * 60) * 1_000
        ])?;
    }
    drop(states);
    tx.commit()
}

fn populate_user(path: &Path, schema: &str) -> BenchResult<()> {
    let mut conn = Connection::open(path)?;
    configure_user_connection(&conn)?;
    conn.execute_batch(schema)?;
    let tx = conn.transaction()?;
    let mut devices = tx.prepare(
        "INSERT INTO network_device (id,ipv4_addresses,ipv6_addresses,mac,vendor,hostname,mdns_name,mdns_model,mdns_services,open_ports,ssdp_server,ssdp_type,interface_name,kind,confidence,kind_reason,first_seen,last_seen,online,presence_since,user_label,user_kind,gateway,cluster_key,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
    )?;
    for index in 0..USER_DEVICES {
        let mac = format!(
            "02:00:00:{:02x}:{:02x}:{:02x}",
            (index >> 8) & 0xff,
            index & 0xff,
            index % 251
        );
        devices.execute(params![
            format!("mac:{mac}"),
            format!("[\"192.168.1.{}\"]", index % 250 + 2),
            "[]",
            mac,
            format!("Vendor {:02}", index % 32),
            format!("device-{index:03}"),
            format!("device-{index:03}.local"),
            if index % 5 == 0 {
                "Synthetic model"
            } else {
                ""
            },
            "[\"_http._tcp.local.\"]",
            if index % 4 == 0 { "[80,443]" } else { "[]" },
            "",
            "",
            "eth0",
            ["computer", "phone", "router", "printer", "unknown"][index % 5],
            40 + index as i64 % 60,
            "synthetic deterministic evidence",
            NOW - 60 * 86_400,
            NOW - (index as i64 % 24) * 3_600,
            if index % 9 == 0 { 0 } else { 1 },
            NOW - 2 * 86_400,
            if index % 11 == 0 {
                format!("User device {index}")
            } else {
                String::new()
            },
            if index % 13 == 0 { "computer" } else { "" },
            if index == 0 { 1 } else { 0 },
            format!("cluster-{:02}", index % 8),
            NOW - index as i64 * 10
        ])?;
    }
    drop(devices);

    let mut notes =
        tx.prepare("INSERT INTO user_note (item_key,note,updated_at) VALUES (?1,?2,?3)")?;
    for index in 0..256 {
        notes.execute(params![
            format!("proc:{index}"),
            format!("Local user note {index}"),
            NOW - index as i64 * 60
        ])?;
    }
    drop(notes);
    tx.commit()?;
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    })?;
    drop(conn);
    Ok(())
}

fn measure_op(
    name: &'static str,
    mut operation: impl FnMut() -> rusqlite::Result<u64>,
) -> rusqlite::Result<OpMeasurement> {
    let started = Instant::now();
    let checksum = operation()?;
    Ok(OpMeasurement {
        name,
        micros: started.elapsed().as_micros(),
        checksum,
    })
}

fn checksum_strings(values: impl IntoIterator<Item = String>, checksum: &mut u64) {
    for value in values {
        *checksum = checksum
            .wrapping_mul(1_099_511_628_211)
            .wrapping_add(value.len() as u64);
        for byte in value.as_bytes().iter().step_by(17) {
            *checksum = checksum.wrapping_add(u64::from(*byte));
        }
    }
}

fn query_plan(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut details = Vec::new();
    while let Some(row) = rows.next()? {
        details.push(row.get::<_, String>(3)?);
    }
    Ok(details)
}

fn measured_query_plans(conn: &Connection) -> rusqlite::Result<Value> {
    let traffic_cutoff = NOW - 24 * 3_600;
    let connection_cutoff = NOW - 30 * 86_400;
    let queries = [
        (
            "traffic_24h_read",
            format!(
                "EXPLAIN QUERY PLAN SELECT ts,rx,tx FROM traffic_samples WHERE ts >= {traffic_cutoff} ORDER BY ts"
            ),
        ),
        (
            "connection_activity_read",
            format!(
                "EXPLAIN QUERY PLAN SELECT key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category FROM connection_activity WHERE last_seen >= {connection_cutoff}"
            ),
        ),
        (
            "threat_numeric_read",
            "EXPLAIN QUERY PLAN SELECT kind,value FROM blacklists WHERE enabled!=0 AND kind IN ('ip','cidr','ipport') ORDER BY id LIMIT 100001".to_string(),
        ),
        (
            "threat_domain_read",
            "EXPLAIN QUERY PLAN SELECT value FROM blacklists WHERE enabled!=0 AND kind='domain' ORDER BY id LIMIT 500001".to_string(),
        ),
        (
            "maintenance_count",
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM behaviour_daily".to_string(),
        ),
    ];
    let mut plans = serde_json::Map::new();
    for (name, sql) in queries {
        plans.insert(name.to_string(), json!(query_plan(conn, &sql)?));
    }
    Ok(Value::Object(plans))
}

fn read_suite(conn: &Connection, user_conn: &Connection) -> rusqlite::Result<Vec<OpMeasurement>> {
    let mut measurements = Vec::new();
    let before_day = unix_day(NOW);

    measurements.push(measure_op("scorecard_baseline_scan", || {
        let mut checksum = 0_u64;
        {
            let mut stmt = conn.prepare(
                "SELECT app_key,day,host_key,remote_port,country,asn_org,conn_count,tx_bytes FROM behaviour_daily WHERE (?1 IS NULL OR day < ?1)",
            )?;
            let mut rows = stmt.query(params![before_day])?;
            while let Some(row) = rows.next()? {
                checksum_strings(
                    [
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ],
                    &mut checksum,
                );
                checksum = checksum
                    .wrapping_add(row.get::<_, i64>(1)? as u64)
                    .wrapping_add(row.get::<_, i64>(3)? as u64)
                    .wrapping_add(row.get::<_, i64>(6)? as u64)
                    .wrapping_add(row.get::<_, Option<i64>>(7)?.unwrap_or(0) as u64);
            }
        }
        {
            let mut stmt = conn.prepare("SELECT app_key,hour,count FROM behaviour_app_hour")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?], &mut checksum);
                checksum = checksum
                    .wrapping_add(row.get::<_, i64>(1)? as u64)
                    .wrapping_add(row.get::<_, f64>(2)?.to_bits());
            }
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("scorecard_history_batches", || {
        let mut checksum = 0_u64;
        for chunk in (0..SCORECARD_ITEMS).collect::<Vec<_>>().chunks(200) {
            let keys = chunk
                .iter()
                .map(|index| format!("item-{index:04}"))
                .collect::<Vec<_>>();
            let placeholders = vec!["?"; keys.len()].join(",");
            let sql = format!(
                "SELECT item_key,day,score,band FROM (
                   SELECT item_key,day,score,band,
                          ROW_NUMBER() OVER (PARTITION BY item_key ORDER BY day DESC) AS recent_rank
                   FROM scorecard_history WHERE item_key IN ({placeholders})
                 ) WHERE recent_rank <= 30
                 ORDER BY item_key,day ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(keys.iter()))?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?], &mut checksum);
                checksum = checksum
                    .wrapping_add(row.get::<_, i64>(1)? as u64)
                    .wrapping_add(row.get::<_, i64>(2)? as u64)
                    .wrapping_add(row.get::<_, i64>(3)? as u64);
            }
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("scorecard_start_point_reads", || {
        let mut checksum = 0_u64;
        let mut stmt =
            conn.prepare("SELECT starts FROM behaviour_starts WHERE app_key=?1 AND host_key=?2")?;
        for index in 0..1_000_usize {
            let app = format!("app-{:03}", index % 160);
            let app_index = index % 160;
            let host = format!("host-{:04}.example", app_index * 50 + (index / 160) % 50);
            let encoded = stmt
                .query_row(params![app, host], |row| row.get::<_, String>(0))
                .optional()?;
            if let Some(encoded) = encoded {
                checksum_strings([encoded], &mut checksum);
            }
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("scorecard_feedback_marks_scan", || {
        let mut checksum = 0_u64;
        {
            let mut stmt = conn.prepare("SELECT item_key,label,features FROM score_feedback ORDER BY item_key")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?, row.get::<_, String>(2)?], &mut checksum);
                checksum = checksum.wrapping_add(row.get::<_, i64>(1)? as u64);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT scope,key,decision,expires_at,created_at FROM scorecard_marks ORDER BY scope,key",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?, row.get::<_, String>(1)?], &mut checksum);
                checksum = checksum
                    .wrapping_add(row.get::<_, i64>(2)? as u64)
                    .wrapping_add(row.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64)
                    .wrapping_add(row.get::<_, i64>(4)? as u64);
            }
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("traffic_24h_read", || {
        let mut checksum = 0_u64;
        let mut stmt =
            conn.prepare("SELECT ts,rx,tx FROM traffic_samples WHERE ts >= ?1 ORDER BY ts")?;
        let mut rows = stmt.query(params![NOW - 24 * 3_600])?;
        while let Some(row) = rows.next()? {
            checksum = checksum
                .wrapping_add(row.get::<_, i64>(0)? as u64)
                .wrapping_add(row.get::<_, f64>(1)?.to_bits())
                .wrapping_add(row.get::<_, f64>(2)?.to_bits());
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("traffic_30d_read", || {
        let mut checksum = 0_u64;
        let mut stmt =
            conn.prepare("SELECT ts,rx,tx FROM traffic_samples WHERE ts >= ?1 ORDER BY ts")?;
        let mut rows = stmt.query(params![NOW - 30 * 86_400])?;
        while let Some(row) = rows.next()? {
            checksum = checksum
                .wrapping_add(row.get::<_, i64>(0)? as u64)
                .wrapping_add(row.get::<_, f64>(1)?.to_bits())
                .wrapping_add(row.get::<_, f64>(2)?.to_bits());
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("connection_activity_read", || {
        let mut checksum = 0_u64;
        let mut stmt = conn.prepare("SELECT key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category FROM connection_activity WHERE last_seen >= ?1")?;
        let mut rows = stmt.query(params![NOW - 30 * 86_400])?;
        while let Some(row) = rows.next()? {
            checksum_strings(
                [
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, String>(15)?,
                ],
                &mut checksum,
            );
            checksum = checksum
                .wrapping_add(row.get::<_, i64>(1)? as u64)
                .wrapping_add(row.get::<_, i64>(2)? as u64)
                .wrapping_add(row.get::<_, i64>(5)? as u64)
                .wrapping_add(row.get::<_, i64>(8)? as u64)
                .wrapping_add(row.get::<_, i64>(10)? as u64)
                .wrapping_add(row.get::<_, i64>(13)? as u64);
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("assistant_batch_reads", || {
        let mut checksum = 0_u64;
        for app_chunk in (0..ASSISTANT_APPS).collect::<Vec<_>>().chunks(200) {
            let keys = app_chunk
                .iter()
                .map(|index| format!("app-{index:03}"))
                .collect::<Vec<_>>();
            let placeholders = vec!["?"; keys.len()].join(",");
            let sql = format!(
                "SELECT app_key,first_seen,last_seen,total_connections,exe_path,file_size,file_modified_ns,file_observed,file_change_conn_key,file_change_item_key,file_change_previous_size,file_change_previous_modified_ns,file_change_detected FROM assistant_baseline_apps WHERE app_key IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(keys.iter()))?;
            while let Some(row) = rows.next()? {
                checksum_strings(
                    [
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                    ],
                    &mut checksum,
                );
                for column in [1, 2, 3, 7] {
                    checksum = checksum.wrapping_add(row.get::<_, Option<i64>>(column)?.unwrap_or(0) as u64);
                }
            }
        }
        for app_chunk in (0..ASSISTANT_APPS).collect::<Vec<_>>().chunks(200) {
            let keys = app_chunk
                .iter()
                .map(|index| format!("app-{index:03}"))
                .collect::<Vec<_>>();
            let placeholders = vec!["?"; keys.len()].join(",");
            let oldest_hour = unix_hour(NOW) - (14 * 24 - 1);
            let sql = format!(
                "SELECT app_key,hour,rx_bytes,tx_bytes,conn_count FROM assistant_baseline_hourly WHERE hour >= {oldest_hour} AND app_key IN ({placeholders}) ORDER BY app_key,hour"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(keys.iter()))?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?], &mut checksum);
                for column in 1..5 {
                    checksum = checksum.wrapping_add(row.get::<_, i64>(column)? as u64);
                }
            }
        }
        let mut destinations = conn.prepare(
            "SELECT app_key,destination,count,last_seen FROM assistant_baseline_destinations WHERE app_key=?1 ORDER BY destination",
        )?;
        for index in 0..32_usize {
            let mut rows = destinations.query(params![format!("app-{index:03}")])?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?, row.get::<_, String>(1)?], &mut checksum);
                checksum = checksum
                    .wrapping_add(row.get::<_, i64>(2)? as u64)
                    .wrapping_add(row.get::<_, i64>(3)? as u64);
            }
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("assistant_logical_size_scan", || {
        let size = conn.query_row(ASSISTANT_LOGICAL_SIZE_SQL, [], |row| row.get::<_, i64>(0))?;
        Ok(size as u64)
    })?);

    measurements.push(measure_op("threat_firewall_snapshot", || {
        let mut checksum = 0_u64;
        {
            let mut stmt = conn.prepare(
                "SELECT kind,value FROM blacklists WHERE enabled!=0 AND kind IN ('ip','cidr','ipport') ORDER BY id LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![100_001_i64])?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?, row.get::<_, String>(1)?], &mut checksum);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT value FROM blacklists WHERE enabled!=0 AND kind='domain' ORDER BY id LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![500_001_i64])?;
            while let Some(row) = rows.next()? {
                checksum_strings([row.get::<_, String>(0)?], &mut checksum);
            }
        }
        Ok(checksum)
    })?);

    measurements.push(measure_op("graph_positions_setting_read", || {
        let value = conn
            .query_row(
                "SELECT value FROM settings WHERE key='network_graph_positions'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .unwrap_or_default();
        let mut checksum = 0;
        checksum_strings([value], &mut checksum);
        Ok(checksum)
    })?);

    measurements.push(measure_op("network_inventory_read", || {
        let mut checksum = 0_u64;
        let mut stmt = user_conn.prepare(
            "SELECT id,ipv4_addresses,ipv6_addresses,mac,vendor,hostname,mdns_name,mdns_model,mdns_services,open_ports,ssdp_server,ssdp_type,interface_name,kind,confidence,kind_reason,first_seen,last_seen,online,presence_since,user_label,user_kind,gateway,cluster_key,updated_at FROM network_device ORDER BY last_seen DESC, id LIMIT 1024",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for column in [0_usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 20, 21, 23] {
                checksum_strings([row.get::<_, String>(column)?], &mut checksum);
            }
            for column in [14_usize, 16, 17, 18, 19, 22, 24] {
                checksum = checksum.wrapping_add(row.get::<_, i64>(column)? as u64);
            }
        }
        Ok(checksum)
    })?);

    Ok(measurements)
}

fn db_status(conn: &Connection, operation: i32, reset: bool) -> i32 {
    let mut current = 0_i32;
    let mut highwater = 0_i32;
    let rc = unsafe {
        ffi::sqlite3_db_status(
            conn.handle(),
            operation,
            &mut current,
            &mut highwater,
            i32::from(reset),
        )
    };
    if rc == ffi::SQLITE_OK { current } else { -1 }
}

fn sqlite_memory_used() -> u64 {
    unsafe { ffi::sqlite3_memory_used().max(0) as u64 }
}

fn proc_status_kib(field: &str) -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix(field)
                .and_then(|rest| rest.trim_start().strip_suffix(" kB"))
                .and_then(|value| value.trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn memory_sample(conn: &Connection) -> MemorySample {
    MemorySample {
        rss_kib: proc_status_kib("VmRSS:"),
        rss_anon_kib: proc_status_kib("RssAnon:"),
        hwm_kib: proc_status_kib("VmHWM:"),
        sqlite_memory_bytes: sqlite_memory_used(),
        sqlite_cache_bytes: db_status(conn, ffi::SQLITE_DBSTATUS_CACHE_USED, false),
    }
}

fn memory_json(sample: MemorySample) -> Value {
    json!({
        "rss_kib": sample.rss_kib,
        "rss_anon_kib": sample.rss_anon_kib,
        "hwm_kib": sample.hwm_kib,
        "sqlite_memory_bytes": sample.sqlite_memory_bytes,
        "sqlite_cache_bytes": sample.sqlite_cache_bytes,
    })
}

fn cache_counters(conn: &Connection, reset: bool) -> CacheCounters {
    CacheCounters {
        hits: db_status(conn, ffi::SQLITE_DBSTATUS_CACHE_HIT, reset),
        misses: db_status(conn, ffi::SQLITE_DBSTATUS_CACHE_MISS, reset),
        writes: db_status(conn, ffi::SQLITE_DBSTATUS_CACHE_WRITE, reset),
        spills: db_status(conn, ffi::SQLITE_DBSTATUS_CACHE_SPILL, reset),
    }
}

fn counters_json(counters: CacheCounters) -> Value {
    json!({
        "hits": counters.hits,
        "misses": counters.misses,
        "writes": counters.writes,
        "spills": counters.spills,
    })
}

fn ops_json(ops: &[OpMeasurement]) -> Value {
    Value::Array(
        ops.iter()
            .map(|op| {
                json!({
                    "name": op.name,
                    "micros": op.micros as u64,
                    "checksum": op.checksum,
                })
            })
            .collect(),
    )
}

fn round_ops(
    conn: &Connection,
    user_conn: &Connection,
    rounds: usize,
) -> rusqlite::Result<Vec<Vec<OpMeasurement>>> {
    let mut output = Vec::new();
    for _ in 0..rounds {
        output.push(read_suite(conn, user_conn)?);
    }
    Ok(output)
}

fn rounds_json(rounds: &[Vec<OpMeasurement>]) -> Value {
    Value::Array(rounds.iter().map(|round| ops_json(round)).collect())
}

fn checksum_summary(rounds: &[Vec<OpMeasurement>]) -> u64 {
    rounds.iter().flatten().fold(0_u64, |sum, op| {
        sum.wrapping_add(op.checksum.rotate_left((op.name.len() % 31) as u32))
    })
}

fn assistant_logical_size(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(ASSISTANT_LOGICAL_SIZE_SQL, [], |row| row.get(0))
}

fn prune_start_rows(tx: &rusqlite::Transaction<'_>, cutoff_ts: i64) -> rusqlite::Result<()> {
    let mut last_rowid = 0_i64;
    loop {
        let batch = {
            let mut stmt = tx.prepare(
                "SELECT rowid,app_key,host_key,starts FROM behaviour_starts WHERE rowid>?1 ORDER BY rowid LIMIT ?2",
            )?;
            stmt.query_map(params![last_rowid, 1024_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if batch.is_empty() {
            break;
        }
        last_rowid = batch.last().map(|row| row.0).unwrap_or(last_rowid);
        for (_, app_key, host_key, encoded) in batch {
            let mut starts = encoded
                .split(',')
                .filter_map(|part| part.parse::<i64>().ok())
                .collect::<Vec<_>>();
            starts.retain(|start| *start >= cutoff_ts);
            if starts.len() > 16 {
                let excess = starts.len() - 16;
                starts.drain(..excess);
            }
            let encoded_new = starts
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            if starts.is_empty() {
                tx.execute(
                    "DELETE FROM behaviour_starts WHERE app_key=?1 AND host_key=?2",
                    params![app_key, host_key],
                )?;
            } else if encoded_new != encoded {
                tx.execute(
                    "UPDATE behaviour_starts SET starts=?3 WHERE app_key=?1 AND host_key=?2",
                    params![app_key, host_key, encoded_new],
                )?;
            }
        }
    }
    Ok(())
}

fn scorecard_maintenance(conn: &mut Connection, now: i64) -> rusqlite::Result<()> {
    let today = unix_day(now);
    let cutoff_day = today.saturating_sub(29);
    conn.execute(
        "DELETE FROM scorecard_history WHERE day < ?1",
        params![cutoff_day],
    )?;
    conn.execute(
        "DELETE FROM scorecard_marks WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        params![now],
    )?;
    let learned_count = conn.query_row(
        "SELECT (SELECT COUNT(*) FROM behaviour_daily)+(SELECT COUNT(*) FROM behaviour_app_hour)+(SELECT COUNT(*) FROM behaviour_starts)",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    if learned_count == 0 {
        return Ok(());
    }

    let tx = conn.transaction()?;
    let retention_cutoff_day = today.saturating_sub(89);
    tx.execute(
        "DELETE FROM behaviour_daily WHERE day < ?1",
        params![retention_cutoff_day],
    )?;
    prune_start_rows(&tx, retention_cutoff_day.saturating_mul(86_400))?;
    let count = tx.query_row("SELECT COUNT(*) FROM behaviour_daily", [], |row| {
        row.get::<_, i64>(0)
    })?;
    let excess = count.saturating_sub(300_000);
    if excess > 0 {
        tx.execute(
            "DELETE FROM behaviour_daily WHERE rowid IN (SELECT rowid FROM behaviour_daily ORDER BY day ASC, first_ts ASC LIMIT ?1)",
            params![excess],
        )?;
    }
    let last_decay = tx
        .query_row(
            "SELECT value FROM settings WHERE key='scorecard_last_decay_day'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if last_decay.and_then(|value| value.parse::<i64>().ok()) != Some(today) {
        tx.execute(
            "UPDATE behaviour_app_hour SET count=count*?1",
            params![0.98],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('scorecard_last_decay_day',?1)",
            params![today.to_string()],
        )?;
    }
    tx.commit()
}

fn assistant_maintenance(conn: &mut Connection, now: i64) -> rusqlite::Result<i64> {
    let tx = conn.transaction()?;
    tx.execute(
        "DELETE FROM assistant_dismissals WHERE until IS NOT NULL AND until <= ?1",
        params![now],
    )?;
    tx.execute(
        "DELETE FROM assistant_cache WHERE created < ?1",
        params![now.saturating_sub(90 * 86_400)],
    )?;
    tx.execute(
        "DELETE FROM assistant_feedback WHERE created < ?1",
        params![now.saturating_sub(365 * 86_400)],
    )?;
    tx.execute(
        "DELETE FROM assistant_baseline_destinations WHERE last_seen < ?1",
        params![now.saturating_sub(30 * 86_400)],
    )?;
    tx.execute(
        "DELETE FROM assistant_baseline_hourly WHERE hour < ?1",
        params![unix_hour(now).saturating_sub(14 * 24 - 1)],
    )?;
    let before_limit = assistant_logical_size(&tx)?;
    let after_limit = assistant_logical_size(&tx)?;
    tx.commit()?;
    Ok(before_limit.max(after_limit))
}

fn table_count(conn: &Connection, table: &str) -> rusqlite::Result<i64> {
    let sql = match table {
        "behaviour_daily" => "SELECT COUNT(*) FROM behaviour_daily",
        "behaviour_app_hour" => "SELECT COUNT(*) FROM behaviour_app_hour",
        "behaviour_starts" => "SELECT COUNT(*) FROM behaviour_starts",
        "scorecard_history" => "SELECT COUNT(*) FROM scorecard_history",
        "scorecard_marks" => "SELECT COUNT(*) FROM scorecard_marks",
        "score_feedback" => "SELECT COUNT(*) FROM score_feedback",
        "traffic_hourly" => "SELECT COUNT(*) FROM traffic_hourly",
        "assistant_baseline_apps" => "SELECT COUNT(*) FROM assistant_baseline_apps",
        "assistant_baseline_destinations" => "SELECT COUNT(*) FROM assistant_baseline_destinations",
        "assistant_baseline_hourly" => "SELECT COUNT(*) FROM assistant_baseline_hourly",
        "assistant_dismissals" => "SELECT COUNT(*) FROM assistant_dismissals",
        "assistant_cache" => "SELECT COUNT(*) FROM assistant_cache",
        "assistant_feedback" => "SELECT COUNT(*) FROM assistant_feedback",
        "assistant_coverage" => "SELECT COUNT(*) FROM assistant_coverage",
        "assistant_finding_state" => "SELECT COUNT(*) FROM assistant_finding_state",
        "traffic_samples" => "SELECT COUNT(*) FROM traffic_samples",
        "connection_activity" => "SELECT COUNT(*) FROM connection_activity",
        _ => unreachable!("unsupported count table"),
    };
    conn.query_row(sql, [], |row| row.get(0))
}

fn timed_us<T>(operation: impl FnOnce() -> rusqlite::Result<T>) -> rusqlite::Result<(u128, T)> {
    let started = Instant::now();
    let value = operation()?;
    Ok((started.elapsed().as_micros(), value))
}

fn analyze_tables(conn: &Connection, tables: &[&str]) -> rusqlite::Result<()> {
    let statistics_exist = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_stat1'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !statistics_exist {
        return Ok(());
    }
    for table in tables {
        conn.execute_batch(&format!("ANALYZE \"{table}\""))?;
    }
    Ok(())
}

fn statistics_rows_for_tables(
    conn: &Connection,
    statistics_table: &str,
    tables: &[&str],
) -> rusqlite::Result<i64> {
    let exists = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            params![statistics_table],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !exists {
        return Ok(0);
    }
    let placeholders = vec!["?"; tables.len()].join(",");
    conn.query_row(
        &format!("SELECT COUNT(*) FROM {statistics_table} WHERE tbl IN ({placeholders})"),
        params_from_iter(tables.iter()),
        |row| row.get(0),
    )
}

fn clear_reset_evidence(conn: &mut Connection) -> rusqlite::Result<Value> {
    let (scorecard_clear_us, ()) = timed_us(|| {
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM behaviour_daily", [])?;
        tx.execute("DELETE FROM behaviour_app_hour", [])?;
        tx.execute("DELETE FROM behaviour_starts", [])?;
        tx.execute("DELETE FROM scorecard_history", [])?;
        tx.execute("DELETE FROM scorecard_marks", [])?;
        tx.execute("DELETE FROM score_feedback", [])?;
        analyze_tables(
            &tx,
            &[
                "behaviour_daily",
                "behaviour_app_hour",
                "behaviour_starts",
                "scorecard_history",
                "scorecard_marks",
                "score_feedback",
            ],
        )?;
        tx.commit()
    })?;
    let (assistant_clear_us, ()) = timed_us(|| {
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM assistant_dismissals", [])?;
        tx.execute("DELETE FROM assistant_cache", [])?;
        tx.execute("DELETE FROM assistant_feedback", [])?;
        tx.execute("DELETE FROM assistant_coverage", [])?;
        tx.execute("DELETE FROM assistant_finding_state", [])?;
        tx.execute("DELETE FROM assistant_app_mutes", [])?;
        tx.execute("DELETE FROM assistant_baseline_destinations", [])?;
        tx.execute("DELETE FROM assistant_baseline_hourly", [])?;
        tx.execute("DELETE FROM assistant_baseline_apps", [])?;
        analyze_tables(
            &tx,
            &[
                "assistant_dismissals",
                "assistant_cache",
                "assistant_feedback",
                "assistant_coverage",
                "assistant_finding_state",
                "assistant_app_mutes",
                "assistant_baseline_destinations",
                "assistant_baseline_hourly",
                "assistant_baseline_apps",
            ],
        )?;
        tx.commit()
    })?;
    let (history_clear_us, ()) = timed_us(|| {
        conn.execute("DELETE FROM traffic_samples", [])?;
        conn.execute("DELETE FROM traffic_hourly", [])?;
        conn.execute("DELETE FROM connection_activity", [])?;
        analyze_tables(
            conn,
            &["traffic_samples", "traffic_hourly", "connection_activity"],
        )?;
        Ok(())
    })?;

    let zero_tables = [
        "behaviour_daily",
        "behaviour_app_hour",
        "behaviour_starts",
        "scorecard_history",
        "scorecard_marks",
        "score_feedback",
        "assistant_baseline_apps",
        "assistant_baseline_destinations",
        "assistant_baseline_hourly",
        "assistant_dismissals",
        "assistant_cache",
        "assistant_feedback",
        "assistant_coverage",
        "assistant_finding_state",
        "traffic_samples",
        "traffic_hourly",
        "connection_activity",
    ]
    .iter()
    .map(|table| table_count(conn, table))
    .collect::<rusqlite::Result<Vec<_>>>()?;
    let all_zero = zero_tables.iter().all(|count| *count == 0);
    let statistics_tables = [
        "behaviour_daily",
        "behaviour_app_hour",
        "behaviour_starts",
        "scorecard_history",
        "scorecard_marks",
        "score_feedback",
        "assistant_baseline_apps",
        "assistant_baseline_destinations",
        "assistant_baseline_hourly",
        "assistant_dismissals",
        "assistant_cache",
        "assistant_feedback",
        "assistant_coverage",
        "assistant_finding_state",
        "assistant_app_mutes",
        "traffic_samples",
        "traffic_hourly",
        "connection_activity",
    ];
    let stat1_rows = statistics_rows_for_tables(conn, "sqlite_stat1", &statistics_tables)?;
    let stat4_rows = statistics_rows_for_tables(conn, "sqlite_stat4", &statistics_tables)?;

    Ok(json!({
        "scorecard_clear_us": scorecard_clear_us as u64,
        "assistant_clear_us": assistant_clear_us as u64,
        "history_clear_us": history_clear_us as u64,
        "all_target_tables_empty": all_zero,
        "post_clear_counts": zero_tables,
        "sqlite_stat1_rows_for_cleared_tables": stat1_rows,
        "sqlite_stat4_rows_for_cleared_tables": stat4_rows,
        "statistics_cleared_for_target_tables": stat1_rows == 0 && stat4_rows == 0,
    }))
}

fn file_size_or_zero(path: &Path) -> u64 {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0)
}

fn scenario(
    workdir: &Path,
    cache_kib: i64,
    run_optimize: bool,
    output: &Path,
    fixture_variant: Option<&str>,
) -> BenchResult<()> {
    if !(256..=16_384).contains(&cache_kib) {
        return Err(format!("unsupported cache size {cache_kib} KiB").into());
    }
    let (fixture_name, fixture_variant) = match fixture_variant.unwrap_or("nostat") {
        "nostat" => ("fixture-main.db", "nostat"),
        "analyzed-0x10002" => ("fixture-main-analyzed-0x10002.db", "analyzed-0x10002"),
        "analyzed-0x10012" => ("fixture-main-analyzed-0x10012.db", "analyzed-0x10012"),
        other => return Err(format!("unsupported fixture variant {other}").into()),
    };
    let tag = format!(
        "cache{cache_kib}-{}",
        if run_optimize { "opt" } else { "noopt" }
    );
    let main_path = workdir.join(format!("scenario-{tag}-main.db"));
    let user_path = workdir.join(format!("scenario-{tag}-user.db"));
    for path in [&main_path, &user_path] {
        for suffix in ["", "-wal", "-shm"] {
            let candidate = if suffix.is_empty() {
                path.clone()
            } else {
                PathBuf::from(format!("{}{}", path.display(), suffix))
            };
            if candidate.exists() {
                fs::remove_file(candidate)?;
            }
        }
    }
    fs::copy(workdir.join(fixture_name), &main_path)?;
    fs::copy(workdir.join("fixture-user.db"), &user_path)?;

    let schema = extract_schema(DB_SOURCE);
    let mut conn = Connection::open(&main_path)?;
    configure_app_connection(&conn, cache_kib)?;
    let user_conn = Connection::open(&user_path)?;
    configure_user_connection(&user_conn)?;
    let sqlite_version =
        conn.query_row("SELECT sqlite_version()", [], |row| row.get::<_, String>(0))?;
    let actual_cache = conn.query_row("PRAGMA cache_size", [], |row| row.get::<_, i64>(0))?;
    let journal_mode = conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?;
    let synchronous = conn.query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))?;
    let page_size = conn.query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))?;
    let initial_pages = conn.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))?;
    let initial_freelist =
        conn.query_row("PRAGMA freelist_count", [], |row| row.get::<_, i64>(0))?;

    let mut memory = serde_json::Map::new();
    memory.insert("after_open".to_string(), memory_json(memory_sample(&conn)));

    let mut cache_status = serde_json::Map::new();
    let _ = cache_counters(&conn, true);
    let before_optimize_plans = measured_query_plans(&conn)?;
    let pre_rounds = round_ops(&conn, &user_conn, 3)?;
    memory.insert(
        "after_pre_reads".to_string(),
        memory_json(memory_sample(&conn)),
    );
    cache_status.insert(
        "pre_reads".to_string(),
        counters_json(cache_counters(&conn, true)),
    );

    let mut optimize_first_us = 0_u128;
    let mut optimize_second_us = 0_u128;
    let mut optimize_startup_repeat_us = 0_u128;
    if run_optimize {
        let started = Instant::now();
        conn.execute_batch("PRAGMA optimize=0x10002")?;
        optimize_first_us = started.elapsed().as_micros();
        let started = Instant::now();
        conn.execute_batch("PRAGMA optimize")?;
        optimize_second_us = started.elapsed().as_micros();
        let started = Instant::now();
        conn.execute_batch("PRAGMA optimize=0x10002")?;
        optimize_startup_repeat_us = started.elapsed().as_micros();
    } else {
        conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))?;
    }
    let stat1_tables = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='sqlite_stat1'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0);
    let stat1_rows = if stat1_tables == 1 {
        conn.query_row("SELECT COUNT(*) FROM sqlite_stat1", [], |row| {
            row.get::<_, i64>(0)
        })?
    } else {
        0
    };
    let after_optimize_plans = measured_query_plans(&conn)?;
    memory.insert(
        "after_optimize_step".to_string(),
        memory_json(memory_sample(&conn)),
    );
    cache_status.insert(
        "optimize_step".to_string(),
        counters_json(cache_counters(&conn, true)),
    );

    let post_rounds = round_ops(&conn, &user_conn, 3)?;
    memory.insert(
        "after_post_reads".to_string(),
        memory_json(memory_sample(&conn)),
    );
    cache_status.insert(
        "post_reads".to_string(),
        counters_json(cache_counters(&conn, true)),
    );

    let (scorecard_maintenance_us, ()) = timed_us(|| scorecard_maintenance(&mut conn, NOW))?;
    let (assistant_maintenance_us, logical_size) =
        timed_us(|| assistant_maintenance(&mut conn, NOW))?;
    memory.insert(
        "after_maintenance".to_string(),
        memory_json(memory_sample(&conn)),
    );
    cache_status.insert(
        "maintenance".to_string(),
        counters_json(cache_counters(&conn, true)),
    );

    let post_maintenance_round = read_suite(&conn, &user_conn)?;
    memory.insert(
        "after_post_maintenance_read".to_string(),
        memory_json(memory_sample(&conn)),
    );
    cache_status.insert(
        "post_maintenance_read".to_string(),
        counters_json(cache_counters(&conn, true)),
    );

    let clear_reset = clear_reset_evidence(&mut conn)?;
    conn.execute_batch(&schema)?;
    let quick_check = conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))?;
    let final_pages = conn.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))?;
    let final_freelist = conn.query_row("PRAGMA freelist_count", [], |row| row.get::<_, i64>(0))?;
    memory.insert("final".to_string(), memory_json(memory_sample(&conn)));

    let wal_bytes = file_size_or_zero(&PathBuf::from(format!("{}-wal", main_path.display())));
    let artifact = json!({
        "schema_version": 1,
        "sqlite_version": sqlite_version,
        "cache_kib": cache_kib,
        "cache_size_pragma": actual_cache,
        "optimize": run_optimize,
        "fixture_variant": fixture_variant,
        "fixture": {
            "main_database_bytes": file_size_or_zero(&workdir.join("fixture-main.db")),
            "user_database_bytes": file_size_or_zero(&workdir.join("fixture-user.db")),
            "scenario_main_database_bytes_before_delete": file_size_or_zero(&main_path),
            "scenario_wal_bytes_final": wal_bytes,
            "page_size": page_size,
            "initial_pages": initial_pages,
            "initial_freelist_pages": initial_freelist,
            "final_pages": final_pages,
            "final_freelist_pages": final_freelist,
        },
        "open": {
            "journal_mode": journal_mode,
            "synchronous": synchronous,
        },
        "memory": Value::Object(memory),
        "cache_status": Value::Object(cache_status),
        "query_plans": {
            "before_optimize": before_optimize_plans,
            "after_optimize_step": after_optimize_plans,
        },
        "pre_rounds": rounds_json(&pre_rounds),
        "post_rounds": rounds_json(&post_rounds),
        "pre_checksum": checksum_summary(&pre_rounds),
        "post_checksum": checksum_summary(&post_rounds),
        "optimize_step": {
            "first_us": optimize_first_us as u64,
            "second_us": optimize_second_us as u64,
            "first_sql": if run_optimize { "PRAGMA optimize=0x10002" } else { "" },
            "second_sql": if run_optimize { "PRAGMA optimize" } else { "" },
            "startup_repeat_us": optimize_startup_repeat_us as u64,
            "startup_repeat_sql": if run_optimize { "PRAGMA optimize=0x10002" } else { "" },
            "sqlite_stat1_tables_after_step": stat1_tables,
            "sqlite_stat1_rows_after_step": stat1_rows,
        },
        "maintenance": {
            "scorecard_us": scorecard_maintenance_us as u64,
            "assistant_us": assistant_maintenance_us as u64,
            "total_us": (scorecard_maintenance_us + assistant_maintenance_us) as u64,
            "assistant_logical_size_bytes": logical_size,
        },
        "post_maintenance_round": ops_json(&post_maintenance_round),
        "post_maintenance_checksum": post_maintenance_round.iter().fold(0_u64, |sum, op| sum.wrapping_add(op.checksum)),
        "clear_reset": clear_reset,
        "checks": {
            "schema_reapply_after_optimize": true,
            "quick_check": quick_check,
            "journal_mode_wal": journal_mode.eq_ignore_ascii_case("wal"),
            "synchronous_normal": synchronous == 1,
            "cache_pragma_matches": actual_cache == -cache_kib,
        }
    });
    fs::write(output, serde_json::to_string_pretty(&artifact)?)?;
    drop(conn);
    drop(user_conn);
    for path in [&main_path, &user_path] {
        for suffix in ["", "-wal", "-shm"] {
            let candidate = if suffix.is_empty() {
                path.clone()
            } else {
                PathBuf::from(format!("{}{}", path.display(), suffix))
            };
            if candidate.exists() {
                fs::remove_file(candidate)?;
            }
        }
    }
    println!(
        "scenario complete cache={} KiB optimize={} output={}",
        cache_kib,
        run_optimize,
        output.display()
    );
    Ok(())
}
