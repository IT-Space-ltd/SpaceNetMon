use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::Path;

const IANA_SOURCE_URL: &str =
    "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";
const MSDOC_SERVER_URL: &str = "https://learn.microsoft.com/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server";
const MSDOC_IOT_URL: &str =
    "https://learn.microsoft.com/windows/iot/iot-enterprise/optimize/services";
const V2FLY_URL: &str = "https://github.com/v2fly/domain-list-community";
const WIKIPEDIA_URL: &str = "https://en.wikipedia.org/wiki/List_of_Microsoft_Windows_components";

#[derive(Default, Debug)]
struct EntrySpec {
    kind: String,
    platform: String,
    name: String,
    display_name: String,
    summary: String,
    description: String,
    publisher: String,
    category: String,
    homepage_url: String,
    os_versions: String,
    default_startup: String,
    recommendation: String,
    source_id: String,
    source_url: String,
    source_version: String,
    licence: String,
    attribution: String,
    /// Optional bundled offline brand icon id (`brand/<simple-icons-id>`).
    /// Empty means the display chain falls back to a category/type glyph.
    icon: String,
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(manifest_dir);
    let sources = workspace_root.join("catalog-sources");
    let main_output = manifest_dir.join("assets").join("catalog.sqlite");
    let ccbysa_output = manifest_dir.join("assets").join("catalog-ccbysa.sqlite");
    for output in [&main_output, &ccbysa_output] {
        if output.exists() {
            fs::remove_file(output)?;
        }
    }

    let icon_ids = load_pack_icon_ids(manifest_dir)?;

    let mut conn = Connection::open(&main_output)?;
    create_schema(&conn)?;
    let mut report = Vec::new();
    {
        let tx = conn.transaction()?;
        let core_import = import_core_entries(&tx, &sources, &icon_ids)?;
        let core_stats = &core_import.stats;
        report.push(format!("SRC-PROJECT core entries: {}", core_stats.entries));
        report.push(format!(
            "SRC-PROJECT icon-mapped core entries: {}",
            core_stats.icon_mapped
        ));
        report.push(format!(
            "SRC-PROJECT bounded process aliases: {}",
            core_stats.aliases
        ));
        report.push(format!(
            "SRC-PROJECT additive expected-domain facts: {}",
            core_stats.expected_domains
        ));
        report.push(format!(
            "SRC-PROJECT additive location hints: {}",
            core_stats.location_hints
        ));
        report.push(format!(
            "SRC-PROJECT additive entry profiles: {}",
            core_stats.profiles
        ));
        report.push(format!(
            "SRC-PROJECT additive domain-purpose tags: {}",
            core_stats.domain_tags
        ));
        report.push(format!(
            "SRC-PROJECT additive port metadata rows: {}",
            core_stats.port_metadata
        ));
        report.push(format!(
            "SRC-PROJECT additive publisher profiles: {}",
            core_stats.publisher_profiles
        ));
        report.push(format!(
            "SRC-PROJECT curated relation rules: {}",
            core_stats.relations
        ));
        let bulk_report = import_bulk_entries(&tx, &sources)?;
        report.push(format!(
            "bulk factual entries: {} candidates, {} imported, {} skipped for SRC-PROJECT precedence",
            bulk_report.candidates, bulk_report.imported, bulk_report.skipped.len()
        ));
        for skipped in &bulk_report.skipped {
            report.push(format!("bulk import skip: {skipped}"));
        }
        report.push("catalog schema version: before=5 after=6 (additive only)".to_string());
        let iana_count = import_iana(&tx, &sources)?;
        report.push(format!("SRC-IANA port entries: {iana_count}"));
        let msdocs_count = import_microsoft_docs(&tx, &sources)?;
        report.push(format!(
            "SRC-MSDOCS Windows service entries: {msdocs_count}"
        ));
        let win_local_count = import_windows_local(&tx, &sources)?;
        report.push(format!(
            "SRC-WIN-LOCAL collected Windows service entries: {win_local_count}"
        ));
        let mac_local_count = import_macos_local(&tx, &sources)?;
        report.push(format!(
            "SRC-MAC-LOCAL collected launchd entries: {mac_local_count}"
        ));
        let v2fly_count = import_v2fly(&tx, &sources, &icon_ids)?;
        report.push(format!("SRC-V2FLY cloud entries: {v2fly_count}"));
        let relation_report = add_catalog_relations(&tx, &core_import.relations)?;
        report.push(format!(
            "catalog manual relation rows: {}",
            relation_report.manual_rows
        ));
        report.push(format!(
            "catalog automatic uses_domains links: {} rows across {} process entries ({} exact-name, {} first-word/homepage)",
            relation_report.automatic_rows,
            relation_report.automatic_linked_processes,
            relation_report.automatic_exact_processes,
            relation_report.automatic_first_word_processes
        ));
        report.push(format!(
            "catalog automatic uses_domains skips: {} detailed candidates, {} process entries without a candidate",
            relation_report.skipped.len(),
            relation_report.no_candidate_processes
        ));
        for skipped in &relation_report.skipped {
            report.push(format!("catalog auto-link skip: {skipped}"));
        }
        validate_sources(&tx)?;
        write_meta(&tx)?;
        tx.commit()?;
    }

    let mut sa_conn = Connection::open(&ccbysa_output)?;
    create_schema(&sa_conn)?;
    let wiki_count = {
        let tx = sa_conn.transaction()?;
        let count = import_wikipedia_services(&tx, &sources)?;
        validate_sources(&tx)?;
        write_meta(&tx)?;
        tx.commit()?;
        count
    };
    report.push(format!(
        "SRC-WIKI CC BY-SA Windows service entries: {wiki_count}"
    ));

    write_license_notices(manifest_dir, &sources)?;
    println!("catalog written to {}", main_output.display());
    println!("CC BY-SA catalog written to {}", ccbysa_output.display());
    for line in report {
        println!("{line}");
    }
    for line in quality_report(&conn)? {
        println!("{line}");
    }
    println!("licence check: ok");
    Ok(())
}

fn create_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode=DELETE;
         CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE entry (
           id INTEGER PRIMARY KEY,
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
           source_id TEXT NOT NULL,
           source_url TEXT NOT NULL,
           source_version TEXT NOT NULL,
           licence TEXT NOT NULL,
           attribution TEXT NOT NULL,
           icon TEXT NOT NULL DEFAULT ''
         );
         CREATE TABLE identifier (
           entry_id INTEGER NOT NULL REFERENCES entry(id),
           id_type TEXT NOT NULL,
           value TEXT NOT NULL,
           protocol TEXT,
           platform TEXT
         );
         CREATE TABLE related (
           entry_id INTEGER NOT NULL,
           related_entry_id INTEGER NOT NULL,
           relation TEXT NOT NULL
         );
         CREATE TABLE entry_expected_domains (
           entry_id INTEGER NOT NULL REFERENCES entry(id),
           domain_suffix TEXT NOT NULL,
           purpose TEXT NOT NULL CHECK (purpose IN ('sync','update','licence','telemetry','auth','api','cdn','crash-report')),
           source_type TEXT NOT NULL CHECK (source_type IN ('official-doc','real-install')),
           source_ref TEXT NOT NULL,
           UNIQUE(entry_id, domain_suffix)
         );
         CREATE TABLE entry_location_hints (
           entry_id INTEGER NOT NULL REFERENCES entry(id),
           os TEXT NOT NULL CHECK (os IN ('linux','macos','windows','freebsd')),
           install_folder TEXT NOT NULL,
           source_type TEXT NOT NULL CHECK (source_type IN ('official-doc','real-install')),
           source_ref TEXT NOT NULL,
           UNIQUE(entry_id, os, install_folder)
         );
         CREATE TABLE entry_profile (
           entry_id INTEGER PRIMARY KEY REFERENCES entry(id),
           if_blocked TEXT NOT NULL DEFAULT '' CHECK (length(if_blocked) <= 120),
           if_blocked_source_type TEXT NOT NULL DEFAULT '' CHECK (if_blocked_source_type='' OR if_blocked_source_type IN ('official-doc','real-install')),
           if_blocked_source_ref TEXT NOT NULL DEFAULT '',
           background_class TEXT NOT NULL DEFAULT '' CHECK (background_class='' OR background_class IN ('always-on','on-demand','scheduled','updater','interactive')),
           background_class_source_type TEXT NOT NULL DEFAULT '' CHECK (background_class_source_type='' OR background_class_source_type IN ('official-doc','real-install')),
           background_class_source_ref TEXT NOT NULL DEFAULT '',
           dual_use INTEGER NOT NULL DEFAULT 0 CHECK (dual_use IN (0,1)),
           dual_use_source_type TEXT NOT NULL DEFAULT '' CHECK (dual_use_source_type='' OR dual_use_source_type IN ('official-doc','real-install')),
           dual_use_source_ref TEXT NOT NULL DEFAULT '',
           CHECK ((if_blocked='' AND if_blocked_source_type='' AND if_blocked_source_ref='') OR (if_blocked!='' AND if_blocked_source_type!='' AND if_blocked_source_ref!='')),
           CHECK ((background_class='' AND background_class_source_type='' AND background_class_source_ref='') OR (background_class!='' AND background_class_source_type!='' AND background_class_source_ref!='')),
           CHECK ((dual_use=0 AND dual_use_source_type='' AND dual_use_source_ref='') OR (dual_use_source_type!='' AND dual_use_source_ref!=''))
         );
         CREATE TABLE domain_purpose_tags (
           domain_suffix TEXT NOT NULL,
           purpose TEXT NOT NULL CHECK (purpose IN ('update','telemetry','crash-report','ads','cdn','cloud-api','auth','ocsp-crl','time-sync','captive-portal','push','package-registry','dns-resolver')),
           source_type TEXT NOT NULL CHECK (source_type IN ('official-doc','real-install')),
           source_ref TEXT NOT NULL,
           UNIQUE(domain_suffix, purpose)
         );
         CREATE TABLE port_metadata (
           port INTEGER PRIMARY KEY CHECK (port BETWEEN 1 AND 65535),
           protocols TEXT NOT NULL CHECK (protocols IN ('tcp','udp','tcp+udp')),
           purpose TEXT NOT NULL CHECK (purpose IN ('web','dns','mail','file-sharing','remote-access','network-infrastructure','directory-auth','database','messaging','voice-video','printing','network-management','backup','application-service','proxy','monitoring','iot','vpn')),
           cleartext INTEGER NOT NULL CHECK (cleartext IN (0,1)),
           usually_internal INTEGER NOT NULL CHECK (usually_internal IN (0,1)),
           note TEXT NOT NULL CHECK (length(note) BETWEEN 1 AND 120),
           source_type TEXT NOT NULL CHECK (source_type IN ('official-doc','real-install')),
           source_ref TEXT NOT NULL
         );
         CREATE TABLE publisher_profile (
           publisher_key TEXT PRIMARY KEY CHECK (length(publisher_key) BETWEEN 1 AND 120),
           canonical_name TEXT NOT NULL CHECK (length(canonical_name) BETWEEN 1 AND 160),
           homepage_url TEXT NOT NULL CHECK (length(homepage_url) BETWEEN 1 AND 500),
           domain_suffix TEXT NOT NULL,
           purpose TEXT NOT NULL CHECK (purpose IN ('sync','update','licence','telemetry','auth','api','cdn','crash-report')),
           source_type TEXT NOT NULL CHECK (source_type='official-doc'),
           source_ref TEXT NOT NULL
         );
         CREATE INDEX idx_identifier_type_value_protocol ON identifier(id_type, value, protocol);
         CREATE INDEX idx_entry_name ON entry(name);
         CREATE INDEX idx_related ON related(entry_id, relation);
         CREATE INDEX idx_expected_domains_entry ON entry_expected_domains(entry_id);
         CREATE INDEX idx_location_hints_entry ON entry_location_hints(entry_id);
         CREATE INDEX idx_domain_purpose_suffix ON domain_purpose_tags(domain_suffix);",
    )
}

fn insert_entry(
    conn: &Connection,
    entry: &EntrySpec,
    identifiers: &[(&str, &str, &str, &str)],
) -> rusqlite::Result<()> {
    if entry.source_id.is_empty() || entry.licence.is_empty() || entry.source_url.is_empty() {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
            Some(format!(
                "catalog row {} lacks source or licence metadata",
                entry.name
            )),
        ));
    }
    conn.execute(
        "INSERT INTO entry (kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,icon)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
        params![
            entry.kind, entry.platform, normalize(entry.name.as_str()), entry.display_name, entry.summary,
            entry.description, entry.publisher, entry.category, entry.homepage_url, entry.os_versions,
            entry.default_startup, entry.recommendation, entry.source_id, entry.source_url,
            entry.source_version, entry.licence, entry.attribution, entry.icon
        ],
    )?;
    let entry_id = conn.last_insert_rowid();
    for (id_type, value, protocol, platform) in identifiers {
        let identifier_platform = if platform.is_empty() {
            entry.platform.as_str()
        } else {
            platform
        };
        let normalized_identifier =
            normalize_identifier_for_platform(id_type, value, identifier_platform);
        if *id_type == "exe_path"
            && !snm_core::catalog_path::is_protected_catalog_exe_path(
                identifier_platform,
                &normalized_identifier,
            )
        {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
                Some(format!(
                    "catalog row {} exe_path {} is outside the protected system locations",
                    entry.name, normalized_identifier
                )),
            ));
        }
        conn.execute(
            "INSERT INTO identifier (entry_id,id_type,value,protocol,platform) VALUES (?1,?2,?3,NULLIF(?4,''),?5)",
            params![entry_id, id_type, normalized_identifier, protocol, identifier_platform],
        )?;
    }
    Ok(())
}

fn entry_template(
    kind: &str,
    platform: &str,
    name: &str,
    source_id: &str,
    source_url: &str,
    licence: &str,
    attribution: &str,
) -> EntrySpec {
    EntrySpec {
        kind: kind.into(),
        platform: platform.into(),
        name: name.into(),
        source_id: source_id.into(),
        source_url: source_url.into(),
        source_version: retrieval_date(),
        licence: licence.into(),
        attribution: attribution.into(),
        ..EntrySpec::default()
    }
}

const MAX_PROCESS_ALIASES: usize = 1024;
const MAX_PROCESS_ALIASES_PER_ENTRY: usize = 2;

const CORE_CATEGORY_VOCABULARY: &[&str] = &[
    "audio",
    "audio-video",
    "backup",
    "bluetooth",
    "category",
    "cloud-service",
    "cloud-sync",
    "collaboration",
    "communication",
    "connectivity-check",
    "containers",
    "creative",
    "desktop",
    "desktop-integration",
    "development",
    "dns",
    "drivers",
    "email",
    "file-management",
    "file-sharing",
    "file-transfer",
    "firmware-update",
    "gaming",
    "ipc",
    "logging",
    "network-discovery",
    "network-tools",
    "networking",
    "notifications",
    "office",
    "operating-system",
    "other",
    "password-manager",
    "power-management",
    "printing",
    "privacy",
    "productivity",
    "remote-access",
    "runtime",
    "scheduling",
    "security",
    "server",
    "session-management",
    "software-management",
    "storage",
    "streaming-media",
    "system-management",
    "telemetry",
    "time-synchronization",
    "update",
    "user-management",
    "virtualization",
    "vpn",
    "web-browser",
];

const FORBIDDEN_CORE_TEXT_WORDS: &[&str] = &[
    "best",
    "easiest",
    "fastest",
    "intuitive",
    "leading",
    "malware",
    "powerful",
    "recommended",
    "revolutionary",
    "safe",
    "seamless",
    "secure",
    "ultimate",
];

#[derive(Default, Debug)]
struct CoreImportStats {
    entries: usize,
    icon_mapped: usize,
    aliases: usize,
    expected_domains: usize,
    location_hints: usize,
    profiles: usize,
    domain_tags: usize,
    port_metadata: usize,
    publisher_profiles: usize,
    relations: usize,
}

struct CoreImportResult {
    stats: CoreImportStats,
    relations: Vec<CoreRelationSpec>,
}

struct CoreCatalog {
    entries: Vec<EntrySpec>,
    identifiers: Vec<CoreIdentifierSpec>,
    aliases: Vec<CoreAliasSpec>,
    expected_domains: Vec<CoreExpectedDomainSpec>,
    location_hints: Vec<CoreLocationHintSpec>,
    profiles: Vec<CoreEntryProfileSpec>,
    domain_tags: Vec<CoreDomainPurposeTagSpec>,
    port_metadata: Vec<CorePortMetadataSpec>,
    publisher_profiles: Vec<CorePublisherProfileSpec>,
    relations: Vec<CoreRelationSpec>,
}

const EXPECTED_DOMAIN_PURPOSES: &[&str] = &[
    "sync",
    "update",
    "licence",
    "telemetry",
    "auth",
    "api",
    "cdn",
    "crash-report",
];
const DOMAIN_TAG_PURPOSES: &[&str] = &[
    "update",
    "telemetry",
    "crash-report",
    "ads",
    "cdn",
    "cloud-api",
    "auth",
    "ocsp-crl",
    "time-sync",
    "captive-portal",
    "push",
    "package-registry",
    "dns-resolver",
];
const PORT_PROTOCOLS: &[&str] = &["tcp", "udp", "tcp+udp"];
const PORT_PURPOSES: &[&str] = &[
    "web",
    "dns",
    "mail",
    "file-sharing",
    "remote-access",
    "network-infrastructure",
    "directory-auth",
    "database",
    "messaging",
    "voice-video",
    "printing",
    "network-management",
    "backup",
    "application-service",
    "proxy",
    "monitoring",
    "iot",
    "vpn",
];
const BACKGROUND_CLASSES: &[&str] = &[
    "always-on",
    "on-demand",
    "scheduled",
    "updater",
    "interactive",
];
const FACT_SOURCE_TYPES: &[&str] = &["official-doc", "real-install"];
const LOCATION_HINT_OSES: &[&str] = &["linux", "macos", "windows", "freebsd"];
const MAX_EXPECTED_DOMAIN_FACTS: usize = 4096;
const MAX_EXPECTED_DOMAIN_FACTS_PER_ENTRY: usize = 64;
const MAX_LOCATION_HINTS: usize = 1024;
const MAX_LOCATION_HINTS_PER_ENTRY: usize = 16;
const MAX_DOMAIN_PURPOSE_TAGS: usize = 1024;
const MAX_DOMAIN_PURPOSE_TAGS_PER_SUFFIX: usize = 4;
const MAX_PORT_METADATA_ROWS: usize = 512;
const MAX_PUBLISHER_PROFILE_ROWS: usize = 256;
const MAX_PORT_NOTE_CHARS: usize = 120;
const MAX_FACT_SOURCE_REF_CHARS: usize = 500;

#[derive(Debug)]
struct CoreExpectedDomainSpec {
    entry_name: String,
    domain_suffix: String,
    purpose: String,
    source_type: String,
    source_ref: String,
}

#[derive(Debug)]
struct CoreLocationHintSpec {
    entry_name: String,
    os: String,
    install_folder: String,
    source_type: String,
    source_ref: String,
}

#[derive(Debug)]
struct CoreDomainPurposeTagSpec {
    domain_suffix: String,
    purpose: String,
    source_type: String,
    source_ref: String,
}

#[derive(Debug)]
struct CorePortMetadataSpec {
    port: u16,
    protocols: String,
    purpose: String,
    cleartext: bool,
    usually_internal: bool,
    note: String,
    source_type: String,
    source_ref: String,
}

#[derive(Debug)]
struct CorePublisherProfileSpec {
    publisher_key: String,
    canonical_name: String,
    homepage_url: String,
    domain_suffix: String,
    purpose: String,
    source_type: String,
    source_ref: String,
}

#[derive(Debug)]
struct CoreEntryProfileSpec {
    entry_name: String,
    if_blocked: String,
    if_blocked_source_type: String,
    if_blocked_source_ref: String,
    background_class: String,
    background_class_source_type: String,
    background_class_source_ref: String,
    dual_use: bool,
    dual_use_source_type: String,
    dual_use_source_ref: String,
}

#[derive(Debug)]
struct CoreIdentifierSpec {
    entry_name: String,
    id_type: String,
    value: String,
    protocol: String,
    platform: String,
}

#[derive(Debug)]
struct CoreRelationSpec {
    entry_name: String,
    relation: String,
    related_entry_name: String,
}

fn contains_forbidden_core_word(text: &str, word: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|part| part.eq_ignore_ascii_case(word))
}

fn core_description_sentence_count(description: &str) -> usize {
    let chars = description.trim().chars().collect::<Vec<_>>();
    let mut count = 0;
    for (index, ch) in chars.iter().enumerate() {
        if matches!(*ch, '.' | '!' | '?')
            && chars.get(index + 1).is_none_or(|next| next.is_whitespace())
        {
            count += 1;
        }
    }
    count
}

fn validate_core_entry_lint(entry: &EntrySpec, line_number: usize) -> Result<(), Box<dyn Error>> {
    if entry.summary.chars().count() > 60 {
        return Err(
            format!("core-entries.tsv line {line_number}: summary exceeds 60 characters").into(),
        );
    }
    if entry.description.chars().count() > 240 {
        return Err(format!(
            "core-entries.tsv line {line_number}: description exceeds 240 characters"
        )
        .into());
    }
    let sentence_count = core_description_sentence_count(&entry.description);
    let ends_as_sentence = matches!(
        entry.description.trim().chars().last(),
        Some('.') | Some('!') | Some('?')
    );
    if !(1..=2).contains(&sentence_count) || !ends_as_sentence {
        return Err(format!(
            "core-entries.tsv line {line_number}: description must be 1-2 factual sentences ending in punctuation"
        )
        .into());
    }
    let lint_text = format!("{} {}", entry.summary, entry.description);
    for word in FORBIDDEN_CORE_TEXT_WORDS {
        if contains_forbidden_core_word(&lint_text, word) {
            return Err(format!(
                "core-entries.tsv line {line_number}: forbidden marketing or safety-verdict word {word}"
            )
            .into());
        }
    }
    if entry.homepage_url.trim().is_empty()
        || !entry
            .homepage_url
            .to_ascii_lowercase()
            .starts_with("https://")
    {
        return Err(format!(
            "core-entries.tsv line {line_number}: homepage must be a non-empty https URL"
        )
        .into());
    }
    if !CORE_CATEGORY_VOCABULARY.contains(&entry.category.as_str()) {
        return Err(format!(
            "core-entries.tsv line {line_number}: unknown category {}",
            entry.category
        )
        .into());
    }
    Ok(())
}

fn validate_core_entries_have_identifiers(
    entries: &[EntrySpec],
    identifiers: &[CoreIdentifierSpec],
) -> Result<(), Box<dyn Error>> {
    let mut missing = Vec::new();
    for entry in entries {
        let entry_name = normalize(&entry.name);
        let covered = identifiers
            .iter()
            .any(|identifier| identifier.entry_name == entry_name);
        if !covered {
            missing.push(entry_name);
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "core catalog entries lack identifiers: {}",
            missing.join(", ")
        )
        .into());
    }
    Ok(())
}

fn parse_core_entries(
    text: &str,
    source_version: &str,
) -> Result<(Vec<EntrySpec>, HashSet<String>), Box<dyn Error>> {
    let mut entries = Vec::new();
    let mut names = HashSet::new();
    for (line_index, line) in text
        .lines()
        .enumerate()
        .skip(1)
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let line_number = line_index + 1;
        if line.contains('\r') {
            return Err(format!("core-entries.tsv line {line_number}: use LF line endings").into());
        }
        let c = line.split('\t').collect::<Vec<_>>();
        if c.len() != 13 {
            return Err(format!(
                "core-entries.tsv line {line_number}: expected 13 columns, found {}",
                c.len()
            )
            .into());
        }
        for (index, label) in [
            (0, "kind"),
            (1, "platform"),
            (2, "name"),
            (3, "display name"),
            (4, "summary"),
            (5, "description"),
            (6, "publisher"),
            (7, "category"),
            (9, "source id"),
            (10, "licence"),
            (11, "attribution"),
        ] {
            if c[index].trim().is_empty() {
                return Err(format!("core-entries.tsv line {line_number}: empty {label}").into());
            }
        }
        let normalized_name = normalize(c[2]);
        if !names.insert(normalized_name.clone()) {
            return Err(format!(
                "core-entries.tsv line {line_number}: duplicate entry name {normalized_name}"
            )
            .into());
        }
        let mut entry = entry_template(
            c[0],
            c[1],
            c[2],
            c[9],
            "catalog-sources/core-entries.tsv",
            c[10],
            c[11],
        );
        entry.source_version = source_version.into();
        entry.display_name = c[3].into();
        entry.summary = c[4].into();
        entry.description = c[5].into();
        entry.publisher = c[6].into();
        entry.category = c[7].into();
        entry.homepage_url = c[8].into();
        let icon = c[12].trim();
        if !icon.is_empty() && !valid_icon_id(icon) {
            return Err(format!(
                "core-entries.tsv line {line_number}: invalid bundled icon id {icon}"
            )
            .into());
        }
        entry.icon = icon.into();
        validate_core_entry_lint(&entry, line_number)?;
        entries.push(entry);
    }
    Ok((entries, names))
}

fn parse_core_identifiers(
    text: &str,
    entry_names: &HashSet<String>,
) -> Result<Vec<CoreIdentifierSpec>, Box<dyn Error>> {
    let mut identifiers = Vec::new();
    let mut owners: HashMap<(String, String), String> = HashMap::new();
    for (line_index, line) in text
        .lines()
        .enumerate()
        .skip(1)
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let line_number = line_index + 1;
        if line.contains('\r') {
            return Err(
                format!("core-identifiers.tsv line {line_number}: use LF line endings").into(),
            );
        }
        let c = line.split('\t').collect::<Vec<_>>();
        if c.len() != 5 {
            return Err(format!(
                "core-identifiers.tsv line {line_number}: expected 5 columns, found {}",
                c.len()
            )
            .into());
        }
        let entry_name = normalize(c[0]);
        if !entry_names.contains(&entry_name) {
            return Err(format!("core-identifiers.tsv line {line_number}: identifier references missing entry {entry_name}").into());
        }
        let id_type = c[1].trim();
        if !matches!(
            id_type,
            "exe_name"
                | "exe_path"
                | "bundle_id"
                | "systemd_unit"
                | "win_service"
                | "launchd_label"
                | "domain"
                | "domain_suffix"
                | "signing_identity"
        ) {
            return Err(format!(
                "core-identifiers.tsv line {line_number}: unsupported identifier type {id_type}"
            )
            .into());
        }
        if c[2].trim().is_empty() {
            return Err(
                format!("core-identifiers.tsv line {line_number}: empty identifier value").into(),
            );
        }
        if c[4].trim() == "windows"
            && id_type == "exe_name"
            && !c[2].trim().to_lowercase().ends_with(".exe")
        {
            return Err(format!("core-identifiers.tsv line {line_number}: Windows executable identifiers must use the .exe form").into());
        }
        let platform = c[4].trim();
        let normalized_value = normalize_identifier_for_platform(id_type, c[2], platform);
        if id_type == "exe_path"
            && !snm_core::catalog_path::is_protected_catalog_exe_path(platform, &normalized_value)
        {
            return Err(format!(
                "core-identifiers.tsv line {line_number}: exe_path identifier {normalized_value} is outside the protected system locations"
            )
            .into());
        }
        let key = (id_type.to_string(), normalized_value.clone());
        if let Some(existing) = owners.insert(key, entry_name.clone()) {
            return Err(format!(
                "core-identifiers.tsv line {line_number}: {id_type} identifier {normalized_value} is used by both {existing} and {entry_name}"
            ).into());
        }
        identifiers.push(CoreIdentifierSpec {
            entry_name,
            id_type: id_type.into(),
            value: normalized_value,
            protocol: c[3].into(),
            platform: platform.into(),
        });
    }
    Ok(identifiers)
}

fn parse_core_relations(
    text: &str,
    entries: &[EntrySpec],
) -> Result<Vec<CoreRelationSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "core-related.tsv",
        text,
        &["entry_name", "relation", "related_entry_name"],
    )?;
    let entry_kinds = entries
        .iter()
        .map(|entry| (normalize(&entry.name), entry.kind.as_str()))
        .collect::<HashMap<_, _>>();
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, columns) in rows {
        let entry_name = normalize(&columns[0]);
        let relation = columns[1].trim().to_lowercase();
        let related_entry_name = normalize(&columns[2]);
        if entry_name.is_empty()
            || related_entry_name.is_empty()
            || entry_name.chars().any(char::is_control)
            || related_entry_name.chars().any(char::is_control)
        {
            return Err(format!(
                "core-related.tsv line {line_number}: relation endpoints must be non-empty without control characters"
            )
            .into());
        }
        if !matches!(relation.as_str(), "hosted_by" | "uses_domains") {
            return Err(format!(
                "core-related.tsv line {line_number}: unsupported relation {relation}"
            )
            .into());
        }
        let Some(source_kind) = entry_kinds.get(entry_name.as_str()) else {
            return Err(format!(
                "core-related.tsv line {line_number}: relation source references missing entry {entry_name}"
            )
            .into());
        };
        if relation == "uses_domains" && *source_kind != "process" {
            return Err(format!(
                "core-related.tsv line {line_number}: uses_domains source {entry_name} is a {source_kind} entry, not a process entry"
            )
            .into());
        }
        if entry_name == related_entry_name {
            return Err(format!(
                "core-related.tsv line {line_number}: self relation for {entry_name}"
            )
            .into());
        }
        if relation == "uses_domains"
            && let Some(target_kind) = entry_kinds.get(related_entry_name.as_str())
            && *target_kind != "cloud_app"
        {
            return Err(format!(
                "core-related.tsv line {line_number}: uses_domains target {related_entry_name} is a {target_kind} entry, not a domain entry"
            )
            .into());
        }
        let key = (
            entry_name.clone(),
            relation.clone(),
            related_entry_name.clone(),
        );
        if !seen.insert(key) {
            return Err(format!(
                "core-related.tsv line {line_number}: duplicate relation pair {entry_name} {relation} {related_entry_name}"
            )
            .into());
        }
        output.push(CoreRelationSpec {
            entry_name,
            relation,
            related_entry_name,
        });
    }
    Ok(output)
}

type ExactTsvRows = Vec<(usize, Vec<String>)>;

fn parse_exact_tsv_rows(
    file: &str,
    text: &str,
    expected_fields: &[&str],
) -> Result<ExactTsvRows, Box<dyn Error>> {
    if text.contains('\r') {
        return Err(format!("{file}: use LF line endings").into());
    }
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Err(format!("{file}: missing schema header").into());
    };
    let actual = header.split('\t').collect::<Vec<_>>();
    if actual.as_slice() != expected_fields {
        let unknown = actual
            .iter()
            .filter(|field| !expected_fields.contains(field))
            .copied()
            .collect::<Vec<_>>();
        if !unknown.is_empty() {
            return Err(format!("{file}: unknown schema fields {}", unknown.join(", ")).into());
        }
        let missing = expected_fields
            .iter()
            .filter(|field| !actual.contains(field))
            .copied()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(format!("{file}: missing schema fields {}", missing.join(", ")).into());
        }
        return Err(format!(
            "{file}: schema fields are out of order; expected {}",
            expected_fields.join("\t")
        )
        .into());
    }
    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        let line_number = index + 2;
        if line.trim().is_empty() {
            continue;
        }
        let columns = line.split('\t').map(str::to_string).collect::<Vec<_>>();
        if columns.len() != expected_fields.len() {
            return Err(format!(
                "{file} line {line_number}: expected {} columns, found {}",
                expected_fields.len(),
                columns.len()
            )
            .into());
        }
        rows.push((line_number, columns));
    }
    Ok(rows)
}

fn validate_fact_source(
    file: &str,
    line_number: usize,
    label: &str,
    source_type: &str,
    source_ref: &str,
) -> Result<(), Box<dyn Error>> {
    if source_type.is_empty() || source_ref.is_empty() {
        return Err(format!("{file} line {line_number}: unsourced {label} fact").into());
    }
    if !FACT_SOURCE_TYPES.contains(&source_type) {
        return Err(
            format!("{file} line {line_number}: invalid source_type enum {source_type}").into(),
        );
    }
    if source_ref.chars().count() > MAX_FACT_SOURCE_REF_CHARS
        || source_ref
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!("{file} line {line_number}: malformed source reference").into());
    }
    match source_type {
        "official-doc"
            if !source_ref.to_ascii_lowercase().starts_with("https://")
                || source_ref[8..]
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or_default()
                    .is_empty() =>
        {
            return Err(format!(
                "{file} line {line_number}: official-doc sources must be non-empty https URLs"
            )
            .into());
        }
        "real-install"
            if !source_ref.starts_with("install:") || source_ref.len() <= "install:".len() =>
        {
            return Err(format!(
                "{file} line {line_number}: real-install sources must use install:<evidence-id>"
            )
            .into());
        }
        _ => {}
    }
    Ok(())
}

fn valid_expected_domain_suffix(value: &str) -> bool {
    if value.len() < 4
        || value.len() >= 254
        || !value.contains('.')
        || value.starts_with('.')
        || value.ends_with('.')
        || value.chars().any(|ch| !ch.is_ascii() || ch.is_whitespace())
        || value.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
    {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    })
}

fn normalize_location_hint_path(os: &str, value: &str) -> Result<String, String> {
    let path = value.trim();
    let length = path.chars().count();
    if !(3..=260).contains(&length) {
        return Err("install folder must be 3-260 characters".into());
    }
    if path.chars().any(char::is_control) {
        return Err("install folder contains a control character".into());
    }
    if path.ends_with('/') || path.ends_with('\\') {
        return Err("install folder must not end in a path separator".into());
    }
    if path
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
    {
        return Err("install folder must not contain dot traversal segments".into());
    }
    if os == "windows" {
        if path.contains('/') {
            return Err("Windows install folders must use backslash separators".into());
        }
        if path
            .chars()
            .any(|ch| matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err("Windows install folder contains a forbidden character".into());
        }
        let lower = path.to_lowercase();
        let bytes = lower.as_bytes();
        let drive_absolute = bytes.len() >= 3
            && bytes[0].is_ascii_lowercase()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        let variable_absolute = [
            "%programfiles%",
            "%programfiles(x86)%",
            "%programdata%",
            "%localappdata%",
            "%appdata%",
            "%userprofile%",
        ]
        .iter()
        .any(|prefix| {
            lower.starts_with(prefix)
                && lower.len() > prefix.len()
                && lower.as_bytes()[prefix.len()] == b'\\'
        });
        if !drive_absolute && !variable_absolute {
            return Err(
                "Windows install folders must start with a drive or an approved install variable"
                    .into(),
            );
        }
        let expected_colons = usize::from(drive_absolute);
        if lower.matches(':').count() != expected_colons {
            return Err("Windows install folder contains a misplaced colon".into());
        }
        if lower.split('\\').any(|part| part.is_empty()) {
            return Err("Windows install folder contains an empty path segment".into());
        }
        return Ok(lower);
    }
    if !(path.starts_with('/') || path.starts_with("~/")) {
        return Err("POSIX install folders must start with / or ~/".into());
    }
    if path.contains('\\') {
        return Err("POSIX install folders must use forward-slash separators".into());
    }
    if path.contains("//") {
        return Err("POSIX install folder contains an empty path segment".into());
    }
    Ok(path.to_string())
}

fn validate_if_blocked_text(
    file: &str,
    line_number: usize,
    text: &str,
) -> Result<(), Box<dyn Error>> {
    if text.is_empty() || text.chars().count() > 120 || text.chars().any(char::is_control) {
        return Err(format!(
            "{file} line {line_number}: if_blocked must be 1-120 characters without control characters"
        )
        .into());
    }
    for word in FORBIDDEN_CORE_TEXT_WORDS {
        if contains_forbidden_core_word(text, word) {
            return Err(format!(
                "{file} line {line_number}: if_blocked contains forbidden verdict/marketing word {word}"
            )
            .into());
        }
    }
    let lower = text.to_lowercase();
    for phrase in [
        "you should",
        "you can",
        "you may",
        "if you want",
        "make sure",
        "be sure",
        "it is recommended",
        "we recommend",
    ] {
        if lower.contains(phrase) {
            return Err(format!(
                "{file} line {line_number}: if_blocked must state the factual effect, not advice"
            )
            .into());
        }
    }
    let first_word = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    if matches!(
        first_word,
        "use"
            | "enable"
            | "disable"
            | "allow"
            | "block"
            | "review"
            | "check"
            | "try"
            | "avoid"
            | "consider"
            | "choose"
            | "add"
            | "remove"
            | "turn"
    ) {
        return Err(format!(
            "{file} line {line_number}: if_blocked must state the factual effect, not advice"
        )
        .into());
    }
    Ok(())
}

fn validate_optional_profile_fact(
    file: &str,
    line_number: usize,
    label: &str,
    value: &str,
    source_type: &str,
    source_ref: &str,
) -> Result<bool, Box<dyn Error>> {
    if value.is_empty() && source_type.is_empty() && source_ref.is_empty() {
        return Ok(false);
    }
    if value.is_empty() {
        return Err(
            format!("{file} line {line_number}: source metadata without a {label} fact").into(),
        );
    }
    validate_fact_source(file, line_number, label, source_type, source_ref)?;
    Ok(true)
}

fn parse_core_expected_domains(
    text: &str,
    entry_names: &HashSet<String>,
) -> Result<Vec<CoreExpectedDomainSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "core-expected-domains.tsv",
        text,
        &[
            "entry_name",
            "domain_suffix",
            "purpose",
            "source_type",
            "source_ref",
        ],
    )?;
    if rows.len() > MAX_EXPECTED_DOMAIN_FACTS {
        return Err(format!(
            "core-expected-domains.tsv exceeds the {MAX_EXPECTED_DOMAIN_FACTS}-row bound"
        )
        .into());
    }
    let mut output = Vec::new();
    let mut purposes: HashMap<(String, String), String> = HashMap::new();
    let mut per_entry: HashMap<String, usize> = HashMap::new();
    for (line_number, columns) in rows {
        let entry_name = normalize(&columns[0]);
        if !entry_names.contains(&entry_name) {
            return Err(format!(
                "core-expected-domains.tsv line {line_number}: fact references missing entry {entry_name}"
            )
            .into());
        }
        let domain_suffix = columns[1].trim().trim_end_matches('.').to_lowercase();
        let purpose = columns[2].trim().to_lowercase();
        let source_type = columns[3].trim().to_lowercase();
        let source_ref = columns[4].trim().to_string();
        if !valid_expected_domain_suffix(&domain_suffix) {
            return Err(format!(
                "core-expected-domains.tsv line {line_number}: malformed domain suffix {domain_suffix}"
            )
            .into());
        }
        if !EXPECTED_DOMAIN_PURPOSES.contains(&purpose.as_str()) {
            return Err(format!(
                "core-expected-domains.tsv line {line_number}: invalid purpose enum {purpose}"
            )
            .into());
        }
        validate_fact_source(
            "core-expected-domains.tsv",
            line_number,
            "expected-domain",
            &source_type,
            &source_ref,
        )?;
        let count = per_entry.entry(entry_name.clone()).or_default();
        *count += 1;
        if *count > MAX_EXPECTED_DOMAIN_FACTS_PER_ENTRY {
            return Err(format!(
                "core-expected-domains.tsv line {line_number}: entry {entry_name} exceeds the {MAX_EXPECTED_DOMAIN_FACTS_PER_ENTRY}-fact-per-entry bound"
            )
            .into());
        }
        let key = (entry_name.clone(), domain_suffix.clone());
        if let Some(existing) = purposes.get(&key) {
            let message = if existing == &purpose {
                format!(
                    "core-expected-domains.tsv line {line_number}: duplicate expected-domain fact {domain_suffix} for {entry_name}"
                )
            } else {
                format!(
                    "core-expected-domains.tsv line {line_number}: conflicting purposes {existing} and {purpose} for expected-domain fact {domain_suffix} on {entry_name}"
                )
            };
            return Err(message.into());
        }
        purposes.insert(key, purpose.clone());
        output.push(CoreExpectedDomainSpec {
            entry_name,
            domain_suffix,
            purpose,
            source_type,
            source_ref,
        });
    }
    Ok(output)
}

fn parse_domain_purpose_tags(text: &str) -> Result<Vec<CoreDomainPurposeTagSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "domain-purpose-tags.tsv",
        text,
        &["domain_suffix", "purpose", "source_type", "source_ref"],
    )?;
    if rows.len() > MAX_DOMAIN_PURPOSE_TAGS {
        return Err(format!(
            "domain-purpose-tags.tsv exceeds the {MAX_DOMAIN_PURPOSE_TAGS}-row bound"
        )
        .into());
    }
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    let mut per_suffix: HashMap<String, usize> = HashMap::new();
    for (line_number, columns) in rows {
        let domain_suffix = columns[0].trim().trim_end_matches('.').to_lowercase();
        let purpose = columns[1].trim().to_lowercase();
        let source_type = columns[2].trim().to_lowercase();
        let source_ref = columns[3].trim().to_string();
        if !valid_expected_domain_suffix(&domain_suffix) {
            return Err(format!(
                "domain-purpose-tags.tsv line {line_number}: malformed domain suffix {domain_suffix}"
            )
            .into());
        }
        if !DOMAIN_TAG_PURPOSES.contains(&purpose.as_str()) {
            return Err(format!(
                "domain-purpose-tags.tsv line {line_number}: invalid purpose enum {purpose}"
            )
            .into());
        }
        validate_fact_source(
            "domain-purpose-tags.tsv",
            line_number,
            "domain-purpose-tag",
            &source_type,
            &source_ref,
        )?;
        let count = per_suffix.entry(domain_suffix.clone()).or_default();
        *count += 1;
        if *count > MAX_DOMAIN_PURPOSE_TAGS_PER_SUFFIX {
            return Err(format!(
                "domain-purpose-tags.tsv line {line_number}: suffix {domain_suffix} exceeds the {MAX_DOMAIN_PURPOSE_TAGS_PER_SUFFIX}-tag-per-suffix bound"
            )
            .into());
        }
        let key = (domain_suffix.clone(), purpose.clone());
        if !seen.insert(key) {
            return Err(format!(
                "domain-purpose-tags.tsv line {line_number}: duplicate domain-purpose tag {domain_suffix}/{purpose}"
            )
            .into());
        }
        output.push(CoreDomainPurposeTagSpec {
            domain_suffix,
            purpose,
            source_type,
            source_ref,
        });
    }
    Ok(output)
}

fn parse_core_location_hints(
    text: &str,
    entry_names: &HashSet<String>,
) -> Result<Vec<CoreLocationHintSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "core-location-hints.tsv",
        text,
        &[
            "entry_name",
            "os",
            "install_folder",
            "source_type",
            "source_ref",
        ],
    )?;
    if rows.len() > MAX_LOCATION_HINTS {
        return Err(
            format!("core-location-hints.tsv exceeds the {MAX_LOCATION_HINTS}-row bound").into(),
        );
    }
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    let mut per_entry: HashMap<String, usize> = HashMap::new();
    for (line_number, columns) in rows {
        let entry_name = normalize(&columns[0]);
        if !entry_names.contains(&entry_name) {
            return Err(format!(
                "core-location-hints.tsv line {line_number}: fact references missing entry {entry_name}"
            )
            .into());
        }
        let os = columns[1].trim().to_lowercase();
        let source_type = columns[3].trim().to_lowercase();
        let source_ref = columns[4].trim().to_string();
        if !LOCATION_HINT_OSES.contains(&os.as_str()) {
            return Err(format!(
                "core-location-hints.tsv line {line_number}: invalid os enum {os}"
            )
            .into());
        }
        let install_folder = normalize_location_hint_path(&os, &columns[2]).map_err(|error| {
            format!("core-location-hints.tsv line {line_number}: malformed install folder: {error}")
        })?;
        validate_fact_source(
            "core-location-hints.tsv",
            line_number,
            "location-hint",
            &source_type,
            &source_ref,
        )?;
        let count = per_entry.entry(entry_name.clone()).or_default();
        *count += 1;
        if *count > MAX_LOCATION_HINTS_PER_ENTRY {
            return Err(format!(
                "core-location-hints.tsv line {line_number}: entry {entry_name} exceeds the {MAX_LOCATION_HINTS_PER_ENTRY}-hint-per-entry bound"
            )
            .into());
        }
        let key = (entry_name.clone(), os.clone(), install_folder.clone());
        if !seen.insert(key) {
            return Err(format!(
                "core-location-hints.tsv line {line_number}: duplicate location hint {install_folder} for {entry_name} on {os}"
            )
            .into());
        }
        output.push(CoreLocationHintSpec {
            entry_name,
            os,
            install_folder,
            source_type,
            source_ref,
        });
    }
    Ok(output)
}

fn parse_core_entry_profiles(
    text: &str,
    entry_names: &HashSet<String>,
) -> Result<Vec<CoreEntryProfileSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "core-entry-profile.tsv",
        text,
        &[
            "entry_name",
            "if_blocked",
            "if_blocked_source_type",
            "if_blocked_source_ref",
            "background_class",
            "background_class_source_type",
            "background_class_source_ref",
            "dual_use",
            "dual_use_source_type",
            "dual_use_source_ref",
        ],
    )?;
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, columns) in rows {
        let entry_name = normalize(&columns[0]);
        if !entry_names.contains(&entry_name) {
            return Err(format!(
                "core-entry-profile.tsv line {line_number}: fact references missing entry {entry_name}"
            )
            .into());
        }
        if !seen.insert(entry_name.clone()) {
            return Err(format!(
                "core-entry-profile.tsv line {line_number}: duplicate/conflicting profile facts for {entry_name}"
            )
            .into());
        }
        let if_blocked = columns[1].trim().to_string();
        let if_blocked_source_type = columns[2].trim().to_lowercase();
        let if_blocked_source_ref = columns[3].trim().to_string();
        let background_class = columns[4].trim().to_lowercase();
        let background_class_source_type = columns[5].trim().to_lowercase();
        let background_class_source_ref = columns[6].trim().to_string();
        let dual_use_text = columns[7].trim().to_lowercase();
        let dual_use_source_type = columns[8].trim().to_lowercase();
        let dual_use_source_ref = columns[9].trim().to_string();

        let has_if_blocked = validate_optional_profile_fact(
            "core-entry-profile.tsv",
            line_number,
            "if_blocked",
            &if_blocked,
            &if_blocked_source_type,
            &if_blocked_source_ref,
        )?;
        if has_if_blocked {
            validate_if_blocked_text("core-entry-profile.tsv", line_number, &if_blocked)?;
        }
        let has_background_class = validate_optional_profile_fact(
            "core-entry-profile.tsv",
            line_number,
            "background_class",
            &background_class,
            &background_class_source_type,
            &background_class_source_ref,
        )?;
        if has_background_class && !BACKGROUND_CLASSES.contains(&background_class.as_str()) {
            return Err(format!(
                "core-entry-profile.tsv line {line_number}: invalid background_class enum {background_class}"
            )
            .into());
        }
        let mut dual_use = false;
        let mut has_dual_use_fact = false;
        if !dual_use_text.is_empty() {
            dual_use = match dual_use_text.as_str() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(format!(
                        "core-entry-profile.tsv line {line_number}: dual_use must be true or false"
                    )
                    .into());
                }
            };
            has_dual_use_fact = true;
            validate_fact_source(
                "core-entry-profile.tsv",
                line_number,
                "dual_use",
                &dual_use_source_type,
                &dual_use_source_ref,
            )?;
        } else if !dual_use_source_type.is_empty() || !dual_use_source_ref.is_empty() {
            return Err(format!(
                "core-entry-profile.tsv line {line_number}: source metadata without a dual_use fact"
            )
            .into());
        }
        if !has_if_blocked && !has_background_class && !has_dual_use_fact {
            return Err(format!(
                "core-entry-profile.tsv line {line_number}: row contains no additive facts"
            )
            .into());
        }
        output.push(CoreEntryProfileSpec {
            entry_name,
            if_blocked,
            if_blocked_source_type,
            if_blocked_source_ref,
            background_class,
            background_class_source_type,
            background_class_source_ref,
            dual_use,
            dual_use_source_type,
            dual_use_source_ref,
        });
    }
    Ok(output)
}

fn valid_icon_id(id: &str) -> bool {
    id.starts_with("brand/")
        && id.len() <= 160
        && id.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '/' | '-' | '_' | '.')
        })
}

fn load_pack_icon_ids(manifest_dir: &Path) -> Result<HashSet<String>, Box<dyn Error>> {
    let text = fs::read_to_string(
        manifest_dir
            .join("assets")
            .join("icons")
            .join("icons-manifest.tsv"),
    )?;
    let mut ids = HashSet::new();
    for (line_number, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let Some(id) = line.split('\t').next() else {
            return Err(format!("icons-manifest.tsv line {} is empty", line_number + 1).into());
        };
        ids.insert(id.to_string());
    }
    if ids.is_empty() {
        return Err("icons-manifest.tsv contains no icon ids".into());
    }
    Ok(ids)
}

fn validate_entry_icons(
    entries: &[EntrySpec],
    pack_icon_ids: &HashSet<String>,
) -> Result<(), Box<dyn Error>> {
    for entry in entries {
        if entry.icon.is_empty() {
            continue;
        }
        if !pack_icon_ids.contains(&entry.icon) {
            return Err(format!(
                "catalog entry {} references missing bundled icon {}",
                entry.name, entry.icon
            )
            .into());
        }
    }
    Ok(())
}

#[derive(Debug)]
struct CoreAliasSpec {
    alias: String,
    entry_name: String,
    platform: String,
}

fn parse_core_aliases(
    text: &str,
    entry_names: &HashSet<String>,
) -> Result<Vec<CoreAliasSpec>, Box<dyn Error>> {
    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    let mut per_entry = HashMap::<String, usize>::new();
    for (line_index, line) in text
        .lines()
        .enumerate()
        .skip(1)
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let line_number = line_index + 1;
        if line.contains('\r') {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: use LF line endings"
            )
            .into());
        }
        let c = line.split('\t').collect::<Vec<_>>();
        if c.len() != 3 {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: expected 3 columns, found {}",
                c.len()
            )
            .into());
        }
        let alias = c[0].trim().to_lowercase();
        let entry_name = normalize(c[1]);
        let platform = c[2].trim().to_lowercase();
        if alias.is_empty() || alias.len() > 120 || alias.chars().any(|ch| ch.is_control()) {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: invalid process alias"
            )
            .into());
        }
        if !entry_names.contains(&entry_name) {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: alias references missing entry {entry_name}"
            )
            .into());
        }
        if !matches!(platform.as_str(), "any" | "linux" | "windows" | "macos") {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: unsupported platform {platform}"
            )
            .into());
        }
        if !seen.insert(alias.clone()) {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: duplicate process alias {alias}"
            )
            .into());
        }
        let entry_alias_count = per_entry.entry(entry_name.clone()).or_insert(0);
        *entry_alias_count += 1;
        if *entry_alias_count > MAX_PROCESS_ALIASES_PER_ENTRY {
            return Err(format!(
                "core-process-aliases.tsv line {line_number}: entry {entry_name} exceeds the {MAX_PROCESS_ALIASES_PER_ENTRY}-alias-per-entry bound"
            )
            .into());
        }
        aliases.push(CoreAliasSpec {
            alias,
            entry_name,
            platform,
        });
        if aliases.len() > MAX_PROCESS_ALIASES {
            return Err(format!(
                "core-process-aliases.tsv exceeds the bounded {MAX_PROCESS_ALIASES}-alias table"
            )
            .into());
        }
    }
    Ok(aliases)
}

fn validate_port_note(file: &str, line_number: usize, text: &str) -> Result<(), Box<dyn Error>> {
    if text.is_empty()
        || text.chars().count() > MAX_PORT_NOTE_CHARS
        || text.chars().any(char::is_control)
    {
        return Err(format!(
            "{file} line {line_number}: note must be 1-{MAX_PORT_NOTE_CHARS} characters without control characters"
        )
        .into());
    }
    for word in FORBIDDEN_CORE_TEXT_WORDS {
        if contains_forbidden_core_word(text, word) {
            return Err(format!(
                "{file} line {line_number}: note contains forbidden verdict/marketing word {word}"
            )
            .into());
        }
    }
    let lower = text.to_lowercase();
    for phrase in [
        "you should",
        "you can",
        "you may",
        "if you want",
        "make sure",
        "be sure",
        "it is recommended",
        "we recommend",
    ] {
        if lower.contains(phrase) {
            return Err(
                format!("{file} line {line_number}: note must be factual, not advice").into(),
            );
        }
    }
    let first_word = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    if matches!(
        first_word,
        "use"
            | "enable"
            | "disable"
            | "allow"
            | "block"
            | "review"
            | "check"
            | "try"
            | "avoid"
            | "consider"
            | "choose"
            | "add"
            | "remove"
            | "turn"
    ) {
        return Err(format!("{file} line {line_number}: note must be factual, not advice").into());
    }
    Ok(())
}

fn parse_port_bool(
    file: &str,
    line_number: usize,
    field: &str,
    value: &str,
) -> Result<bool, Box<dyn Error>> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{file} line {line_number}: {field} must be true or false").into()),
    }
}

fn parse_port_metadata(text: &str) -> Result<Vec<CorePortMetadataSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "port-metadata.tsv",
        text,
        &[
            "port",
            "protocols",
            "purpose",
            "cleartext",
            "usually_internal",
            "note",
            "source_type",
            "source_ref",
        ],
    )?;
    if rows.len() > MAX_PORT_METADATA_ROWS {
        return Err(
            format!("port-metadata.tsv exceeds the {MAX_PORT_METADATA_ROWS}-row bound").into(),
        );
    }
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, columns) in rows {
        let port = columns[0].trim().parse::<u16>().map_err(|_| {
            format!(
                "port-metadata.tsv line {line_number}: port must be an integer from 1 through 65535"
            )
        })?;
        if port == 0 {
            return Err(format!(
                "port-metadata.tsv line {line_number}: port must be an integer from 1 through 65535"
            )
            .into());
        }
        let protocols = columns[1].trim().to_lowercase();
        if !PORT_PROTOCOLS.contains(&protocols.as_str()) {
            return Err(format!(
                "port-metadata.tsv line {line_number}: invalid protocols enum {protocols}"
            )
            .into());
        }
        let purpose = columns[2].trim().to_lowercase();
        if !PORT_PURPOSES.contains(&purpose.as_str()) {
            return Err(format!(
                "port-metadata.tsv line {line_number}: invalid purpose enum {purpose}"
            )
            .into());
        }
        let cleartext = parse_port_bool(
            "port-metadata.tsv",
            line_number,
            "cleartext",
            columns[3].trim(),
        )?;
        let usually_internal = parse_port_bool(
            "port-metadata.tsv",
            line_number,
            "usually_internal",
            columns[4].trim(),
        )?;
        let note = columns[5].trim().to_string();
        validate_port_note("port-metadata.tsv", line_number, &note)?;
        let source_type = columns[6].trim().to_lowercase();
        let source_ref = columns[7].trim().to_string();
        validate_fact_source(
            "port-metadata.tsv",
            line_number,
            "port-metadata",
            &source_type,
            &source_ref,
        )?;
        if !seen.insert(port) {
            return Err(format!(
                "port-metadata.tsv line {line_number}: duplicate port metadata row for port {port}"
            )
            .into());
        }
        output.push(CorePortMetadataSpec {
            port,
            protocols,
            purpose,
            cleartext,
            usually_internal,
            note,
            source_type,
            source_ref,
        });
    }
    Ok(output)
}

fn valid_homepage_url(value: &str) -> bool {
    value.chars().count() <= MAX_FACT_SOURCE_REF_CHARS
        && !value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        && value
            .strip_prefix("https://")
            .and_then(|rest| rest.split(['/', '?', '#']).next())
            .is_some_and(|host| !host.is_empty())
}

fn parse_publisher_profiles(text: &str) -> Result<Vec<CorePublisherProfileSpec>, Box<dyn Error>> {
    let rows = parse_exact_tsv_rows(
        "publisher-profile.tsv",
        text,
        &[
            "publisher_key",
            "canonical_name",
            "homepage_url",
            "domain_suffix",
            "purpose",
            "source_type",
            "source_ref",
        ],
    )?;
    if rows.len() > MAX_PUBLISHER_PROFILE_ROWS {
        return Err(format!(
            "publisher-profile.tsv exceeds the {MAX_PUBLISHER_PROFILE_ROWS}-row bound"
        )
        .into());
    }
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, columns) in rows {
        let publisher_key = columns[0].trim().to_string();
        if publisher_key.is_empty()
            || publisher_key.chars().count() > 120
            || publisher_key != snm_core::catalog_publisher::normalize_publisher_key(&publisher_key)
        {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: publisher_key is not normalized"
            )
            .into());
        }
        let canonical_name = columns[1].trim().to_string();
        let canonical_len = canonical_name.chars().count();
        if !(1..=160).contains(&canonical_len) || canonical_name.chars().any(char::is_control) {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: malformed canonical_name"
            )
            .into());
        }
        if snm_core::catalog_publisher::normalize_publisher_key(&canonical_name) != publisher_key {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: canonical_name does not normalize to publisher_key"
            )
            .into());
        }
        let homepage_url = columns[2].trim().to_string();
        if !valid_homepage_url(&homepage_url) {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: homepage_url must be a non-empty bounded https URL"
            )
            .into());
        }
        let domain_suffix = columns[3].trim().trim_end_matches('.').to_lowercase();
        let purpose = columns[4].trim().to_lowercase();
        let source_type = columns[5].trim().to_lowercase();
        let source_ref = columns[6].trim().to_string();
        if !valid_expected_domain_suffix(&domain_suffix) {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: malformed domain suffix {domain_suffix}"
            )
            .into());
        }
        if !EXPECTED_DOMAIN_PURPOSES.contains(&purpose.as_str()) {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: invalid purpose enum {purpose}"
            )
            .into());
        }
        if source_type != "official-doc" {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: publisher profiles require official-doc sources"
            )
            .into());
        }
        validate_fact_source(
            "publisher-profile.tsv",
            line_number,
            "publisher-profile",
            &source_type,
            &source_ref,
        )?;
        if !seen.insert(publisher_key.clone()) {
            return Err(format!(
                "publisher-profile.tsv line {line_number}: duplicate publisher profile {publisher_key}"
            )
            .into());
        }
        output.push(CorePublisherProfileSpec {
            publisher_key,
            canonical_name,
            homepage_url,
            domain_suffix,
            purpose,
            source_type,
            source_ref,
        });
    }
    Ok(output)
}

fn load_core_catalog(
    sources: &Path,
    pack_icon_ids: &HashSet<String>,
) -> Result<CoreCatalog, Box<dyn Error>> {
    let entries_text = fs::read_to_string(sources.join("core-entries.tsv"))?;
    let identifiers_text = fs::read_to_string(sources.join("core-identifiers.tsv"))?;
    let aliases_text = fs::read_to_string(sources.join("core-process-aliases.tsv"))?;
    let expected_domains_text = fs::read_to_string(sources.join("core-expected-domains.tsv"))?;
    let location_hints_text = fs::read_to_string(sources.join("core-location-hints.tsv"))?;
    let profiles_text = fs::read_to_string(sources.join("core-entry-profile.tsv"))?;
    let domain_tags_text = fs::read_to_string(sources.join("domain-purpose-tags.tsv"))?;
    let port_metadata_text = fs::read_to_string(sources.join("port-metadata.tsv"))?;
    let publisher_profiles_text = fs::read_to_string(sources.join("publisher-profile.tsv"))?;
    let relations_text = fs::read_to_string(sources.join("core-related.tsv"))?;
    let (entries, names) =
        parse_core_entries(&entries_text, &recorded_retrieval_date("core-entries.tsv"))?;
    validate_entry_icons(&entries, pack_icon_ids)?;
    let identifiers = parse_core_identifiers(&identifiers_text, &names)?;
    let aliases = parse_core_aliases(&aliases_text, &names)?;
    let expected_domains = parse_core_expected_domains(&expected_domains_text, &names)?;
    let location_hints = parse_core_location_hints(&location_hints_text, &names)?;
    let profiles = parse_core_entry_profiles(&profiles_text, &names)?;
    let domain_tags = parse_domain_purpose_tags(&domain_tags_text)?;
    let port_metadata = parse_port_metadata(&port_metadata_text)?;
    let publisher_profiles = parse_publisher_profiles(&publisher_profiles_text)?;
    let relations = parse_core_relations(&relations_text, &entries)?;
    validate_core_entries_have_identifiers(&entries, &identifiers)?;
    Ok(CoreCatalog {
        entries,
        identifiers,
        aliases,
        expected_domains,
        location_hints,
        profiles,
        domain_tags,
        port_metadata,
        publisher_profiles,
        relations,
    })
}

fn import_core_entries(
    conn: &Connection,
    sources: &Path,
    pack_icon_ids: &HashSet<String>,
) -> Result<CoreImportResult, Box<dyn Error>> {
    let catalog = load_core_catalog(sources, pack_icon_ids)?;
    let stats = CoreImportStats {
        entries: catalog.entries.len(),
        icon_mapped: catalog
            .entries
            .iter()
            .filter(|entry| !entry.icon.is_empty())
            .count(),
        aliases: catalog.aliases.len(),
        expected_domains: catalog.expected_domains.len(),
        location_hints: catalog.location_hints.len(),
        profiles: catalog.profiles.len(),
        domain_tags: catalog.domain_tags.len(),
        port_metadata: catalog.port_metadata.len(),
        publisher_profiles: catalog.publisher_profiles.len(),
        relations: catalog.relations.len(),
    };
    let mut entry_ids = HashMap::new();
    for entry in &catalog.entries {
        insert_entry(conn, entry, &[])?;
        entry_ids.insert(normalize(&entry.name), conn.last_insert_rowid());
    }
    for identifier in catalog.identifiers {
        let entry_id = *entry_ids.get(&identifier.entry_name).ok_or_else(|| {
            format!(
                "internal catalog error: missing inserted entry {}",
                identifier.entry_name
            )
        })?;
        conn.execute(
            "INSERT INTO identifier (entry_id,id_type,value,protocol,platform) VALUES (?1,?2,?3,NULLIF(?4,''),?5)",
            params![entry_id, identifier.id_type, identifier.value, identifier.protocol, identifier.platform],
        )?;
    }
    for alias in catalog.aliases {
        let entry_id = *entry_ids.get(&alias.entry_name).ok_or_else(|| {
            format!(
                "internal catalog error: missing inserted entry {}",
                alias.entry_name
            )
        })?;
        conn.execute(
            "INSERT INTO identifier (entry_id,id_type,value,protocol,platform) VALUES (?1,'process_alias',?2,'',?3)",
            params![entry_id, alias.alias, alias.platform],
        )?;
    }
    for expected in catalog.expected_domains {
        let entry_id = *entry_ids.get(&expected.entry_name).ok_or_else(|| {
            format!(
                "internal catalog error: missing inserted entry {}",
                expected.entry_name
            )
        })?;
        conn.execute(
            "INSERT INTO entry_expected_domains (entry_id,domain_suffix,purpose,source_type,source_ref) VALUES (?1,?2,?3,?4,?5)",
            params![
                entry_id,
                expected.domain_suffix,
                expected.purpose,
                expected.source_type,
                expected.source_ref
            ],
        )?;
    }
    for hint in catalog.location_hints {
        let entry_id = *entry_ids.get(&hint.entry_name).ok_or_else(|| {
            format!(
                "internal catalog error: missing inserted entry {}",
                hint.entry_name
            )
        })?;
        conn.execute(
            "INSERT INTO entry_location_hints (entry_id,os,install_folder,source_type,source_ref) VALUES (?1,?2,?3,?4,?5)",
            params![
                entry_id,
                hint.os,
                hint.install_folder,
                hint.source_type,
                hint.source_ref
            ],
        )?;
    }
    for profile in catalog.profiles {
        let entry_id = *entry_ids.get(&profile.entry_name).ok_or_else(|| {
            format!(
                "internal catalog error: missing inserted entry {}",
                profile.entry_name
            )
        })?;
        conn.execute(
            "INSERT INTO entry_profile (entry_id,if_blocked,if_blocked_source_type,if_blocked_source_ref,background_class,background_class_source_type,background_class_source_ref,dual_use,dual_use_source_type,dual_use_source_ref) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                entry_id,
                profile.if_blocked,
                profile.if_blocked_source_type,
                profile.if_blocked_source_ref,
                profile.background_class,
                profile.background_class_source_type,
                profile.background_class_source_ref,
                if profile.dual_use { 1 } else { 0 },
                profile.dual_use_source_type,
                profile.dual_use_source_ref
            ],
        )?;
    }
    for tag in catalog.domain_tags {
        conn.execute(
            "INSERT INTO domain_purpose_tags (domain_suffix,purpose,source_type,source_ref) VALUES (?1,?2,?3,?4)",
            params![
                tag.domain_suffix,
                tag.purpose,
                tag.source_type,
                tag.source_ref
            ],
        )?;
    }
    for port in catalog.port_metadata {
        conn.execute(
            "INSERT INTO port_metadata (port,protocols,purpose,cleartext,usually_internal,note,source_type,source_ref) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                port.port,
                port.protocols,
                port.purpose,
                if port.cleartext { 1 } else { 0 },
                if port.usually_internal { 1 } else { 0 },
                port.note,
                port.source_type,
                port.source_ref
            ],
        )?;
    }
    for profile in catalog.publisher_profiles {
        conn.execute(
            "INSERT INTO publisher_profile (publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                profile.publisher_key,
                profile.canonical_name,
                profile.homepage_url,
                profile.domain_suffix,
                profile.purpose,
                profile.source_type,
                profile.source_ref
            ],
        )?;
    }
    Ok(CoreImportResult {
        stats,
        relations: catalog.relations,
    })
}

fn import_iana(conn: &Connection, sources: &Path) -> Result<usize, Box<dyn Error>> {
    let path = sources.join("service-names-port-numbers.csv");
    let mut reader = csv::Reader::from_path(path)?;
    let mut count = 0;
    for record in reader.records() {
        let record = record?;
        let service = record.get(0).unwrap_or_default().trim();
        let port_text = record.get(1).unwrap_or_default().trim();
        let protocol = record.get(2).unwrap_or_default().trim().to_lowercase();
        if service.is_empty() || !matches!(protocol.as_str(), "tcp" | "udp" | "sctp" | "dccp") {
            continue;
        }
        let Ok(port) = port_text.parse::<u16>() else {
            continue;
        };
        let description = clean_text(record.get(3).unwrap_or_default());
        let summary = if description.is_empty() {
            format!("Registered {protocol} port {port}")
        } else {
            description.chars().take(200).collect::<String>()
        };
        let name = format!("{service}/{protocol}/{port}");
        let mut entry = entry_template(
            "port_service",
            "any",
            &name,
            "SRC-IANA",
            IANA_SOURCE_URL,
            "CC0 / public domain",
            "IANA Service Name and Port Number Registry",
        );
        entry.source_version = recorded_retrieval_date("service-names-port-numbers.csv");
        entry.display_name = service.into();
        entry.summary = summary;
        entry.description = description;
        entry.category = "networking".into();
        entry.homepage_url = IANA_SOURCE_URL.into();
        insert_entry(
            conn,
            &entry,
            &[("port", &port.to_string(), &protocol, "any")],
        )?;
        count += 1;
    }
    Ok(count)
}

fn import_microsoft_docs(conn: &Connection, sources: &Path) -> rusqlite::Result<usize> {
    let mut count = 0;
    count += import_microsoft_server_doc(
        conn,
        &fs::read_to_string(sources.join("microsoft-windows-server-services.md"))
            .unwrap_or_default(),
    )?;
    count += import_microsoft_iot_doc(
        conn,
        &fs::read_to_string(sources.join("microsoft-windows-iot-services.md")).unwrap_or_default(),
    )?;
    Ok(count)
}

fn import_microsoft_server_doc(conn: &Connection, text: &str) -> rusqlite::Result<usize> {
    let mut count = 0;
    let mut heading = String::new();
    let mut fields: HashMap<String, String> = HashMap::new();
    let flush = |conn: &Connection,
                 heading: &str,
                 fields: &mut HashMap<String, String>|
     -> rusqlite::Result<bool> {
        let service = fields
            .get("service name")
            .cloned()
            .unwrap_or_else(|| extract_parenthetical(heading));
        if service.is_empty() {
            fields.clear();
            return Ok(false);
        }
        let heading_service = extract_parenthetical(heading);
        let display_service = if heading_service.eq_ignore_ascii_case(&service) {
            heading_service
        } else {
            service.clone()
        };
        let display = clean_markdown(&heading.replace(&format!("({display_service})"), ""));
        let description = clean_markdown(
            fields
                .get("description")
                .map(String::as_str)
                .unwrap_or_default(),
        );
        let mut entry = entry_template(
            "os_service",
            "windows",
            &service,
            "SRC-MSDOCS",
            MSDOC_SERVER_URL,
            "CC BY 4.0",
            "Microsoft Learn / Microsoft",
        );
        entry.source_version = recorded_retrieval_date("microsoft-windows-server-services.md");
        entry.display_name = if display.is_empty() {
            service.clone()
        } else {
            display
        };
        entry.summary = description.chars().take(200).collect();
        entry.description = description;
        entry.publisher = "Microsoft".into();
        entry.category = "operating-system".into();
        entry.homepage_url = MSDOC_SERVER_URL.into();
        entry.os_versions =
            "Windows Server 2016+; guidance also reflected in later Server releases".into();
        entry.default_startup = clean_markdown(
            fields
                .get("startup type")
                .map(String::as_str)
                .unwrap_or_default(),
        );
        entry.recommendation = clean_markdown(
            fields
                .get("recommendation")
                .map(String::as_str)
                .unwrap_or_default(),
        );
        insert_entry(conn, &entry, &[("win_service", &service, "", "windows")])?;
        fields.clear();
        Ok(true)
    };

    for line in text.lines() {
        if let Some(title) = line.strip_prefix("### ") {
            if flush(conn, &heading, &mut fields)? {
                count += 1;
            }
            heading = title.trim().to_string();
        } else if line.starts_with("| **") {
            let parts = line.split('|').collect::<Vec<_>>();
            if parts.len() >= 4 {
                let key = clean_markdown(parts[1]).to_lowercase();
                let value = parts[2].trim().to_string();
                fields.insert(key, value);
            }
        }
    }
    if flush(conn, &heading, &mut fields)? {
        count += 1;
    }
    Ok(count)
}

fn import_microsoft_iot_doc(conn: &Connection, text: &str) -> rusqlite::Result<usize> {
    let mut count = 0;
    for line in text.lines().filter(|line| line.starts_with("| **")) {
        let parts = line.split('|').map(str::trim).collect::<Vec<_>>();
        if parts.len() < 6 {
            continue;
        }
        let first = clean_markdown(parts[1]);
        let service = extract_parenthetical(&first);
        if service.is_empty() {
            continue;
        }
        let display = clean_markdown(&first.replace(&format!("({service})"), ""));
        let startup = clean_markdown(parts[2]);
        let recommendation = clean_recommendation(parts[3]);
        let description = clean_markdown(parts[4]);
        let mut entry = entry_template(
            "os_service",
            "windows",
            &service,
            "SRC-MSDOCS",
            MSDOC_IOT_URL,
            "CC BY 4.0",
            "Microsoft Learn / Microsoft",
        );
        entry.source_version = recorded_retrieval_date("microsoft-windows-iot-services.md");
        entry.display_name = if display.is_empty() {
            service.clone()
        } else {
            display
        };
        entry.summary = description.chars().take(200).collect();
        entry.description = description;
        entry.publisher = "Microsoft".into();
        entry.category = "operating-system".into();
        entry.homepage_url = MSDOC_IOT_URL.into();
        entry.os_versions = "Windows 10/11 IoT Enterprise".into();
        entry.default_startup = startup;
        entry.recommendation = recommendation;
        insert_entry(conn, &entry, &[("win_service", &service, "", "windows")])?;
        count += 1;
    }
    Ok(count)
}

fn import_windows_local(conn: &Connection, sources: &Path) -> rusqlite::Result<usize> {
    let path = sources.join("windows-services-collected.json");
    if !path.exists() {
        return Ok(0);
    }
    let text = fs::read_to_string(path).unwrap_or_default();
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Ok(0);
    };
    let rows = json.as_array().cloned().unwrap_or_default();
    let mut seen = HashSet::new();
    let mut count = 0;
    for row in rows {
        let service = row
            .get("service_name")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .trim();
        if service.is_empty() || !seen.insert(service.to_lowercase()) {
            continue;
        }
        let display = row
            .get("display_name")
            .and_then(|value| value.as_str())
            .unwrap_or(service);
        let build = row
            .get("os_build")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown");
        let version = row
            .get("os_version")
            .and_then(|value| value.as_str())
            .unwrap_or("Windows");
        let startup = row
            .get("startup_type")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        let mut entry = entry_template(
            "os_service",
            "windows",
            service,
            "SRC-WIN-LOCAL",
            "local:collect-windows-services.ps1",
            "Project-collected identifiers",
            "Collected by the project from a clean Windows installation; descriptions are intentionally read live rather than redistributed",
        );
        entry.display_name = display.into();
        entry.publisher = "Microsoft".into();
        entry.category = "operating-system".into();
        entry.os_versions = format!("{version} build {build}");
        entry.default_startup = startup.into();
        entry.source_version = format!("Windows build {build}");
        insert_entry(conn, &entry, &[("win_service", service, "", "windows")])?;
        count += 1;
    }
    Ok(count)
}

fn import_macos_local(conn: &Connection, sources: &Path) -> rusqlite::Result<usize> {
    let path = sources.join("macos-services-collected.jsonl");
    if !path.exists() {
        return Ok(0);
    }
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut seen = HashSet::new();
    let mut count = 0;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(row) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let label = row
            .get("label")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .trim();
        if label.is_empty() || !seen.insert(label.to_string()) {
            continue;
        }
        let program = row
            .get("program")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        let build = row
            .get("os_build")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown");
        let version = row
            .get("os_version")
            .and_then(|value| value.as_str())
            .unwrap_or("macOS");
        let mut entry = entry_template(
            "os_service",
            "macos",
            label,
            "SRC-MAC-LOCAL",
            "local:collect-macos-services.sh",
            "Project-collected identifiers",
            "Collected by the project from a clean macOS installation; Apple description text is not redistributed",
        );
        entry.display_name = label.rsplit('.').next().unwrap_or(label).into();
        entry.publisher = "Apple".into();
        entry.category = "operating-system".into();
        entry.os_versions = format!("macOS {version} build {build}");
        entry.source_version = format!("macOS build {build}");
        let exe_name = Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let mut identifiers = vec![("launchd_label", label, "", "macos")];
        if !exe_name.is_empty() {
            identifiers.push(("exe_name", exe_name, "", "macos"));
        }
        if !program.is_empty()
            && snm_core::catalog_path::is_protected_catalog_exe_path(
                "macos",
                &snm_core::catalog_path::normalize_catalog_exe_path("macos", program),
            )
        {
            identifiers.push(("exe_path", program, "", "macos"));
        }
        insert_entry(conn, &entry, &identifiers)?;
        count += 1;
    }
    Ok(count)
}

fn import_v2fly(
    conn: &Connection,
    sources: &Path,
    pack_icon_ids: &HashSet<String>,
) -> Result<usize, Box<dyn Error>> {
    let file = fs::File::open(sources.join("v2fly-domain-list-community-master.zip"))?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut files: HashMap<String, String> = HashMap::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        if !name.starts_with("domain-list-community-master/data/")
            || name.ends_with('/')
            || name.rsplit('/').count() != 0 && false
        {
            continue;
        }
        if name.matches('/').count() != 2 {
            continue;
        }
        let mut text = String::new();
        entry.read_to_string(&mut text)?;
        let key = name.rsplit('/').next().unwrap_or_default().to_string();
        files.insert(key, text);
    }

    let mut count = 0;
    let keys = files.keys().cloned().collect::<Vec<_>>();
    for key in keys {
        let mut visiting = HashSet::new();
        let domains = resolve_v2fly_domains(&key, &files, &mut visiting);
        if domains.is_empty() {
            continue;
        }
        let display = humanize_name(&key);
        let mut entry = entry_template(
            "cloud_app",
            "any",
            &key,
            "SRC-V2FLY",
            V2FLY_URL,
            "MIT",
            "v2fly domain-list-community contributors",
        );
        entry.source_version = recorded_retrieval_date("v2fly-domain-list-community-master.zip");
        entry.display_name = display.clone();
        entry.summary = format!(
            "Domains associated with {display} in the v2fly domain-list-community dataset."
        );
        entry.description = entry.summary.clone();
        entry.publisher = display.clone();
        entry.category = if key.starts_with("category-") {
            "category"
        } else {
            "cloud-service"
        }
        .into();
        entry.homepage_url = format!("{V2FLY_URL}/blob/master/data/{key}");
        let brand_key = key
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric())
            .collect::<String>()
            .to_lowercase();
        let brand_icon = format!("brand/{brand_key}");
        if pack_icon_ids.contains(&brand_icon) {
            entry.icon = brand_icon;
        }
        let identifiers = domains
            .into_iter()
            .take(500)
            .map(|(domain, exact)| {
                (
                    if exact { "domain" } else { "domain_suffix" },
                    domain,
                    "",
                    "any",
                )
            })
            .collect::<Vec<_>>();
        let identifier_refs = identifiers
            .iter()
            .map(|(a, b, c, d)| (*a, b.as_str(), *c, *d))
            .collect::<Vec<_>>();
        insert_entry(conn, &entry, &identifier_refs)?;
        count += 1;
    }
    Ok(count)
}

fn resolve_v2fly_domains(
    key: &str,
    files: &HashMap<String, String>,
    visiting: &mut HashSet<String>,
) -> Vec<(String, bool)> {
    if !visiting.insert(key.to_string()) {
        return Vec::new();
    }
    let mut output = Vec::new();
    if let Some(text) = files.get(key) {
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            if let Some(include) = line.strip_prefix("include:") {
                let include = include.split_whitespace().next().unwrap_or_default();
                output.extend(resolve_v2fly_domains(include, files, visiting));
                continue;
            }
            if line.starts_with("regexp:") || line.starts_with("keyword:") {
                continue;
            }
            let exact = line.starts_with("full:");
            let value = line
                .strip_prefix("full:")
                .unwrap_or(line)
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches('.')
                .to_lowercase();
            if is_plausible_domain(&value) {
                output.push((value, exact));
            }
        }
    }
    visiting.remove(key);
    output.sort();
    output.dedup();
    output
}

fn import_wikipedia_services(conn: &Connection, sources: &Path) -> rusqlite::Result<usize> {
    let html =
        fs::read_to_string(sources.join("wikipedia-windows-components.html")).unwrap_or_default();
    let Some(start) = html.find("<h2 id=\"Services\">") else {
        return Ok(0);
    };
    let end = html[start + 1..]
        .find("<h2")
        .map(|index| start + 1 + index)
        .unwrap_or(html.len());
    let section = &html[start..end];
    let mut count = 0;
    for row in html_rows(section) {
        let cells = html_cells(&row);
        if cells.len() < 4 || cells[0].eq_ignore_ascii_case("display name") {
            continue;
        }
        let display = clean_html_text(&cells[0]);
        let service = clean_html_text(&cells[1]);
        let description = clean_html_text(&cells[2]);
        let introduced = clean_html_text(&cells[3]);
        if display.is_empty() || service.is_empty() || service.len() > 80 || service.contains(' ') {
            continue;
        }
        let mut entry = entry_template(
            "os_service",
            "windows",
            &service,
            "SRC-WIKI",
            WIKIPEDIA_URL,
            "CC BY-SA 4.0",
            "Wikipedia contributors, List of Microsoft Windows components",
        );
        entry.source_version = recorded_retrieval_date("wikipedia-windows-components.html");
        entry.display_name = display;
        entry.summary = description.chars().take(200).collect();
        entry.description = description;
        entry.publisher = "Microsoft".into();
        entry.category = "operating-system".into();
        entry.homepage_url = WIKIPEDIA_URL.into();
        entry.os_versions = introduced;
        insert_entry(conn, &entry, &[("win_service", &service, "", "windows")])?;
        count += 1;
    }
    Ok(count)
}

#[derive(Debug, Default)]
struct RelationReport {
    manual_rows: usize,
    automatic_rows: usize,
    automatic_linked_processes: usize,
    automatic_exact_processes: usize,
    automatic_first_word_processes: usize,
    skipped: Vec<String>,
    no_candidate_processes: usize,
}

struct RelationEntryRow {
    id: i64,
    kind: String,
    name: String,
    homepage_url: String,
}

fn load_relation_entries(conn: &Connection) -> rusqlite::Result<Vec<RelationEntryRow>> {
    let mut stmt =
        conn.prepare("SELECT id,kind,name,COALESCE(homepage_url,'') FROM entry ORDER BY id")?;
    let rows = stmt.query_map([], |row| {
        Ok(RelationEntryRow {
            id: row.get(0)?,
            kind: row.get(1)?,
            name: row.get(2)?,
            homepage_url: row.get(3)?,
        })
    })?;
    rows.collect()
}

fn load_relation_domain_suffixes(conn: &Connection) -> rusqlite::Result<HashMap<i64, Vec<String>>> {
    let mut stmt = conn.prepare(
        "SELECT i.entry_id,i.value FROM identifier i
         JOIN entry e ON e.id=i.entry_id
         WHERE e.kind='cloud_app' AND i.id_type='domain_suffix'
         ORDER BY i.entry_id,i.value",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut output: HashMap<i64, Vec<String>> = HashMap::new();
    for row in rows {
        let (entry_id, value) = row?;
        output.entry(entry_id).or_default().push(value);
    }
    Ok(output)
}

fn relation_name_key(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(|ch| ch.to_lowercase())
        .collect()
}

fn first_relation_word(value: &str) -> String {
    let mut output = String::new();
    for ch in value.chars() {
        if ch.is_alphanumeric() {
            output.extend(ch.to_lowercase());
        } else if !output.is_empty() {
            break;
        }
    }
    output
}

fn homepage_host(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('.').to_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = trimmed
        .rsplit_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed.as_str());
    let without_auth = without_scheme
        .rsplit_once('@')
        .map(|(_, rest)| rest)
        .unwrap_or(without_scheme);
    let host_port = without_auth
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if host_port.starts_with('[') {
        return String::new();
    }
    let host = host_port
        .split_once(':')
        .map(|(host, _)| host)
        .unwrap_or(host_port)
        .trim_end_matches('.');
    if is_plausible_domain(host) {
        host.to_string()
    } else {
        String::new()
    }
}

fn host_matches_domain_suffix(host: &str, suffix: &str) -> bool {
    let suffix = suffix.trim().trim_end_matches('.').to_lowercase();
    !suffix.is_empty()
        && (host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix.as_str())
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'))
}

fn relation_matches_same_logical_entry(matches: &[&RelationEntryRow]) -> bool {
    let Some(first) = matches.first() else {
        return false;
    };
    let name = normalize(&first.name);
    matches.iter().all(|entry| normalize(&entry.name) == name)
}

fn add_catalog_relations(
    conn: &Connection,
    curated: &[CoreRelationSpec],
) -> Result<RelationReport, Box<dyn Error>> {
    let entries = load_relation_entries(conn)?;
    let suffixes = load_relation_domain_suffixes(conn)?;
    let mut entries_by_name: HashMap<String, Vec<&RelationEntryRow>> = HashMap::new();
    let mut cloud_by_key: HashMap<String, Vec<&RelationEntryRow>> = HashMap::new();
    for entry in &entries {
        entries_by_name
            .entry(normalize(&entry.name))
            .or_default()
            .push(entry);
        if entry.kind == "cloud_app" {
            cloud_by_key
                .entry(relation_name_key(&entry.name))
                .or_default()
                .push(entry);
        }
    }

    let mut report = RelationReport::default();
    let mut seen = HashSet::new();
    let mut related_stmt =
        conn.prepare("SELECT entry_id,related_entry_id,relation FROM related")?;
    let related_rows = related_stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(1)?,
        ))
    })?;
    for row in related_rows {
        seen.insert(row?);
    }

    for relation in curated {
        let Some(sources) = entries_by_name.get(&relation.entry_name) else {
            return Err(format!(
                "core-related.tsv: relation source references missing entry {}",
                relation.entry_name
            )
            .into());
        };
        let Some(targets) = entries_by_name.get(&relation.related_entry_name) else {
            return Err(format!(
                "core-related.tsv: relation target references missing entry {}",
                relation.related_entry_name
            )
            .into());
        };
        if relation.relation == "uses_domains" {
            if let Some(target) = targets.iter().find(|target| target.kind != "cloud_app") {
                return Err(format!(
                    "core-related.tsv: uses_domains target {} is a {} entry, not a domain entry",
                    relation.related_entry_name, target.kind
                )
                .into());
            }
            if sources.iter().any(|source| source.kind != "process") {
                return Err(format!(
                    "core-related.tsv: uses_domains source {} is not exclusively a process entry",
                    relation.entry_name
                )
                .into());
            }
        }
        for source in sources {
            for target in targets {
                if source.id == target.id {
                    return Err(format!(
                        "core-related.tsv: self relation for {}",
                        relation.entry_name
                    )
                    .into());
                }
                let key = (source.id, relation.relation.clone(), target.id);
                if !seen.insert(key) {
                    return Err(format!(
                        "core-related.tsv: duplicate relation pair {} {} {}",
                        relation.entry_name, relation.relation, relation.related_entry_name
                    )
                    .into());
                }
                conn.execute(
                    "INSERT INTO related (entry_id,related_entry_id,relation) VALUES (?1,?2,?3)",
                    params![source.id, target.id, relation.relation],
                )?;
                report.manual_rows += 1;
            }
        }
    }

    let mut processes = entries
        .iter()
        .filter(|entry| entry.kind == "process")
        .collect::<Vec<_>>();
    processes.sort_by(|left, right| {
        normalize(&left.name)
            .cmp(&normalize(&right.name))
            .then(left.id.cmp(&right.id))
    });
    let mut linked_processes = HashSet::new();
    let mut exact_processes = HashSet::new();
    let mut first_word_processes = HashSet::new();
    for process in processes {
        let process_key = relation_name_key(&process.name);
        let exact_matches = cloud_by_key.get(&process_key);
        if exact_matches.is_some_and(|matches| {
            matches.len() > 1 && !relation_matches_same_logical_entry(matches)
        }) {
            let names = exact_matches
                .map(|matches| {
                    matches
                        .iter()
                        .map(|entry| entry.name.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            report.skipped.push(format!(
                "{}: exact-name domain candidates are ambiguous ({names})",
                process.name
            ));
            continue;
        }
        let (targets, exact_match) = if let Some(matches) = exact_matches
            && !matches.is_empty()
        {
            (matches.to_vec(), true)
        } else {
            let first_word = first_relation_word(&process.name);
            let first_matches = if first_word.is_empty() {
                None
            } else {
                cloud_by_key.get(&first_word)
            };
            let Some(matches) = first_matches else {
                report.no_candidate_processes += 1;
                continue;
            };
            if matches.len() > 1 && !relation_matches_same_logical_entry(matches) {
                let names = matches
                    .iter()
                    .map(|entry| entry.name.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                report.skipped.push(format!(
                    "{}: first-word domain candidates are ambiguous ({names})",
                    process.name
                ));
                continue;
            }
            if matches.is_empty() {
                report.no_candidate_processes += 1;
                continue;
            }
            let candidate_name = &matches[0].name;
            let host = homepage_host(&process.homepage_url);
            if host.is_empty() {
                report.skipped.push(format!(
                    "{} -> {}: process homepage has no usable host",
                    process.name, candidate_name
                ));
                continue;
            }
            let mut candidate_suffixes = Vec::new();
            for candidate in matches {
                if let Some(values) = suffixes.get(&candidate.id) {
                    candidate_suffixes.extend(values.iter().cloned());
                }
            }
            candidate_suffixes.sort();
            candidate_suffixes.dedup();
            if candidate_suffixes.is_empty() {
                report.skipped.push(format!(
                    "{} -> {}: domain entry has no domain_suffix identifiers",
                    process.name, candidate_name
                ));
                continue;
            }
            if !candidate_suffixes
                .iter()
                .any(|suffix| host_matches_domain_suffix(&host, suffix))
            {
                report.skipped.push(format!(
                    "{} -> {}: homepage host {host} is not equal to or below a domain suffix",
                    process.name, candidate_name
                ));
                continue;
            }
            (matches.to_vec(), false)
        };

        for target in targets {
            let key = (process.id, "uses_domains".to_string(), target.id);
            if seen.insert(key) {
                conn.execute(
                    "INSERT INTO related (entry_id,related_entry_id,relation) VALUES (?1,?2,'uses_domains')",
                    params![process.id, target.id],
                )?;
                report.automatic_rows += 1;
            } else {
                report.skipped.push(format!(
                    "{} -> {}: duplicate uses_domains pair skipped",
                    process.name, target.name
                ));
            }
        }
        linked_processes.insert(process.id);
        if exact_match {
            exact_processes.insert(process.id);
        } else {
            first_word_processes.insert(process.id);
        }
    }
    report.automatic_linked_processes = linked_processes.len();
    report.automatic_exact_processes = exact_processes.len();
    report.automatic_first_word_processes = first_word_processes.len();
    Ok(report)
}

#[derive(Debug, Clone)]
struct BulkEntryInput {
    source_id: String,
    source_record: String,
    kind: String,
    platform: String,
    name: String,
    display_name: String,
    publisher: String,
    category: String,
    homepage_url: String,
    source_url: String,
    source_version: String,
    licence: String,
    attribution: String,
}

#[derive(Debug, Clone)]
struct BulkIdentifierInput {
    source_id: String,
    source_record: String,
    id_type: String,
    value: String,
    protocol: String,
    platform: String,
}

#[derive(Default, Debug)]
struct BulkImportReport {
    candidates: usize,
    imported: usize,
    skipped: Vec<String>,
}

#[derive(Default)]
struct ProjectCollisionState {
    names: HashSet<String>,
    display_names: HashSet<String>,
    identifiers: HashSet<(String, String)>,
}

const BULK_ENTRY_HEADER: &str = "source_id\tsource_record\tkind\tplatform\tname\tdisplay_name\tpublisher\tcategory\thomepage_url\tsource_url\tsource_version\tlicence\tattribution";
const BULK_IDENTIFIER_HEADER: &str = "source_id\tsource_record\tid_type\tvalue\tprotocol\tplatform";

fn load_project_collision_state(conn: &Connection) -> rusqlite::Result<ProjectCollisionState> {
    let mut state = ProjectCollisionState::default();
    {
        let mut stmt = conn.prepare(
            "SELECT name,COALESCE(display_name,'') FROM entry WHERE source_id='SRC-PROJECT'",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (name, display_name) = row?;
            state.names.insert(normalize(&name));
            let display_key = normalize_bulk_display_key(&display_name);
            if !display_key.is_empty() {
                state.display_names.insert(display_key);
            }
        }
    }
    {
        let mut stmt = conn.prepare(
            "SELECT i.id_type,i.value FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-PROJECT'",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id_type, value) = row?;
            state.identifiers.insert((id_type, value));
        }
    }
    Ok(state)
}

fn normalize_bulk_display_key(value: &str) -> String {
    value
        .trim()
        .to_lowercase()
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .collect()
}

fn bulk_display_summary(platform: &str, category: &str) -> String {
    let platform_label = match platform {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        "freebsd" => "FreeBSD",
        _ => "Cross-platform",
    };
    format!(
        "{} {} application",
        platform_label,
        category.replace('-', " ")
    )
}

fn bulk_description(display_name: &str, category: &str, publisher: &str) -> String {
    format!("{display_name} is {category} software published by {publisher}.")
}

fn parse_bulk_entries(text: &str) -> Result<Vec<BulkEntryInput>, Box<dyn Error>> {
    let mut lines = text.lines();
    if lines.next() != Some(BULK_ENTRY_HEADER) {
        return Err("bulk-import-entries.tsv has an unexpected header".into());
    }
    let mut entries = Vec::new();
    for (line_index, line) in lines
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let line_number = line_index + 2;
        if line.contains('\r') {
            return Err(
                format!("bulk-import-entries.tsv line {line_number}: use LF line endings").into(),
            );
        }
        let c = line.split('\t').collect::<Vec<_>>();
        if c.len() != 13 {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: expected 13 columns, found {}",
                c.len()
            )
            .into());
        }
        let entry = BulkEntryInput {
            source_id: c[0].into(),
            source_record: c[1].into(),
            kind: c[2].into(),
            platform: c[3].into(),
            name: c[4].into(),
            display_name: c[5].into(),
            publisher: c[6].into(),
            category: c[7].into(),
            homepage_url: c[8].into(),
            source_url: c[9].into(),
            source_version: c[10].into(),
            licence: c[11].into(),
            attribution: c[12].into(),
        };
        for (value, label) in [
            (&entry.source_id, "source_id"),
            (&entry.source_record, "source_record"),
            (&entry.kind, "kind"),
            (&entry.platform, "platform"),
            (&entry.name, "name"),
            (&entry.display_name, "display_name"),
            (&entry.publisher, "publisher"),
            (&entry.category, "category"),
            (&entry.homepage_url, "homepage_url"),
            (&entry.source_url, "source_url"),
            (&entry.source_version, "source_version"),
            (&entry.licence, "licence"),
            (&entry.attribution, "attribution"),
        ] {
            if value.trim().is_empty() {
                return Err(
                    format!("bulk-import-entries.tsv line {line_number}: empty {label}").into(),
                );
            }
        }
        if entry.source_id != "SRC-WINGET" {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: unsupported bulk source {}",
                entry.source_id
            )
            .into());
        }
        if entry.kind != "process" {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: unsupported bulk kind {}",
                entry.kind
            )
            .into());
        }
        if entry.platform != "windows" {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: unsupported bulk platform {}",
                entry.platform
            )
            .into());
        }
        let normalized_name = normalize(&entry.name);
        if normalized_name != entry.name
            || !normalized_name
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric)
            || !normalized_name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: invalid machine entry name {}",
                entry.name
            )
            .into());
        }
        if !CORE_CATEGORY_VOCABULARY.contains(&entry.category.as_str()) {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: unknown category {}",
                entry.category
            )
            .into());
        }
        if !entry
            .homepage_url
            .to_ascii_lowercase()
            .starts_with("https://")
        {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: homepage must use https"
            )
            .into());
        }
        if !entry
            .source_url
            .to_ascii_lowercase()
            .starts_with("https://")
        {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: source URL must use https"
            )
            .into());
        }
        if entry.licence != "MIT" {
            return Err(format!(
                "bulk-import-entries.tsv line {line_number}: unsupported bulk licence {}",
                entry.licence
            )
            .into());
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_bulk_identifiers(text: &str) -> Result<Vec<BulkIdentifierInput>, Box<dyn Error>> {
    let mut lines = text.lines();
    if lines.next() != Some(BULK_IDENTIFIER_HEADER) {
        return Err("bulk-import-identifiers.tsv has an unexpected header".into());
    }
    let mut identifiers = Vec::new();
    for (line_index, line) in lines
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let line_number = line_index + 2;
        if line.contains('\r') {
            return Err(format!(
                "bulk-import-identifiers.tsv line {line_number}: use LF line endings"
            )
            .into());
        }
        let c = line.split('\t').collect::<Vec<_>>();
        if c.len() != 6 {
            return Err(format!(
                "bulk-import-identifiers.tsv line {line_number}: expected 6 columns, found {}",
                c.len()
            )
            .into());
        }
        let identifier = BulkIdentifierInput {
            source_id: c[0].into(),
            source_record: c[1].into(),
            id_type: c[2].into(),
            value: c[3].into(),
            protocol: c[4].into(),
            platform: c[5].into(),
        };
        for (value, label) in [
            (&identifier.source_id, "source_id"),
            (&identifier.source_record, "source_record"),
            (&identifier.id_type, "id_type"),
            (&identifier.value, "value"),
            (&identifier.platform, "platform"),
        ] {
            if value.trim().is_empty() {
                return Err(format!(
                    "bulk-import-identifiers.tsv line {line_number}: empty {label}"
                )
                .into());
            }
        }
        if identifier.source_id != "SRC-WINGET" {
            return Err(format!(
                "bulk-import-identifiers.tsv line {line_number}: unsupported bulk source {}",
                identifier.source_id
            )
            .into());
        }
        if !matches!(identifier.id_type.as_str(), "exe_name" | "winget_package") {
            return Err(format!(
                "bulk-import-identifiers.tsv line {line_number}: unsupported identifier type {}",
                identifier.id_type
            )
            .into());
        }
        if identifier.platform != "windows" {
            return Err(format!(
                "bulk-import-identifiers.tsv line {line_number}: unsupported identifier platform {}",
                identifier.platform
            )
            .into());
        }
        if identifier.id_type == "winget_package" && identifier.value != identifier.source_record {
            return Err(format!(
                "bulk-import-identifiers.tsv line {line_number}: winget_package provenance must equal source_record"
            )
            .into());
        }
        if identifier.id_type == "exe_name" {
            let normalized = normalize_identifier_for_platform(
                &identifier.id_type,
                &identifier.value,
                &identifier.platform,
            );
            if !normalized.ends_with(".exe")
                || normalized.contains('/')
                || normalized.contains('\\')
            {
                return Err(format!(
                    "bulk-import-identifiers.tsv line {line_number}: exe_name must be a Windows executable file name"
                )
                .into());
            }
        }
        identifiers.push(identifier);
    }
    Ok(identifiers)
}

fn load_bulk_catalog(
    sources: &Path,
) -> Result<(Vec<BulkEntryInput>, Vec<BulkIdentifierInput>), Box<dyn Error>> {
    let entries = parse_bulk_entries(&fs::read_to_string(
        sources.join("bulk-import-entries.tsv"),
    )?)?;
    let identifiers = parse_bulk_identifiers(&fs::read_to_string(
        sources.join("bulk-import-identifiers.tsv"),
    )?)?;
    let mut names = HashSet::new();
    let mut display_names = HashSet::new();
    let mut records = HashSet::new();
    for entry in &entries {
        if !names.insert(normalize(&entry.name)) {
            return Err(format!("duplicate bulk entry name {}", entry.name).into());
        }
        let display_key = normalize_bulk_display_key(&entry.display_name);
        if !display_names.insert(display_key) {
            return Err(format!("duplicate bulk display name {}", entry.display_name).into());
        }
        if !records.insert((entry.source_id.clone(), entry.source_record.clone())) {
            return Err(format!("duplicate bulk source record {}", entry.source_record).into());
        }
    }
    let mut seen_identifiers = HashSet::new();
    for identifier in &identifiers {
        if !records.contains(&(
            identifier.source_id.clone(),
            identifier.source_record.clone(),
        )) {
            return Err(format!(
                "bulk identifier references unknown source record {}",
                identifier.source_record
            )
            .into());
        }
        let normalized = normalize_identifier_for_platform(
            &identifier.id_type,
            &identifier.value,
            &identifier.platform,
        );
        let key = (
            identifier.source_id.clone(),
            identifier.id_type.clone(),
            normalized,
            identifier.platform.clone(),
        );
        if !seen_identifiers.insert(key) {
            return Err(format!(
                "duplicate bulk {} identifier {}",
                identifier.id_type, identifier.value
            )
            .into());
        }
    }
    for entry in &entries {
        let row_identifiers = identifiers.iter().filter(|identifier| {
            identifier.source_id == entry.source_id
                && identifier.source_record == entry.source_record
        });
        let mut exe_count = 0usize;
        let mut package_count = 0usize;
        for identifier in row_identifiers {
            match identifier.id_type.as_str() {
                "exe_name" => exe_count += 1,
                "winget_package" => package_count += 1,
                _ => {}
            }
        }
        if exe_count == 0 {
            return Err(format!(
                "bulk entry {} has no explicit executable identifier",
                entry.source_record
            )
            .into());
        }
        if package_count != 1 {
            return Err(format!(
                "bulk entry {} must have exactly one winget_package provenance identifier",
                entry.source_record
            )
            .into());
        }
    }
    Ok((entries, identifiers))
}

fn project_collision_reason(
    state: &ProjectCollisionState,
    entry: &BulkEntryInput,
    identifiers: &[&BulkIdentifierInput],
) -> Option<String> {
    let normalized_name = normalize(&entry.name);
    if state.names.contains(&normalized_name) {
        return Some(format!(
            "{} ({}) skipped because SRC-PROJECT already owns entry name {}",
            entry.source_record, entry.display_name, normalized_name
        ));
    }
    let display_key = normalize_bulk_display_key(&entry.display_name);
    if state.display_names.contains(&display_key) {
        return Some(format!(
            "{} ({}) skipped because SRC-PROJECT already owns display name {}",
            entry.source_record, entry.display_name, entry.display_name
        ));
    }
    for identifier in identifiers {
        if identifier.id_type == "winget_package" {
            continue;
        }
        let normalized = normalize_identifier_for_platform(
            &identifier.id_type,
            &identifier.value,
            &identifier.platform,
        );
        if state
            .identifiers
            .contains(&(identifier.id_type.clone(), normalized.clone()))
        {
            return Some(format!(
                "{} ({}) skipped because SRC-PROJECT already owns {} identifier {}",
                entry.source_record, entry.display_name, identifier.id_type, normalized
            ));
        }
    }
    None
}

fn import_bulk_entries(
    conn: &Connection,
    sources: &Path,
) -> Result<BulkImportReport, Box<dyn Error>> {
    let (entries, identifiers) = load_bulk_catalog(sources)?;
    let project = load_project_collision_state(conn)?;
    let mut report = BulkImportReport {
        candidates: entries.len(),
        ..BulkImportReport::default()
    };
    for input in entries {
        let row_identifiers = identifiers
            .iter()
            .filter(|identifier| {
                identifier.source_id == input.source_id
                    && identifier.source_record == input.source_record
            })
            .collect::<Vec<_>>();
        if let Some(reason) = project_collision_reason(&project, &input, &row_identifiers) {
            report.skipped.push(reason);
            continue;
        }
        let entry = EntrySpec {
            kind: input.kind.clone(),
            platform: input.platform.clone(),
            name: input.name.clone(),
            display_name: input.display_name.clone(),
            summary: bulk_display_summary(&input.platform, &input.category),
            description: bulk_description(&input.display_name, &input.category, &input.publisher),
            publisher: input.publisher.clone(),
            category: input.category.clone(),
            homepage_url: input.homepage_url.clone(),
            source_id: input.source_id.clone(),
            source_url: input.source_url.clone(),
            source_version: input.source_version.clone(),
            licence: input.licence.clone(),
            attribution: input.attribution.clone(),
            ..EntrySpec::default()
        };
        let owned = row_identifiers
            .iter()
            .map(|identifier| {
                (
                    identifier.id_type.clone(),
                    identifier.value.clone(),
                    identifier.protocol.clone(),
                    identifier.platform.clone(),
                )
            })
            .collect::<Vec<_>>();
        let refs = owned
            .iter()
            .map(|(id_type, value, protocol, platform)| {
                (
                    id_type.as_str(),
                    value.as_str(),
                    protocol.as_str(),
                    platform.as_str(),
                )
            })
            .collect::<Vec<_>>();
        insert_entry(conn, &entry, &refs)?;
        report.imported += 1;
    }
    Ok(report)
}

fn validate_sources(conn: &Connection) -> rusqlite::Result<()> {
    let missing: i64 = conn.query_row(
        "SELECT COUNT(*) FROM entry WHERE source_id='' OR source_url='' OR source_version='' OR licence=''",
        [],
        |row| row.get(0),
    )?;
    if missing != 0 {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
            Some(format!(
                "{missing} catalog rows lack source or licence metadata"
            )),
        ));
    }
    Ok(())
}

fn write_meta(conn: &Connection) -> rusqlite::Result<()> {
    let checksum = catalog_content_checksum(conn)?;
    for (key, value) in [
        // Schema 2 added entry.icon. Schema 3 added sourced expected-domain,
        // location-hint, and entry-profile fact tables. Schema 4 is another
        // additive-only step: the base table shape stays unchanged and the
        // sourced global domain-purpose tag table is added. Schema 5 adds
        // the sourced global port metadata table. Schema 6 adds the sourced
        // global publisher profile table. Schema-1/2/3/4/5 catalogs remain
        // readable as legacy assets without rewriting them; see
        // snm-app::catalog for the read-side compatibility views and
        // checksum rules.
        ("schema_version", "6".to_string()),
        (
            "catalog_version",
            time::OffsetDateTime::now_utc().date().to_string(),
        ),
        (
            "build_date",
            time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
        ),
        ("sha256", checksum),
    ] {
        conn.execute(
            "INSERT OR REPLACE INTO meta (key,value) VALUES (?1,?2)",
            params![key, value],
        )?;
    }
    Ok(())
}

fn catalog_content_checksum(conn: &Connection) -> rusqlite::Result<String> {
    let entry_sql = if entry_table_has_icon(conn)? {
        "SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,COALESCE(icon,'') FROM entry ORDER BY id"
    } else {
        // Legacy schema 1 has no icon column. Keep its checksum tuple unchanged
        // so already-imported valid catalogs remain accepted read-only.
        "SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution FROM entry ORDER BY id"
    };
    let mut queries = vec![
        entry_sql,
        "SELECT CAST(entry_id AS TEXT),id_type,value,COALESCE(protocol,''),COALESCE(platform,'') FROM identifier ORDER BY entry_id,id_type,value,COALESCE(protocol,'')",
        "SELECT CAST(entry_id AS TEXT),CAST(related_entry_id AS TEXT),relation FROM related ORDER BY entry_id,related_entry_id,relation",
    ];
    if catalog_table_exists(conn, "entry_expected_domains")?
        && catalog_table_exists(conn, "entry_location_hints")?
        && catalog_table_exists(conn, "entry_profile")?
    {
        queries.extend([
            "SELECT CAST(entry_id AS TEXT),domain_suffix,purpose,source_type,source_ref FROM entry_expected_domains ORDER BY entry_id,domain_suffix,purpose,source_type,source_ref",
            "SELECT CAST(entry_id AS TEXT),os,install_folder,source_type,source_ref FROM entry_location_hints ORDER BY entry_id,os,install_folder,source_type,source_ref",
            "SELECT CAST(entry_id AS TEXT),if_blocked,if_blocked_source_type,if_blocked_source_ref,background_class,background_class_source_type,background_class_source_ref,CAST(dual_use AS TEXT),dual_use_source_type,dual_use_source_ref FROM entry_profile ORDER BY entry_id",
        ]);
    }
    if catalog_table_exists(conn, "domain_purpose_tags")? {
        queries.push(
            "SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags ORDER BY domain_suffix,purpose,source_type,source_ref",
        );
    }
    if catalog_table_exists(conn, "port_metadata")? {
        queries.push(
            "SELECT CAST(port AS TEXT),protocols,purpose,CAST(cleartext AS TEXT),CAST(usually_internal AS TEXT),note,source_type,source_ref FROM port_metadata ORDER BY port",
        );
    }
    if catalog_table_exists(conn, "publisher_profile")? {
        queries.push(
            "SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile ORDER BY publisher_key",
        );
    }
    let mut hasher = Sha256::new();
    for sql in queries {
        let mut stmt = conn.prepare(sql)?;
        let column_count = stmt.column_count();
        let rows = stmt.query_map([], |row| {
            Ok((0..column_count)
                .map(|index| row.get::<_, String>(index).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("|"))
        })?;
        for row in rows {
            hasher.update(row?.as_bytes());
            hasher.update(b"\n");
        }
    }
    Ok(snm_core::hex_lower(hasher.finalize()))
}

fn catalog_table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [table],
        |row| row.get::<_, bool>(0),
    )
}

fn entry_table_has_icon(conn: &Connection) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(entry)")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for name in rows {
        if name? == "icon" {
            return Ok(true);
        }
    }
    Ok(false)
}

fn normalize(value: &str) -> String {
    value.trim().to_lowercase()
}

fn normalize_identifier_for_platform(kind: &str, value: &str, platform: &str) -> String {
    match kind {
        "exe_name" | "win_service" | "bundle_id" | "domain" | "domain_suffix" => {
            value.trim().trim_end_matches('.').to_lowercase()
        }
        "exe_path" => snm_core::catalog_path::normalize_catalog_exe_path(platform, value),
        _ => value.trim().to_string(),
    }
}

fn clean_text(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clean_recommendation(value: &str) -> String {
    clean_markdown(value)
        .replace(['⛔', '🟢', '🟡'], "")
        .trim()
        .to_string()
}

fn clean_markdown(value: &str) -> String {
    let mut text = value
        .replace("</br>", " ")
        .replace("<br>", " ")
        .replace("&nbsp;", " ");
    while let Some(start) = text.find('[') {
        let Some(mid) = text[start..].find("](").map(|i| start + i) else {
            break;
        };
        let Some(end) = text[mid + 2..].find(')').map(|i| mid + 2 + i) else {
            break;
        };
        let label = text[start + 1..mid].to_string();
        text.replace_range(start..=end, &label);
    }
    for token in ["**", "`", "&quot;", "&#39;"] {
        text = text.replace(
            token,
            if token.starts_with('&') {
                if token == "&quot;" { "\"" } else { "'" }
            } else {
                ""
            },
        );
    }
    text = text.replace("&amp;", "&");
    clean_text(&strip_html_tags(&text))
}

fn strip_html_tags(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut in_tag = false;
    for ch in value.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn clean_html_text(value: &str) -> String {
    clean_text(
        &strip_html_tags(value)
            .replace("&nbsp;", " ")
            .replace("&amp;", "&")
            .replace("&#39;", "'")
            .replace("&quot;", "\""),
    )
}

fn html_rows(section: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut rest = section;
    while let Some(start) = rest.find("<tr") {
        let after = &rest[start..];
        if let Some(end) = after.find("</tr>") {
            rows.push(after[..end].to_string());
            rest = &after[end + 5..];
        } else {
            break;
        }
    }
    rows
}

fn html_cells(row: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut rest = row;
    loop {
        let th = rest.find("<th");
        let td = rest.find("<td");
        let (start, is_th) = match (th, td) {
            (Some(a), Some(b)) if a < b => (a, true),
            (Some(a), None) => (a, true),
            (None, Some(b)) => (b, false),
            (Some(a), Some(_)) => (a, true),
            (None, None) => break,
        };
        let after_open = &rest[start..];
        let Some(open_end) = after_open.find('>') else {
            break;
        };
        let close = if is_th { "</th>" } else { "</td>" };
        let content_start = &after_open[open_end + 1..];
        let Some(close_index) = content_start.find(close) else {
            break;
        };
        cells.push(content_start[..close_index].to_string());
        rest = &content_start[close_index + close.len()..];
    }
    cells
}

fn extract_parenthetical(value: &str) -> String {
    value
        .rfind('(')
        .and_then(|start| {
            value[start + 1..]
                .find(')')
                .map(|len| value[start + 1..start + 1 + len].trim().to_string())
        })
        .unwrap_or_default()
}

fn humanize_name(value: &str) -> String {
    value
        .split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .map(|first| first.to_uppercase().collect::<String>() + chars.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_plausible_domain(value: &str) -> bool {
    value.len() > 1
        && value.len() < 254
        && value.contains('.')
        && !value.contains('_')
        && !value.contains(' ')
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '.')
}

fn write_license_notices(root: &Path, sources: &Path) -> Result<(), Box<dyn Error>> {
    let output = root.join("assets").join("catalog-licenses");
    fs::create_dir_all(&output)?;
    let microsoft = sources.join("microsoft-windows-server-docs-LICENSE.txt");
    if microsoft.exists() {
        fs::copy(microsoft, output.join("microsoft-docs-CC-BY-4.0.txt"))?;
    }
    let homebrew = sources.join("homebrew-cask-LICENSE.txt");
    if homebrew.exists() {
        fs::copy(homebrew, output.join("homebrew-cask-BSD-2-Clause.txt"))?;
    }
    let winget = sources.join("winget-pkgs-LICENSE.txt");
    if !winget.exists() {
        return Err("catalog-sources/winget-pkgs-LICENSE.txt is required for the SRC-WINGET bulk import license payload".into());
    }
    fs::copy(winget, output.join("winget-pkgs-MIT.txt"))?;
    let zip_path = sources.join("v2fly-domain-list-community-master.zip");
    if zip_path.exists() {
        let file = fs::File::open(zip_path)?;
        let mut archive = zip::ZipArchive::new(file)?;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            if entry
                .name()?
                .eq_ignore_ascii_case("domain-list-community-master/LICENSE")
            {
                let mut text = String::new();
                entry.read_to_string(&mut text)?;
                fs::write(output.join("v2fly-domain-list-community-MIT.txt"), text)?;
                break;
            }
        }
    }
    fs::write(
        output.join("wikipedia-CC-BY-SA-4.0-attribution.txt"),
        "Wikipedia contributors, List of Microsoft Windows components.
Licensed under Creative Commons Attribution-ShareAlike 4.0 International.
License text: https://creativecommons.org/licenses/by-sa/4.0/legalcode
Source: https://en.wikipedia.org/wiki/List_of_Microsoft_Windows_components
",
    )?;
    fs::write(
        output.join("iana-CC0.txt"),
        "IANA Service Name and Port Number Registry.
IANA licensing terms dedicate the registry to the public domain under CC0.
Source: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv
",
    )?;
    Ok(())
}

fn quality_report(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let missing_descriptions: i64 = conn.query_row(
        "SELECT COUNT(*) FROM entry WHERE COALESCE(description,'')='' AND kind != 'port_service'",
        [],
        |row| row.get(0),
    )?;
    let identifiers: i64 =
        conn.query_row("SELECT COUNT(*) FROM identifier", [], |row| row.get(0))?;
    let entries: i64 = conn.query_row("SELECT COUNT(*) FROM entry", [], |row| row.get(0))?;
    let expected_domains: i64 =
        conn.query_row("SELECT COUNT(*) FROM entry_expected_domains", [], |row| {
            row.get(0)
        })?;
    let location_hints: i64 =
        conn.query_row("SELECT COUNT(*) FROM entry_location_hints", [], |row| {
            row.get(0)
        })?;
    let profiles: i64 =
        conn.query_row("SELECT COUNT(*) FROM entry_profile", [], |row| row.get(0))?;
    let domain_tags: i64 =
        conn.query_row("SELECT COUNT(*) FROM domain_purpose_tags", [], |row| {
            row.get(0)
        })?;
    let port_metadata: i64 =
        conn.query_row("SELECT COUNT(*) FROM port_metadata", [], |row| row.get(0))?;
    Ok(vec![
        format!("build report: {entries} entries, {identifiers} identifiers"),
        format!(
            "build report: {expected_domains} expected-domain facts, {location_hints} location hints, {profiles} entry profiles, {domain_tags} domain-purpose tags, {port_metadata} port metadata rows"
        ),
        format!(
            "build report: {missing_descriptions} non-port entries without bundled descriptions"
        ),
    ])
}

fn recorded_retrieval_date(file: &str) -> String {
    if let Ok(text) = fs::read_to_string(Path::new("catalog-sources").join("source-retrieval.tsv"))
    {
        for line in text.lines().skip(1) {
            let mut parts = line.split('\t');
            if parts.next() == Some(file)
                && let Some(date) = parts.next().filter(|date| !date.trim().is_empty())
            {
                return date.trim().to_string();
            }
        }
    }
    retrieval_date()
}

fn retrieval_date() -> String {
    time::OffsetDateTime::now_utc().date().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn missing_license_is_rejected() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let mut entry = entry_template(
            "process",
            "any",
            "test",
            "SRC-TEST",
            "local:test",
            "",
            "test",
        );
        entry.summary = "test".into();
        assert!(insert_entry(&conn, &entry, &[("exe_name", "test", "", "any")]).is_err());
    }

    fn bulk_test_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("snm-cat10-{label}-{}-{nanos}", std::process::id()))
    }

    fn write_bulk_fixture(dir: &Path, entries: &str, identifiers: &str) {
        std::fs::create_dir_all(dir).expect("bulk fixture dir");
        std::fs::write(dir.join("bulk-import-entries.tsv"), entries).unwrap();
        std::fs::write(dir.join("bulk-import-identifiers.tsv"), identifiers).unwrap();
    }

    fn valid_bulk_entry_text() -> &'static str {
        "source_id\tsource_record\tkind\tplatform\tname\tdisplay_name\tpublisher\tcategory\thomepage_url\tsource_url\tsource_version\tlicence\tattribution\nSRC-WINGET\tTest.Item\tprocess\twindows\ttest-item\tTest Item\tTest Publisher\tnetwork-tools\thttps://example.com/\thttps://github.com/microsoft/winget-pkgs/blob/1c8ed5cbb797bba59c375c683637ec2761df1a0d/manifests/t/Test/Item/1.0/Test.Item.installer.yaml\t1c8ed5cbb797bba59c375c683637ec2761df1a0d\tMIT\tmicrosoft/winget-pkgs contributors, MIT License manifest metadata\n"
    }

    fn valid_bulk_identifier_text() -> &'static str {
        "source_id\tsource_record\tid_type\tvalue\tprotocol\tplatform\nSRC-WINGET\tTest.Item\twinget_package\tTest.Item\t\twindows\nSRC-WINGET\tTest.Item\texe_name\ttest-item.exe\t\twindows\n"
    }

    #[test]
    fn bulk_import_generates_exact_template_text_and_provenance_identifier() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let dir = bulk_test_dir("template");
        write_bulk_fixture(&dir, valid_bulk_entry_text(), valid_bulk_identifier_text());
        let report = import_bulk_entries(&conn, &dir).expect("bulk import");
        assert_eq!(report.candidates, 1);
        assert_eq!(report.imported, 1);
        assert!(report.skipped.is_empty());
        let row: (String, String, String, String) = conn
            .query_row(
                "SELECT display_name,summary,description,publisher FROM entry WHERE source_id='SRC-WINGET'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (
                "Test Item".to_string(),
                "Windows network tools application".to_string(),
                "Test Item is network-tools software published by Test Publisher.".to_string(),
                "Test Publisher".to_string()
            )
        );
        let identifier_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(identifier_count, 2);
        let package_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET' AND i.id_type='winget_package'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(package_count, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bulk_import_skips_project_owned_runtime_identifier() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let mut project = entry_template(
            "process",
            "windows",
            "project-test-item",
            "SRC-PROJECT",
            "local:test",
            "CC0",
            "Space Net Monitor project-curated factual summary",
        );
        project.display_name = "Project Test Item".into();
        project.summary = "Windows network tools application".into();
        project.description = "Project-authored factual description.".into();
        project.publisher = "Project Publisher".into();
        project.category = "network-tools".into();
        project.homepage_url = "https://project.example/".into();
        insert_entry(
            &conn,
            &project,
            &[("exe_name", "test-item.exe", "", "windows")],
        )
        .unwrap();
        let dir = bulk_test_dir("collision");
        write_bulk_fixture(&dir, valid_bulk_entry_text(), valid_bulk_identifier_text());
        let report = import_bulk_entries(&conn, &dir).expect("bulk import");
        assert_eq!(report.candidates, 1);
        assert_eq!(report.imported, 0);
        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].contains("SRC-PROJECT already owns exe_name identifier"));
        let winget_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry WHERE source_id='SRC-WINGET'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(winget_count, 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bulk_import_rejects_mismatched_package_provenance() {
        let dir = bulk_test_dir("bad-provenance");
        write_bulk_fixture(
            &dir,
            valid_bulk_entry_text(),
            "source_id	source_record	id_type	value	protocol	platform
SRC-WINGET	Test.Item	winget_package	Other.Item		windows
SRC-WINGET	Test.Item	exe_name	test-item.exe		windows
",
        );
        let error = load_bulk_catalog(&dir).unwrap_err().to_string();
        assert!(error.contains("winget_package provenance must equal source_record"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bulk_import_rejects_rows_without_executable_evidence() {
        let dir = bulk_test_dir("missing-exe");
        write_bulk_fixture(
            &dir,
            valid_bulk_entry_text(),
            "source_id\tsource_record\tid_type\tvalue\tprotocol\tplatform\nSRC-WINGET\tTest.Item\twinget_package\tTest.Item\t\twindows\n",
        );
        let error = load_bulk_catalog(&dir).unwrap_err().to_string();
        assert!(error.contains("no explicit executable identifier"));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn valid_entries_text() -> &'static str {
        "kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon\nprocess\twindows\ttest-app\tTest app\tSummary\tDescription.\tPublisher\tnetworking\thttps://example.com/\tSRC-PROJECT\tCC0\tProject text\tbrand/example\n"
    }

    fn valid_identifiers_text() -> &'static str {
        "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_name\tTestApp.exe\t\twindows\n"
    }

    #[test]
    fn core_entry_column_count_is_enforced() {
        let error = parse_core_entries("kind\nprocess\twindows\n", "test")
            .unwrap_err()
            .to_string();
        assert!(error.contains("expected 13 columns"));
    }

    #[test]
    fn duplicate_core_entry_names_are_rejected() {
        let text = format!(
            "{}{}",
            valid_entries_text(),
            valid_entries_text().lines().nth(1).unwrap()
        );
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(error.contains("duplicate entry name"));
    }

    #[test]
    fn identifier_must_reference_an_entry() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let error = parse_core_identifiers("entry_name\tid_type\tvalue\tprotocol\tplatform\nmissing\texe_name\tMissing.exe\t\twindows\n", &names).unwrap_err().to_string();
        assert!(error.contains("missing entry"));
    }

    #[test]
    fn duplicate_project_identifier_is_rejected() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let text = format!(
            "{}test-app\texe_name\ttestapp.exe\t\twindows\n",
            valid_identifiers_text()
        );
        let error = parse_core_identifiers(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("is used by both"));
    }

    #[test]
    fn windows_executable_identifier_requires_exe_suffix() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let error = parse_core_identifiers("entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_name\tTestApp\t\twindows\n", &names).unwrap_err().to_string();
        assert!(error.contains(".exe form"));
    }

    #[test]
    fn exe_path_identifiers_outside_protected_locations_are_rejected() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        for (platform, path) in [
            ("macos", "/Applications/Safari.app/Contents/MacOS/Safari"),
            ("macos", "/usr/local/bin/brew"),
            ("macos", "/Systematic/configd"),
            ("windows", r"C:\Program Files\Example\example.exe"),
            ("windows", r"C:\Users\alice\svchost.exe"),
            ("windows", r"C:\Windows\Temp\svchost.exe"),
            ("linux", "/usr/local/bin/brew"),
            ("linux", "/opt/vendor/tool"),
            ("linux", "/usr/share/maven/bin/mvn"),
            ("any", "/usr/libexec/configd"),
        ] {
            let text = format!(
                "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\t{path}\t\t{platform}\n"
            );
            let error = parse_core_identifiers(&text, &names)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("outside the protected system locations"),
                "{platform} {path}: {error}"
            );
        }
    }

    fn relation_parse_entries() -> Vec<EntrySpec> {
        vec![
            entry_template(
                "process",
                "any",
                "test-process",
                "SRC-TEST",
                "local:test",
                "CC0",
                "test",
            ),
            entry_template(
                "cloud_app",
                "any",
                "test-service",
                "SRC-TEST",
                "local:test",
                "CC0",
                "test",
            ),
            entry_template(
                "process",
                "any",
                "other-process",
                "SRC-TEST",
                "local:test",
                "CC0",
                "test",
            ),
        ]
    }

    #[test]
    fn core_relations_parse_and_normalize_valid_rows() {
        let entries = relation_parse_entries();
        let relations = parse_core_relations(
            "entry_name\trelation\trelated_entry_name\nTest-Process\tuses_domains\tTest-Service\n",
            &entries,
        )
        .expect("valid core relation");
        assert_eq!(relations.len(), 1);
        assert_eq!(relations[0].entry_name, "test-process");
        assert_eq!(relations[0].relation, "uses_domains");
        assert_eq!(relations[0].related_entry_name, "test-service");
    }

    #[test]
    fn core_relations_reject_duplicate_self_unknown_and_wrong_source_rows() {
        let entries = relation_parse_entries();
        let duplicate = "entry_name\trelation\trelated_entry_name\ntest-process\tuses_domains\ttest-service\ntest-process\tuses_domains\ttest-service\n";
        assert!(
            parse_core_relations(duplicate, &entries)
                .unwrap_err()
                .to_string()
                .contains("duplicate relation pair")
        );
        let self_link =
            "entry_name\trelation\trelated_entry_name\ntest-process\tuses_domains\ttest-process\n";
        assert!(
            parse_core_relations(self_link, &entries)
                .unwrap_err()
                .to_string()
                .contains("self relation")
        );
        let missing_source =
            "entry_name\trelation\trelated_entry_name\nmissing\tuses_domains\ttest-service\n";
        assert!(
            parse_core_relations(missing_source, &entries)
                .unwrap_err()
                .to_string()
                .contains("missing entry")
        );
        let wrong_source =
            "entry_name\trelation\trelated_entry_name\ntest-service\tuses_domains\ttest-service\n";
        assert!(
            parse_core_relations(wrong_source, &entries)
                .unwrap_err()
                .to_string()
                .contains("not a process entry")
        );
        let wrong_target =
            "entry_name\trelation\trelated_entry_name\ntest-process\tuses_domains\tother-process\n";
        assert!(
            parse_core_relations(wrong_target, &entries)
                .unwrap_err()
                .to_string()
                .contains("not a domain entry")
        );
    }

    fn insert_relation_test_entry(
        conn: &Connection,
        kind: &str,
        name: &str,
        homepage: &str,
        identifiers: &[(&str, &str, &str, &str)],
    ) -> i64 {
        let mut entry = entry_template(kind, "any", name, "SRC-TEST", "local:test", "CC0", "test");
        entry.homepage_url = homepage.into();
        insert_entry(conn, &entry, identifiers).expect("relation test entry");
        conn.last_insert_rowid()
    }

    #[test]
    fn automatic_relation_links_exact_and_homepage_confirmed_first_word_matches() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        insert_relation_test_entry(&conn, "process", "firefox", "", &[]);
        insert_relation_test_entry(
            &conn,
            "cloud_app",
            "firefox",
            "",
            &[("domain_suffix", "firefox.com", "", "any")],
        );
        insert_relation_test_entry(
            &conn,
            "process",
            "acme-tool",
            "https://www.acme.com/download",
            &[],
        );
        insert_relation_test_entry(
            &conn,
            "cloud_app",
            "acme",
            "",
            &[("domain_suffix", "acme.com", "", "any")],
        );
        insert_relation_test_entry(
            &conn,
            "cloud_app",
            "acme",
            "",
            &[("domain_suffix", "cdn.acme.com", "", "any")],
        );
        insert_relation_test_entry(
            &conn,
            "process",
            "contoso-tool",
            "https://unrelated.example/",
            &[],
        );
        insert_relation_test_entry(
            &conn,
            "cloud_app",
            "contoso",
            "",
            &[("domain_suffix", "contoso.com", "", "any")],
        );

        let report = add_catalog_relations(&conn, &[]).expect("automatic relations");
        assert_eq!(report.automatic_rows, 3);
        assert_eq!(report.automatic_linked_processes, 2);
        assert_eq!(report.automatic_exact_processes, 1);
        assert_eq!(report.automatic_first_word_processes, 1);
        assert!(
            report
                .skipped
                .iter()
                .any(|skip| skip.contains("contoso-tool -> contoso"))
        );
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM related WHERE relation='uses_domains'",
                [],
                |row| row.get(0),
            )
            .expect("count automatic rows");
        assert_eq!(rows, 3);
    }

    #[test]
    fn curated_relations_validate_domain_targets_and_apply_to_duplicate_source_rows() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        for _ in 0..3 {
            insert_relation_test_entry(&conn, "os_service", "dnscache", "", &[]);
        }
        insert_relation_test_entry(&conn, "process", "svchost.exe", "", &[]);
        let curated = vec![CoreRelationSpec {
            entry_name: "dnscache".into(),
            relation: "hosted_by".into(),
            related_entry_name: "svchost.exe".into(),
        }];
        let report = add_catalog_relations(&conn, &curated).expect("curated relation");
        assert_eq!(report.manual_rows, 3);

        let bad_conn = Connection::open_in_memory().expect("memory db");
        create_schema(&bad_conn).expect("schema");
        insert_relation_test_entry(&bad_conn, "process", "test-process", "", &[]);
        insert_relation_test_entry(&bad_conn, "process", "not-a-domain", "", &[]);
        let bad_curated = vec![CoreRelationSpec {
            entry_name: "test-process".into(),
            relation: "uses_domains".into(),
            related_entry_name: "not-a-domain".into(),
        }];
        let error = add_catalog_relations(&bad_conn, &bad_curated)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a domain entry"), "{error}");
    }

    #[test]
    fn relation_homepage_host_matching_requires_domain_boundary() {
        assert_eq!(
            homepage_host("https://www.example.com:443/path"),
            "www.example.com"
        );
        assert!(host_matches_domain_suffix("www.example.com", "example.com"));
        assert!(host_matches_domain_suffix("example.com", "example.com"));
        assert!(!host_matches_domain_suffix("badexample.com", "example.com"));
    }

    #[test]
    fn protected_exe_path_identifiers_are_normalized_host_independently() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let macos = parse_core_identifiers(
            "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\t/System/Library//CoreServices/ReportCrash\t\tmacos\n",
            &names,
        )
        .unwrap();
        assert_eq!(macos[0].value, "/System/Library/CoreServices/ReportCrash");

        let windows = parse_core_identifiers(
            "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\tC:\\Windows\\System32\\Svchost.EXE\t\twindows\n",
            &names,
        )
        .unwrap();
        assert_eq!(windows[0].value, "c:/windows/system32/svchost.exe");

        let linux = parse_core_identifiers(
            "entry_name\tid_type\tvalue\tprotocol\tplatform\ntest-app\texe_path\t/usr/lib//systemd/systemd-resolved\t\tlinux\n",
            &names,
        )
        .unwrap();
        assert_eq!(linux[0].value, "/usr/lib/systemd/systemd-resolved");
    }

    #[test]
    fn microsoft_server_display_removes_only_matching_service_parenthetical_case_insensitively() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let text = concat!(
            "### AppX Deployment Service (AppXSVC)\n\n",
            "| Name | Description |\n",
            "|--|--|\n",
            "| **Service name** | AppXSvc |\n",
            "| **Description** | Provides infrastructure support. |\n\n",
            "### Remote Procedure Call (RPC)\n\n",
            "| Name | Description |\n",
            "|--|--|\n",
            "| **Service name** | RpcSs |\n",
            "| **Description** | Manages the RPC name service database. |\n"
        );
        assert_eq!(
            import_microsoft_server_doc(&conn, text).expect("Microsoft server import"),
            2
        );
        let appx: String = conn
            .query_row(
                "SELECT display_name FROM entry WHERE name='appxsvc'",
                [],
                |row| row.get(0),
            )
            .expect("AppX display row");
        assert_eq!(appx, "AppX Deployment Service");
        let rpc: String = conn
            .query_row(
                "SELECT display_name FROM entry WHERE name='rpcss'",
                [],
                |row| row.get(0),
            )
            .expect("RPC display row");
        assert_eq!(rpc, "Remote Procedure Call (RPC)");
    }

    #[test]
    fn valid_core_catalog_rows_are_accepted() {
        let (entries, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let identifiers = parse_core_identifiers(valid_identifiers_text(), &names).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].icon, "brand/example");
        assert_eq!(identifiers.len(), 1);
        assert_eq!(identifiers[0].value, "testapp.exe");
    }

    #[test]
    fn invalid_core_icon_ids_are_rejected() {
        for icon in ["../brand/example", "brand/UPPER", "glyph/browser"] {
            let text = valid_entries_text().replace("brand/example", icon);
            let error = parse_core_entries(&text, "test").unwrap_err().to_string();
            assert!(error.contains("invalid bundled icon id"), "{icon}: {error}");
        }
    }

    #[test]
    fn process_aliases_are_bounded_validated_and_normalized() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let aliases = parse_core_aliases(
            "alias\tentry_name\tplatform\nTestApp-Portable\tTEST-APP\tWindows\n",
            &names,
        )
        .unwrap();
        assert_eq!(aliases.len(), 1);
        assert_eq!(aliases[0].alias, "testapp-portable");
        assert_eq!(aliases[0].entry_name, "test-app");
        assert_eq!(aliases[0].platform, "windows");
        let error = parse_core_aliases(
            "alias\tentry_name\tplatform\nduplicate\ttest-app\twindows\nduplicate\ttest-app\tlinux\n",
            &names,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("duplicate process alias"));
        let error = parse_core_aliases(
            "alias\tentry_name\tplatform\nfirst\ttest-app\twindows\nsecond\ttest-app\twindows\nthird\ttest-app\twindows\n",
            &names,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("2-alias-per-entry bound"), "{error}");
        let error = parse_core_aliases(
            "alias\tentry_name\tplatform\nmissing\tmissing-entry\twindows\n",
            &names,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("missing entry"));
    }

    #[test]
    fn process_alias_table_total_bound_remains_explicit() {
        let entry_count = MAX_PROCESS_ALIASES / 2 + 1;
        let mut entries = String::from(
            "kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon\n",
        );
        for index in 0..entry_count {
            entries.push_str(&format!(
                "process\tlinux\talias-entry-{index}\tAlias entry {index}\tAlias test entry\tAlias test description.\tTest publisher\tnetworking\thttps://example.com\tSRC-PROJECT\tCC0\tTest attribution\t\n"
            ));
        }
        let (_, names) = parse_core_entries(&entries, "test").unwrap();
        let mut accepted = String::from("alias\tentry_name\tplatform\n");
        for index in 0..MAX_PROCESS_ALIASES {
            accepted.push_str(&format!(
                "alias-{index}\talias-entry-{}\tlinux\n",
                index % (MAX_PROCESS_ALIASES / 2)
            ));
        }
        let parsed = parse_core_aliases(&accepted, &names).unwrap();
        assert_eq!(parsed.len(), MAX_PROCESS_ALIASES);
        let over = format!(
            "{accepted}overflow-alias\talias-entry-{}\tlinux\n",
            MAX_PROCESS_ALIASES / 2
        );
        let error = parse_core_aliases(&over, &names).unwrap_err().to_string();
        assert!(error.contains("bounded 1024-alias table"), "{error}");
    }

    #[test]
    fn core_lint_rejects_overlong_summary_and_description() {
        let long_summary = "x".repeat(61);
        let text = valid_entries_text().replace("\tSummary\t", &format!("\t{long_summary}\t"));
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(error.contains("summary exceeds 60 characters"), "{error}");

        let long_description = format!("{}.", "x".repeat(240));
        let text =
            valid_entries_text().replace("\tDescription.\t", &format!("\t{long_description}\t"));
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(
            error.contains("description exceeds 240 characters"),
            "{error}"
        );
    }

    #[test]
    fn core_lint_enforces_one_or_two_description_sentences() {
        for description in [
            "Sentence fragment without punctuation",
            "One sentence. Two sentences. Three sentences.",
        ] {
            let text =
                valid_entries_text().replace("\tDescription.\t", &format!("\t{description}\t"));
            let error = parse_core_entries(&text, "test").unwrap_err().to_string();
            assert!(
                error.contains("1-2 factual sentences"),
                "{description}: {error}"
            );
        }
        for description in ["One factual sentence.", "One sentence. Two sentences."] {
            let text =
                valid_entries_text().replace("\tDescription.\t", &format!("\t{description}\t"));
            assert!(
                parse_core_entries(&text, "test").is_ok(),
                "{description} should be accepted"
            );
        }
    }

    #[test]
    fn core_lint_rejects_forbidden_marketing_and_safety_verdict_words() {
        for word in [
            "safe",
            "secure",
            "malware",
            "recommended",
            "best",
            "leading",
        ] {
            let description = format!("This is {word} software.");
            let text =
                valid_entries_text().replace("\tDescription.\t", &format!("\t{description}\t"));
            let error = parse_core_entries(&text, "test").unwrap_err().to_string();
            assert!(
                error.contains("forbidden marketing or safety-verdict word"),
                "{word}: {error}"
            );
        }
    }

    #[test]
    fn core_lint_rejects_non_https_homepage_and_unknown_category() {
        let text = valid_entries_text().replace("https://example.com/", "http://example.com/");
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(
            error.contains("homepage must be a non-empty https URL"),
            "{error}"
        );
        let text = valid_entries_text().replace("https://example.com/", "");
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(
            error.contains("homepage must be a non-empty https URL"),
            "{error}"
        );

        let text = valid_entries_text().replace("\tnetworking\t", "\tmade-up-category\t");
        let error = parse_core_entries(&text, "test").unwrap_err().to_string();
        assert!(error.contains("unknown category"), "{error}");
    }

    #[test]
    fn every_core_entry_needs_at_least_one_identifier() {
        let (entries, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let error = validate_core_entries_have_identifiers(&entries, &[])
            .unwrap_err()
            .to_string();
        assert!(error.contains("lack identifiers"), "{error}");

        let identifiers = parse_core_identifiers(valid_identifiers_text(), &names).unwrap();
        assert!(validate_core_entries_have_identifiers(&entries, &identifiers).is_ok());

        let aliases = parse_core_aliases(
            "alias\tentry_name\tplatform\ntestapp-portable\ttest-app\twindows\n",
            &names,
        )
        .unwrap();
        assert_eq!(aliases.len(), 1);
        assert!(
            validate_core_entries_have_identifiers(&entries, &[]).is_err(),
            "process aliases alone must not satisfy the primary-identifier requirement"
        );
    }

    #[test]
    fn schema_three_entry_table_contains_icon_column() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        assert!(entry_table_has_icon(&conn).expect("entry table inspection"));
    }

    fn expected_domains_header() -> &'static str {
        "entry_name\tdomain_suffix\tpurpose\tsource_type\tsource_ref\n"
    }

    fn location_hints_header() -> &'static str {
        "entry_name\tos\tinstall_folder\tsource_type\tsource_ref\n"
    }

    fn profile_header() -> &'static str {
        "entry_name\tif_blocked\tif_blocked_source_type\tif_blocked_source_ref\tbackground_class\tbackground_class_source_type\tbackground_class_source_ref\tdual_use\tdual_use_source_type\tdual_use_source_ref\n"
    }

    fn domain_tags_header() -> &'static str {
        "domain_suffix\tpurpose\tsource_type\tsource_ref\n"
    }

    fn port_metadata_header() -> &'static str {
        "port\tprotocols\tpurpose\tcleartext\tusually_internal\tnote\tsource_type\tsource_ref\n"
    }

    fn publisher_profile_header() -> &'static str {
        "publisher_key\tcanonical_name\thomepage_url\tdomain_suffix\tpurpose\tsource_type\tsource_ref\n"
    }

    fn valid_publisher_profile_text() -> String {
        format!(
            "{}example\tExample Corporation\thttps://example.com/\tExample.COM.\tupdate\tofficial-doc\thttps://example.com/docs\n",
            publisher_profile_header()
        )
    }

    fn valid_port_metadata_text() -> String {
        format!(
            "{}443\tTCP+UDP\tWEB\tfalse\tfalse\tHTTPS uses encrypted transport for web traffic.\tofficial-doc\thttps://example.com/docs\n",
            port_metadata_header()
        )
    }

    fn valid_domain_tags_text() -> String {
        format!(
            "{}Example.COM.\tcloud-api\tofficial-doc\thttps://example.com/docs\n",
            domain_tags_header()
        )
    }

    fn valid_expected_domains_text() -> String {
        format!(
            "{}test-app\tExample.COM.\tsync\tofficial-doc\thttps://example.com/docs\n",
            expected_domains_header()
        )
    }

    fn valid_location_hints_text() -> String {
        format!(
            "{}test-app\twindows\t%ProgramFiles%\\Test App\treal-install\tinstall:windows-test-host\n",
            location_hints_header()
        )
    }

    fn valid_profile_text() -> String {
        format!(
            "{}test-app\tSynchronization stops.\tofficial-doc\thttps://example.com/effect\ton-demand\treal-install\tinstall:windows-test-host\ttrue\tofficial-doc\thttps://example.com/dual-use\n",
            profile_header()
        )
    }

    #[test]
    fn additive_header_only_inputs_are_valid_empty_data() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        assert!(
            parse_core_expected_domains(expected_domains_header(), &names)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_core_location_hints(location_hints_header(), &names)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_core_entry_profiles(profile_header(), &names)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_domain_purpose_tags(domain_tags_header())
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_port_metadata(port_metadata_header())
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_publisher_profiles(publisher_profile_header())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn additive_unknown_schema_fields_are_rejected() {
        let error = parse_exact_tsv_rows(
            "core-expected-domains.tsv",
            "entry_name\tdomain_suffix\tpurpose\tsource_type\tsource_ref\tunexpected\n",
            &[
                "entry_name",
                "domain_suffix",
                "purpose",
                "source_type",
                "source_ref",
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("unknown schema fields unexpected"),
            "{error}"
        );
    }

    #[test]
    fn valid_additive_rows_are_normalized_and_accepted() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let domains = parse_core_expected_domains(&valid_expected_domains_text(), &names).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].domain_suffix, "example.com");
        assert_eq!(domains[0].purpose, "sync");
        let hints = parse_core_location_hints(&valid_location_hints_text(), &names).unwrap();
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].install_folder, "%programfiles%\\test app");
        let profiles = parse_core_entry_profiles(&valid_profile_text(), &names).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].if_blocked, "Synchronization stops.");
        assert_eq!(profiles[0].background_class, "on-demand");
        assert!(profiles[0].dual_use);
        let tags = parse_domain_purpose_tags(&valid_domain_tags_text()).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].domain_suffix, "example.com");
        assert_eq!(tags[0].purpose, "cloud-api");
        let ports = parse_port_metadata(&valid_port_metadata_text()).unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 443);
        assert_eq!(ports[0].protocols, "tcp+udp");
        assert_eq!(ports[0].purpose, "web");
        assert!(!ports[0].cleartext);
        assert!(!ports[0].usually_internal);
        let publishers = parse_publisher_profiles(&valid_publisher_profile_text()).unwrap();
        assert_eq!(publishers.len(), 1);
        assert_eq!(publishers[0].publisher_key, "example");
        assert_eq!(publishers[0].canonical_name, "Example Corporation");
        assert_eq!(publishers[0].domain_suffix, "example.com");
        assert_eq!(publishers[0].purpose, "update");
    }

    #[test]
    fn additive_lint_rejects_unsourced_rows() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let text = format!(
            "{}test-app\texample.com\tsync\t\t\n",
            expected_domains_header()
        );
        let error = parse_core_expected_domains(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsourced expected-domain fact"), "{error}");

        let text = format!(
            "{}test-app\tSynchronization stops.\t\t\t\t\t\t\t\t\n",
            profile_header()
        );
        let error = parse_core_entry_profiles(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsourced if_blocked fact"), "{error}");

        let text = format!("{}example.com\tcloud-api\t\t\n", domain_tags_header());
        let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
        assert!(
            error.contains("unsourced domain-purpose-tag fact"),
            "{error}"
        );

        let text = format!(
            "{}443\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\t\t\n",
            port_metadata_header()
        );
        let error = parse_port_metadata(&text).unwrap_err().to_string();
        assert!(error.contains("unsourced port-metadata fact"), "{error}");
    }

    #[test]
    fn additive_lint_rejects_invalid_enums() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        for (text, expected) in [
            (
                format!(
                    "{}test-app\texample.com\tads\tofficial-doc\thttps://example.com/docs\n",
                    expected_domains_header()
                ),
                "invalid purpose enum",
            ),
            (
                format!(
                    "{}test-app\texample.com\tsync\tblog\thttps://example.com/docs\n",
                    expected_domains_header()
                ),
                "invalid source_type enum",
            ),
        ] {
            let error = parse_core_expected_domains(&text, &names)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        let text = format!(
            "{}test-app\thaiku\t/opt/test-app\treal-install\tinstall:test-host\n",
            location_hints_header()
        );
        let error = parse_core_location_hints(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid os enum"), "{error}");

        let text = valid_profile_text().replace("\ton-demand\t", "\tbackground\t");
        let error = parse_core_entry_profiles(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid background_class enum"), "{error}");

        let text = format!(
            "{}example.com\tapi\tofficial-doc\thttps://example.com/docs\n",
            domain_tags_header()
        );
        let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
        assert!(error.contains("invalid purpose enum"), "{error}");

        for (columns, expected) in [
            (
                "443\tsctp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
                "invalid protocols enum",
            ),
            (
                "443\ttcp\tgaming\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
                "invalid purpose enum",
            ),
            (
                "443\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tblog\thttps://example.com/docs\n",
                "invalid source_type enum",
            ),
        ] {
            let text = format!("{}{}", port_metadata_header(), columns);
            let error = parse_port_metadata(&text).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn additive_lint_rejects_malformed_domain_suffixes_and_paths() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        for domain in [
            "example",
            "-bad-example.com",
            "bad..example.com",
            "bad_example.com",
            "*.example.com",
            "1.2.3.4",
        ] {
            let text = format!(
                "{}test-app\t{domain}\tsync\tofficial-doc\thttps://example.com/docs\n",
                expected_domains_header()
            );
            let error = parse_core_expected_domains(&text, &names)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("malformed domain suffix"),
                "{domain}: {error}"
            );
            let text = format!(
                "{}{domain}\tcloud-api\tofficial-doc\thttps://example.com/docs\n",
                domain_tags_header()
            );
            let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
            assert!(
                error.contains("malformed domain suffix"),
                "tag {domain}: {error}"
            );
        }
        for (os, path_value) in [
            ("windows", "C:/Program Files/Test App"),
            ("windows", "%TEMP%\\Test App"),
            ("windows", "C:\\Program Files\\..\\Test App"),
            ("linux", "opt/test-app"),
            ("linux", "/opt//test-app"),
            ("macos", "/Applications\\Test.app"),
        ] {
            let text = format!(
                "{}test-app\t{os}\t{path_value}\treal-install\tinstall:test-host\n",
                location_hints_header()
            );
            let error = parse_core_location_hints(&text, &names)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("malformed install folder"),
                "{os} {path_value}: {error}"
            );
        }
    }

    #[test]
    fn additive_lint_rejects_duplicate_and_conflicting_facts() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let row = "test-app\texample.com\tsync\tofficial-doc\thttps://example.com/docs\n";
        let conflict = "test-app\texample.com\tapi\tofficial-doc\thttps://example.com/other\n";
        let text = format!("{}{}{}", expected_domains_header(), row, row);
        let error = parse_core_expected_domains(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("duplicate expected-domain fact"), "{error}");
        let text = format!("{}{}{}", expected_domains_header(), row, conflict);
        let error = parse_core_expected_domains(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("conflicting purposes"), "{error}");

        let hint = "test-app\twindows\t%ProgramFiles%\\Test App\treal-install\tinstall:windows-test-host\n";
        let case_duplicate =
            "test-app\twindows\t%programfiles%\\test app\treal-install\tinstall:other-host\n";
        let text = format!("{}{}{}", location_hints_header(), hint, case_duplicate);
        let error = parse_core_location_hints(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("duplicate location hint"), "{error}");

        let profile_row = valid_profile_text().lines().nth(1).unwrap().to_string();
        let text = format!("{}{}\n{}\n", profile_header(), profile_row, profile_row);
        let error = parse_core_entry_profiles(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("duplicate/conflicting profile facts"),
            "{error}"
        );

        let tag = "example.com\tcloud-api\tofficial-doc\thttps://example.com/docs\n";
        let text = format!("{}{}{}", domain_tags_header(), tag, tag);
        let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
        assert!(error.contains("duplicate domain-purpose tag"), "{error}");

        let rows = ["update", "cdn", "auth", "telemetry", "package-registry"]
            .into_iter()
            .map(|purpose| {
                format!("example.com\t{purpose}\tofficial-doc\thttps://example.com/docs\n")
            })
            .collect::<String>();
        let text = format!("{}{}", domain_tags_header(), rows);
        let error = parse_domain_purpose_tags(&text).unwrap_err().to_string();
        assert!(error.contains("4-tag-per-suffix bound"), "{error}");
    }

    #[test]
    fn if_blocked_lint_enforces_length_and_no_advice_boundary() {
        let (_, names) = parse_core_entries(valid_entries_text(), "test").unwrap();
        let long = "x".repeat(121);
        let text = valid_profile_text().replace("Synchronization stops.", &long);
        let error = parse_core_entry_profiles(&text, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("1-120 characters"), "{error}");

        for advice in [
            "Use a different sync service.",
            "You should disable the application.",
            "Consider another product.",
        ] {
            let text = valid_profile_text().replace("Synchronization stops.", advice);
            let error = parse_core_entry_profiles(&text, &names)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("factual effect, not advice"),
                "{advice}: {error}"
            );
        }
    }

    #[test]
    fn port_metadata_lint_rejects_bad_types_duplicates_and_advice() {
        for (port, expected) in [
            ("0", "integer from 1 through 65535"),
            ("65536", "integer from 1 through 65535"),
            ("https", "integer from 1 through 65535"),
        ] {
            let text = format!(
                "{}{port}\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
                port_metadata_header()
            );
            let error = parse_port_metadata(&text).unwrap_err().to_string();
            assert!(error.contains(expected), "{port}: {error}");
        }
        for (field, value) in [("cleartext", "yes"), ("usually_internal", "1")] {
            let cleartext = if field == "cleartext" { value } else { "false" };
            let internal = if field == "usually_internal" {
                value
            } else {
                "false"
            };
            let text = format!(
                "{}443\ttcp\tweb\t{cleartext}\t{internal}\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n",
                port_metadata_header()
            );
            let error = parse_port_metadata(&text).unwrap_err().to_string();
            assert!(error.contains("must be true or false"), "{field}: {error}");
        }
        let row = "443\ttcp\tweb\tfalse\tfalse\tHTTPS uses encrypted transport.\tofficial-doc\thttps://example.com/docs\n";
        let text = format!("{}{}{}", port_metadata_header(), row, row);
        let error = parse_port_metadata(&text).unwrap_err().to_string();
        assert!(error.contains("duplicate port metadata row"), "{error}");

        let long_note = "x".repeat(121);
        for note in [
            "Use TLS for this service.",
            "This port is safe.",
            long_note.as_str(),
        ] {
            let text = format!(
                "{}443\ttcp\tweb\tfalse\tfalse\t{note}\tofficial-doc\thttps://example.com/docs\n",
                port_metadata_header()
            );
            let error = parse_port_metadata(&text).unwrap_err().to_string();
            assert!(
                error.contains("not advice")
                    || error.contains("forbidden verdict/marketing word")
                    || error.contains("1-120 characters"),
                "{note}: {error}"
            );
        }
    }

    #[test]
    fn publisher_profile_lint_enforces_keys_sources_domains_purposes_and_duplicates() {
        for (row, expected) in [
            (
                "Example\tExample Corporation\thttps://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
                "publisher_key is not normalized",
            ),
            (
                "example\t\thttps://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
                "malformed canonical_name",
            ),
            (
                "example\tOther Publisher\thttps://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
                "canonical_name does not normalize to publisher_key",
            ),
            (
                "example\tExample\thttp://example.com/\texample.com\tupdate\tofficial-doc\thttps://example.com/docs\n",
                "homepage_url must be a non-empty bounded https URL",
            ),
            (
                "example\tExample\thttps://example.com/\tlocalhost\tupdate\tofficial-doc\thttps://example.com/docs\n",
                "malformed domain suffix",
            ),
            (
                "example\tExample\thttps://example.com/\texample.com\tads\tofficial-doc\thttps://example.com/docs\n",
                "invalid purpose enum",
            ),
            (
                "example\tExample\thttps://example.com/\texample.com\tupdate\treal-install\tinstall:test-host\n",
                "publisher profiles require official-doc sources",
            ),
        ] {
            let text = format!("{}{row}", publisher_profile_header());
            let error = parse_publisher_profiles(&text).unwrap_err().to_string();
            assert!(error.contains(expected), "{row}: {error}");
        }

        let row = valid_publisher_profile_text()
            .lines()
            .nth(1)
            .unwrap()
            .to_string();
        let text = format!("{}{}\n{}\n", publisher_profile_header(), row, row);
        let error = parse_publisher_profiles(&text).unwrap_err().to_string();
        assert!(error.contains("duplicate publisher profile"), "{error}");
    }

    #[test]
    fn production_publisher_profiles_have_required_count_and_official_sources() {
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let text =
            std::fs::read_to_string(workspace_root.join("catalog-sources/publisher-profile.tsv"))
                .expect("production publisher profile input");
        let rows = parse_publisher_profiles(&text).expect("production publisher profiles parse");
        assert!(
            rows.len() >= 80,
            "CAT09 requires at least 80 publisher profiles, found {}",
            rows.len()
        );
        assert!(
            rows.iter().all(|row| row.source_type == "official-doc"
                && row.source_ref.starts_with("https://")
                && row.homepage_url.starts_with("https://")),
            "every production publisher profile must use HTTPS official-document evidence"
        );
    }

    #[test]
    fn production_port_metadata_has_exact_count_sources_and_flag_consistency() {
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let text =
            std::fs::read_to_string(workspace_root.join("catalog-sources/port-metadata.tsv"))
                .expect("production port metadata input");
        let rows = parse_port_metadata(&text).expect("production port metadata parses");
        assert_eq!(rows.len(), 120);
        assert_eq!(
            rows.iter().filter(|row| row.cleartext).count(),
            87,
            "cleartext baseline row count"
        );
        assert_eq!(
            rows.iter().filter(|row| row.usually_internal).count(),
            71,
            "usually-internal row count"
        );
        assert!(
            rows.iter()
                .all(|row| row.source_type == "official-doc"
                    && row.source_ref.starts_with("https://")),
            "every production row must be HTTPS official-doc sourced"
        );
        let by_port = rows
            .iter()
            .map(|row| (row.port, row))
            .collect::<HashMap<_, _>>();
        for (clear_port, encrypted_port) in [
            (20, 989),
            (21, 990),
            (53, 853),
            (80, 443),
            (110, 995),
            (143, 993),
            (389, 636),
            (587, 465),
            (1883, 8883),
            (2375, 2376),
            (3268, 3269),
            (5060, 5061),
            (5672, 5671),
            (5985, 5986),
            (6667, 6697),
        ] {
            let clear = by_port.get(&clear_port).expect("cleartext counterpart row");
            let encrypted = by_port
                .get(&encrypted_port)
                .expect("encrypted counterpart row");
            assert!(
                clear.cleartext,
                "port {clear_port} cleartext baseline drifted"
            );
            assert!(
                !encrypted.cleartext,
                "port {encrypted_port} encrypted-transport flag drifted"
            );
        }
        for port in [67, 135, 445, 2049, 2375, 3389, 5432, 5986, 6443, 9100] {
            assert!(
                by_port
                    .get(&port)
                    .expect("internal boundary row")
                    .usually_internal,
                "port {port} usually-internal boundary drifted"
            );
        }
        for port in [20, 25, 53, 80, 123, 443, 6881, 9418, 51820] {
            assert!(
                !by_port
                    .get(&port)
                    .expect("external boundary row")
                    .usually_internal,
                "port {port} usually-internal boundary drifted"
            );
        }
    }

    #[test]
    fn schema_six_builder_tables_and_metadata_are_created() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        assert!(catalog_table_exists(&conn, "entry_expected_domains").unwrap());
        assert!(catalog_table_exists(&conn, "entry_location_hints").unwrap());
        assert!(catalog_table_exists(&conn, "entry_profile").unwrap());
        assert!(catalog_table_exists(&conn, "domain_purpose_tags").unwrap());
        assert!(catalog_table_exists(&conn, "port_metadata").unwrap());
        assert!(catalog_table_exists(&conn, "publisher_profile").unwrap());
        let composite_indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_identifier_type_value_protocol'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(composite_indexes, 1);
        let redundant_prefix_indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_identifier_type_value'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(redundant_prefix_indexes, 0);
        write_meta(&conn).expect("metadata");
        let schema: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(schema, "6");
    }

    #[test]
    fn schema_six_additive_constraints_and_checksum_are_active() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let empty_checksum = catalog_content_checksum(&conn).expect("empty checksum");
        conn.execute(
            "INSERT INTO port_metadata VALUES (443,'tcp','web',0,0,'HTTPS uses encrypted transport.','official-doc','https://example.com/docs')",
            [],
        )
        .expect("valid port metadata row");
        let with_port_checksum = catalog_content_checksum(&conn).expect("port checksum");
        assert_ne!(empty_checksum, with_port_checksum);
        for sql in [
            "INSERT INTO port_metadata VALUES (444,'sctp','web',0,0,'A factual note.','official-doc','https://example.com/docs')",
            "INSERT INTO port_metadata VALUES (445,'tcp','gaming',0,0,'A factual note.','official-doc','https://example.com/docs')",
            "INSERT INTO port_metadata VALUES (446,'tcp','web',2,0,'A factual note.','official-doc','https://example.com/docs')",
            "INSERT INTO port_metadata VALUES (447,'tcp','web',0,2,'A factual note.','official-doc','https://example.com/docs')",
            "INSERT INTO port_metadata VALUES (443,'tcp','web',0,0,'A factual note.','official-doc','https://example.com/docs')",
        ] {
            assert!(conn.execute(sql, []).is_err(), "constraint accepted: {sql}");
        }

        let before_publisher_checksum = with_port_checksum;
        conn.execute(
            "INSERT INTO publisher_profile VALUES ('example','Example Corporation','https://example.com/','example.com','update','official-doc','https://example.com/docs')",
            [],
        )
        .expect("valid publisher profile row");
        let with_publisher_checksum =
            catalog_content_checksum(&conn).expect("publisher profile checksum");
        assert_ne!(before_publisher_checksum, with_publisher_checksum);
        for sql in [
            "INSERT INTO publisher_profile VALUES ('example','Example Corporation','https://example.com/','example.org','update','official-doc','https://example.com/docs')",
            "INSERT INTO publisher_profile VALUES ('other','Other','https://example.com/','example.org','gaming','official-doc','https://example.com/docs')",
            "INSERT INTO publisher_profile VALUES ('other','Other','https://example.com/','example.org','update','real-install','install:test-host')",
        ] {
            assert!(conn.execute(sql, []).is_err(), "constraint accepted: {sql}");
        }
    }

    fn additive_import_source_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "spacenetmon-additive-catalog-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("additive test source dir");
        std::fs::write(dir.join("core-entries.tsv"), valid_entries_text()).unwrap();
        std::fs::write(dir.join("core-identifiers.tsv"), valid_identifiers_text()).unwrap();
        std::fs::write(
            dir.join("core-process-aliases.tsv"),
            "alias\tentry_name\tplatform\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("core-expected-domains.tsv"),
            valid_expected_domains_text(),
        )
        .unwrap();
        std::fs::write(
            dir.join("core-location-hints.tsv"),
            valid_location_hints_text(),
        )
        .unwrap();
        std::fs::write(dir.join("core-entry-profile.tsv"), valid_profile_text()).unwrap();
        std::fs::write(
            dir.join("domain-purpose-tags.tsv"),
            valid_domain_tags_text(),
        )
        .unwrap();
        std::fs::write(dir.join("port-metadata.tsv"), valid_port_metadata_text()).unwrap();
        std::fs::write(
            dir.join("publisher-profile.tsv"),
            valid_publisher_profile_text(),
        )
        .unwrap();
        std::fs::write(
            dir.join("core-related.tsv"),
            "entry_name\trelation\trelated_entry_name\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn additive_rows_import_into_schema_six_tables() {
        let dir = additive_import_source_dir();
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let icons = HashSet::from(["brand/example".to_string()]);
        let core_import = import_core_entries(&conn, &dir, &icons).expect("import additive rows");
        let stats = core_import.stats;
        assert_eq!(stats.expected_domains, 1);
        assert_eq!(stats.location_hints, 1);
        assert_eq!(stats.profiles, 1);
        assert_eq!(stats.domain_tags, 1);
        assert_eq!(stats.port_metadata, 1);
        assert_eq!(stats.publisher_profiles, 1);
        assert_eq!(stats.relations, 0);
        let domain: (String, String, String) = conn
            .query_row(
                "SELECT domain_suffix,purpose,source_ref FROM entry_expected_domains",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            domain,
            (
                "example.com".to_string(),
                "sync".to_string(),
                "https://example.com/docs".to_string()
            )
        );
        let profile: (String, String, i64) = conn
            .query_row(
                "SELECT if_blocked,background_class,dual_use FROM entry_profile",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            profile,
            (
                "Synchronization stops.".to_string(),
                "on-demand".to_string(),
                1
            )
        );
        let tag: (String, String, String) = conn
            .query_row(
                "SELECT domain_suffix,purpose,source_ref FROM domain_purpose_tags",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            tag,
            (
                "example.com".to_string(),
                "cloud-api".to_string(),
                "https://example.com/docs".to_string()
            )
        );
        let port: (i64, String, String, i64, i64, String) = conn
            .query_row(
                "SELECT port,protocols,purpose,cleartext,usually_internal,source_ref FROM port_metadata",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            port,
            (
                443,
                "tcp+udp".to_string(),
                "web".to_string(),
                0,
                0,
                "https://example.com/docs".to_string()
            )
        );
        let publisher: (String, String, String, String) = conn
            .query_row(
                "SELECT publisher_key,canonical_name,domain_suffix,purpose FROM publisher_profile",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            publisher,
            (
                "example".to_string(),
                "Example Corporation".to_string(),
                "example.com".to_string(),
                "update".to_string()
            )
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }
}
