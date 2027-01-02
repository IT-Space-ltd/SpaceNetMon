use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub use snm_core::catalog_publisher::normalize_publisher_key;

#[derive(Clone, Debug)]
pub struct CatalogServiceEntry {
    pub name: String,
    pub display_name: String,
    pub category: String,
    pub summary: String,
    /// Optional bundled offline brand icon id. Empty falls back to glyphs.
    pub icon: String,
    /// `(domain, is_domain_suffix)` pairs. Suffix identifiers cover the named
    /// domain and subdomains; exact domain identifiers cover only that name.
    pub domains: Vec<(String, bool)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogEntryAdditiveFacts {
    /// Factual user-visible effect when the application is blocked. Empty
    /// means no sourced project-curated effect exists.
    pub if_blocked: String,
    pub if_blocked_source_type: String,
    pub if_blocked_source_ref: String,
    /// One of the schema-controlled background-class values, or empty when
    /// no sourced fact exists.
    pub background_class: String,
    pub background_class_source_type: String,
    pub background_class_source_ref: String,
    pub dual_use: bool,
    pub dual_use_source_type: String,
    pub dual_use_source_ref: String,
    pub expected_domains: Vec<CatalogExpectedDomainFact>,
    pub location_hints: Vec<CatalogLocationHintFact>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogExpectedDomainFact {
    pub domain_suffix: String,
    pub purpose: String,
    pub source_type: String,
    pub source_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogLocationHintFact {
    pub os: String,
    pub install_folder: String,
    pub source_type: String,
    pub source_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CatalogDomainPurposeTag {
    pub domain_suffix: String,
    pub purpose: String,
    pub source_type: String,
    pub source_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPublisherProfile {
    pub publisher_key: String,
    pub canonical_name: String,
    pub homepage_url: String,
    pub domain_suffix: String,
    pub purpose: String,
    pub source_type: String,
    pub source_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPortMetadata {
    pub port: u16,
    pub protocols: String,
    pub purpose: String,
    pub cleartext: bool,
    pub usually_internal: bool,
    pub note: String,
    pub source_type: String,
    pub source_ref: String,
}

impl CatalogPortMetadata {
    pub fn supports_protocol(&self, protocol: &str) -> bool {
        match self.protocols.as_str() {
            "tcp+udp" => matches!(protocol, "tcp" | "udp"),
            exact => exact == protocol,
        }
    }

    fn all_protocols_label(&self) -> &'static str {
        match self.protocols.as_str() {
            "tcp" => "TCP",
            "udp" => "UDP",
            "tcp+udp" => "TCP+UDP",
            _ => "unknown transport",
        }
    }

    fn purpose_label(&self) -> String {
        match self.purpose.as_str() {
            "dns" => "DNS".into(),
            "iot" => "IoT".into(),
            "vpn" => "VPN".into(),
            other => other.replace('-', " "),
        }
    }

    /// Format the explanatory port fact in the stable plain-text shape used by
    /// later Assistant evidence blocks. This is display-only metadata and does
    /// not include advice or an enforcement/scoring judgement.
    pub fn evidence_display(&self) -> String {
        self.evidence_display_for_protocol(None)
    }

    /// Format the same fact with an observed TCP/UDP transport when that
    /// transport belongs to the curated port row; otherwise retain the row's
    /// complete transport label so evidence never overstates protocol support.
    pub fn evidence_display_for_protocol(&self, protocol: Option<&str>) -> String {
        let protocol = protocol
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .filter(|protocol| self.supports_protocol(protocol));
        let transport = protocol
            .as_deref()
            .map(str::to_uppercase)
            .unwrap_or_else(|| self.all_protocols_label().to_string());
        let encryption = if self.cleartext {
            "cleartext baseline"
        } else {
            "encrypted transport"
        };
        let locality = if self.usually_internal {
            "usually internal"
        } else {
            "not usually internal"
        };
        format!(
            "port {} ({}, {}): {}; {}; {}",
            self.port,
            transport,
            self.purpose_label(),
            encryption,
            locality,
            self.note
        )
    }
}

#[derive(Clone, Debug)]
pub struct CatalogMatch {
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
    pub source_id: String,
    pub source_label: String,
    pub source_url: String,
    pub attribution: String,
    pub licence: String,
    /// Optional bundled offline brand icon id (`brand/<id>`); empty means
    /// no exact brand mapping exists and callers must fall back to a glyph.
    pub icon: String,
    pub confidence: String,
    pub alternative_descriptions: usize,
    pub alternative_text: String,
    /// True when `display_name`/`summary`/`description`/`category` came from
    /// the user's own overrides rather than the verified catalog source.
    /// UI text must not present overridden values as catalog provenance.
    pub user_overridden: bool,
}

fn service_identifier_lookup_value(id_type: &str, value: &str) -> String {
    if matches!(id_type, "launchd_label" | "systemd_unit") {
        value.trim().to_string()
    } else {
        value.to_lowercase()
    }
}

pub struct Catalog {
    conn: Option<Connection>,
    ccbysa_conn: Option<Connection>,
    pub status: String,
}

impl Catalog {
    pub fn loading() -> Self {
        Self {
            conn: None,
            ccbysa_conn: None,
            status: "validating offline catalog in the background".into(),
        }
    }

    pub fn load() -> Self {
        let main_path = catalog_path("catalog.sqlite");
        let ccbysa_path = catalog_path("catalog-ccbysa.sqlite");
        let conn = main_path.as_deref().and_then(open_valid_catalog);
        let ccbysa_conn = ccbysa_path.as_deref().and_then(open_valid_catalog);
        let status = match (main_path.is_some(), conn.is_some(), ccbysa_conn.is_some()) {
            (false, _, true) => "ready without primary catalog".into(),
            (false, _, false) => "catalog not installed".into(),
            (true, true, true) => "ready".into(),
            (true, true, false) => "ready; CC BY-SA catalog unavailable".into(),
            (true, false, true) => "primary catalog checksum failed; using CC BY-SA catalog".into(),
            (true, false, false) => "catalog checksum failed".into(),
        };
        Self {
            conn,
            ccbysa_conn,
            status,
        }
    }

    pub fn is_available(&self) -> bool {
        self.conn.is_some() || self.ccbysa_conn.is_some()
    }

    fn lookup_both(
        &self,
        id_type: &str,
        value: &str,
        protocol: &str,
        confidence: &str,
    ) -> Option<CatalogMatch> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(found) = lookup_identifier(conn, id_type, value, protocol, confidence) {
                return Some(found);
            }
        }
        None
    }

    pub fn sources(&self) -> Vec<(String, String, String, String, usize)> {
        let mut merged: std::collections::BTreeMap<(String, String, String, String), usize> =
            Default::default();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT source_id, licence, attribution, source_url, COUNT(*) FROM entry_compat GROUP BY source_id, licence, attribution, source_url ORDER BY source_id",
            )
                && let Ok(rows) = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, i64>(4)? as usize)))
            {
                for row in rows.flatten() {
                    *merged.entry((row.0, row.1, row.2, row.3)).or_default() += row.4;
                }
            }
        }
        merged
            .into_iter()
            .map(|((a, b, c, d), count)| (a, b, c, d, count))
            .collect()
    }

    pub fn lookup_service_identifier(&self, id_type: &str, value: &str) -> Option<CatalogMatch> {
        self.lookup_both(
            id_type,
            &service_identifier_lookup_value(id_type, value),
            "",
            "exact",
        )
    }

    pub fn lookup_bundle_id_name_only(&self, value: &str) -> Option<CatalogMatch> {
        self.lookup_both("bundle_id", &value.to_lowercase(), "", "probable")
    }

    pub fn lookup_exe_path(&self, path: &str) -> Option<CatalogMatch> {
        let platform = current_protected_path_platform()?;
        self.lookup_exe_path_for_platform(path, platform)
    }

    fn lookup_exe_path_for_platform(&self, path: &str, platform: &str) -> Option<CatalogMatch> {
        if !matches!(platform, "linux" | "macos" | "windows") {
            return None;
        }
        let normalized = snm_core::catalog_path::normalize_catalog_exe_path(platform, path);
        if !snm_core::catalog_path::is_protected_catalog_exe_path(platform, &normalized) {
            return None;
        }
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(found) = lookup_protected_exe_path_identifier(conn, &normalized, platform) {
                return Some(found);
            }
        }
        None
    }

    pub fn lookup_process(&self, app: &str, exe: &str) -> Option<CatalogMatch> {
        let bundle_id = crate::identify::macos_bundle_identity(exe);
        self.lookup_process_with_bundle_id(app, exe, bundle_id.as_deref())
    }

    /// Strict post-scoring evidence for PB-C03: does the observed executable
    /// file name (or its extensionless stem) itself identify this exact entry?
    /// This deliberately excludes application/process aliases, bundle IDs,
    /// signing identifiers, service identifiers, and protected-path identity,
    /// because the owner-approved card wording claims a file-name match only.
    pub fn exe_file_name_matches_entry_for_platform(
        &self,
        entry_name: &str,
        exe: &str,
        platform: &str,
    ) -> bool {
        let entry_name = entry_name.trim();
        if entry_name.is_empty() {
            return false;
        }
        let file = cross_platform_file_name(exe).trim().to_lowercase();
        if file.is_empty() {
            return false;
        }
        let stem = cross_platform_file_stem(&file).trim().to_lowercase();
        let mut values = Vec::new();
        push_process_name_value(&mut values, &file);
        push_process_name_value(&mut values, &stem);
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            for value in &values {
                let matched = conn
                    .query_row(
                        "SELECT 1 FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
                         WHERE i.id_type='exe_name' AND i.value=?1 AND e.name=?2
                           AND (i.platform='any' OR i.platform=?3) LIMIT 1",
                        rusqlite::params![value, entry_name, platform],
                        |_| Ok(()),
                    )
                    .optional()
                    .ok()
                    .flatten()
                    .is_some();
                if matched {
                    return true;
                }
            }
        }
        false
    }

    pub fn lookup_process_with_bundle_id(
        &self,
        app: &str,
        exe: &str,
        bundle_id: Option<&str>,
    ) -> Option<CatalogMatch> {
        self.lookup_process_with_bundle_id_for_platform(
            app,
            exe,
            bundle_id,
            current_protected_path_platform().unwrap_or("unsupported"),
        )
    }

    fn lookup_process_with_bundle_id_for_platform(
        &self,
        app: &str,
        exe: &str,
        bundle_id: Option<&str>,
        platform: &str,
    ) -> Option<CatalogMatch> {
        if !exe.trim().is_empty()
            && let Some(found) = self.lookup_exe_path_for_platform(exe, platform)
        {
            return Some(found);
        }
        if let Some(bundle_id) = bundle_id.map(str::trim).filter(|value| !value.is_empty())
            && let Some(found) =
                self.lookup_both("bundle_id", &bundle_id.to_lowercase(), "", "probable")
        {
            return Some(found);
        }

        let values = process_name_values(app, exe);
        for value in &values {
            if let Some(found) = self.lookup_both("exe_name", value, "", "probable") {
                return Some(found);
            }
        }

        // Bounded packaging/process-name aliases are deliberately lower
        // priority than canonical executable identifiers.
        let mut alias_values = values.clone();
        for candidate in linux_package_alias_candidates(exe) {
            if !alias_values.contains(&candidate) {
                alias_values.push(candidate);
            }
        }
        for value in &alias_values {
            if let Some(found) = self.lookup_process_alias(value) {
                return Some(found);
            }
        }

        for value in &values {
            if let Some(stripped) = strip_trailing_version_suffix(value) {
                if self.has_only_incompatible_process_alias(value) {
                    continue;
                }
                return self.lookup_both("exe_name", &stripped, "", "probable");
            }
        }
        None
    }

    fn lookup_process_alias(&self, value: &str) -> Option<CatalogMatch> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(found) = lookup_process_alias_identifier(conn, value) {
                return Some(found);
            }
        }
        None
    }

    fn has_only_incompatible_process_alias(&self, value: &str) -> bool {
        let mut seen_alias = false;
        let mut seen_compatible_alias = false;
        let current_platform = current_catalog_platform();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let mut stmt = match conn.prepare_cached(
                "SELECT COALESCE(platform,'') FROM identifier WHERE id_type='process_alias' AND value=?1",
            ) {
                Ok(stmt) => stmt,
                Err(_) => continue,
            };
            let rows = match stmt.query_map([value], |row| row.get::<_, String>(0)) {
                Ok(rows) => rows,
                Err(_) => continue,
            };
            for platform in rows.flatten() {
                seen_alias = true;
                if platform == "any" || platform == current_platform {
                    seen_compatible_alias = true;
                }
            }
        }
        seen_alias && !seen_compatible_alias
    }

    pub fn lookup_service_identifier_all(&self, id_type: &str, value: &str) -> Vec<CatalogMatch> {
        let mut output = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            output.extend(lookup_identifier_all(
                conn,
                id_type,
                &service_identifier_lookup_value(id_type, value),
            ));
        }
        output
    }

    pub fn related_names(&self, entry_name: &str, relation: &str) -> Vec<String> {
        let mut output = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT DISTINCT e2.display_name,e2.name FROM related r
                 JOIN entry_compat e ON e.id=r.entry_id JOIN entry_compat e2 ON e2.id=r.related_entry_id
                 WHERE e.name=?1 AND r.relation=?2",
            ) && let Ok(rows) = stmt.query_map(rusqlite::params![entry_name, relation], |row| {
                let display = row.get::<_, String>(0).unwrap_or_default();
                let name = row.get::<_, String>(1).unwrap_or_default();
                Ok(if display.is_empty() { name } else { display })
            }) {
                for value in rows.flatten() {
                    if !value.is_empty() && !output.contains(&value) {
                        output.push(value);
                    }
                }
            }
        }
        output
    }

    /// Return domain suffixes from cloud-service entries linked to a process
    /// through `uses_domains`. Relation rows with non-process sources or
    /// non-cloud-service targets are ignored rather than trusted.
    pub fn linked_service_domains(&self, entry_name: &str) -> Vec<String> {
        let mut output = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT DISTINCT i.value FROM related r
                 JOIN entry_compat process ON process.id=r.entry_id
                 JOIN entry_compat service ON service.id=r.related_entry_id
                 JOIN identifier i ON i.entry_id=service.id
                 WHERE process.name=?1 AND process.kind='process'
                   AND service.kind='cloud_app' AND r.relation='uses_domains'
                   AND i.id_type='domain_suffix'
                 ORDER BY i.value",
            ) && let Ok(rows) = stmt.query_map([entry_name], |row| row.get::<_, String>(0))
            {
                for value in rows.flatten() {
                    if !value.is_empty() && !output.contains(&value) {
                        output.push(value);
                    }
                }
            }
        }
        output.sort();
        output.dedup();
        output
    }

    /// Fetch a catalog entry by its stable entry name (the `name` column,
    /// not an identifier lookup) with its display fields and domain
    /// identifiers. Used to show which domains a catalog service covers.
    pub fn service_entry(&self, entry_name: &str) -> Option<CatalogServiceEntry> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let mut stmt = match conn.prepare(
                "SELECT display_name,category,summary,icon FROM entry_compat WHERE name=?1 LIMIT 1",
            ) {
                Ok(stmt) => stmt,
                Err(_) => continue,
            };
            let Some((display, category, summary, icon)) = stmt
                .query_row([entry_name], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .optional()
                .ok()
                .flatten()
            else {
                continue;
            };
            let mut domains = Vec::new();
            if let Ok(mut domain_stmt) = conn.prepare(
                "SELECT DISTINCT i.value,i.id_type FROM identifier i
                 JOIN entry_compat e ON e.id=i.entry_id
                 WHERE e.name=?1 AND i.id_type IN ('domain','domain_suffix')
                 ORDER BY i.value",
            ) && let Ok(rows) = domain_stmt.query_map([entry_name], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            }) {
                for row in rows.flatten() {
                    if !domains
                        .iter()
                        .any(|(value, _): &(String, _)| *value == row.0)
                    {
                        domains.push((row.0, row.1 == "domain_suffix"));
                    }
                }
            }
            return Some(CatalogServiceEntry {
                name: entry_name.to_string(),
                display_name: if display.is_empty() {
                    entry_name.to_string()
                } else {
                    display
                },
                category,
                summary,
                icon,
                domains,
            });
        }
        None
    }

    /// Distinct lowercase catalog domain-suffix identifiers used as the
    /// deterministic well-known-service comparison set for DNS review. Exact
    /// host identifiers are deliberately excluded: the Assistant compares
    /// registrable/suffix service names, not every host row in the catalog.
    pub fn dns_behavior_domain_suffixes(&self) -> Vec<String> {
        let mut domains = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let Ok(mut stmt) =
                conn.prepare("SELECT DISTINCT value FROM identifier WHERE id_type='domain_suffix'")
            else {
                continue;
            };
            let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) else {
                continue;
            };
            domains.extend(rows.flatten().filter_map(|value| {
                let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
                (!value.is_empty()).then_some(value)
            }));
        }
        domains.sort();
        domains.dedup();
        domains
    }

    pub fn domains_for_entry(&self, entry_name: &str) -> Vec<String> {
        let Some(conn) = self.conn.as_ref() else {
            return Vec::new();
        };
        let mut stmt = match conn.prepare(
            "SELECT DISTINCT i.value FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
             WHERE e.name=?1 AND i.id_type IN ('domain','domain_suffix') ORDER BY length(i.value), i.value",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([entry_name], |row| row.get::<_, String>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn service_entries_with_domains(&self) -> Vec<CatalogServiceEntry> {
        let mut entries: Vec<CatalogServiceEntry> = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let Ok(mut stmt) = conn.prepare(
                "SELECT e.name,e.display_name,e.category,e.summary,e.icon,
                        group_concat(i.value || char(31) || i.id_type, char(30))
                 FROM entry_compat e JOIN identifier i ON i.entry_id=e.id
                 WHERE i.id_type IN ('domain','domain_suffix')
                 GROUP BY e.id,e.name,e.display_name,e.category,e.summary,e.icon
                 ORDER BY CASE e.source_id WHEN 'SRC-PROJECT' THEN 0 WHEN 'SRC-MSDOCS' THEN 1 ELSE 2 END, e.display_name, e.name",
            ) else {
                continue;
            };
            let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            }) else {
                continue;
            };
            for (name, display, category, summary, icon, packed) in rows.flatten() {
                if entries.iter().any(|entry| entry.name == name) {
                    continue;
                }
                let mut domains = Vec::new();
                for record in packed.split('\u{1e}') {
                    let Some((domain, id_type)) = record.split_once('\u{1f}') else {
                        continue;
                    };
                    if !domain.is_empty()
                        && !domains
                            .iter()
                            .any(|(existing, _): &(String, bool)| existing == domain)
                    {
                        domains.push((domain.to_string(), id_type == "domain_suffix"));
                    }
                }
                if !domains.is_empty() {
                    entries.push(CatalogServiceEntry {
                        display_name: if display.is_empty() {
                            name.clone()
                        } else {
                            display
                        },
                        name,
                        category,
                        summary,
                        icon,
                        domains,
                    });
                }
            }
        }
        entries
    }

    /// Return the schema-3/4/5 additive project-curated facts for an entry.
    ///
    /// These facts are explanatory review metadata only. They are deliberately
    /// outside `CatalogMatch`'s existing identity path so they cannot become a
    /// firewall input or an implicit Scorecard decision input by accident.
    /// Legacy schema-1/2 catalogs expose empty fact collections through the
    /// compatibility views rather than being rewritten or migrated in place.
    pub fn additive_facts_for_entry(&self, entry_name: &str) -> Option<CatalogEntryAdditiveFacts> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            let entry_id = conn
                .query_row(
                    "SELECT id FROM entry_compat WHERE name=?1 LIMIT 1",
                    [entry_name],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .ok()
                .flatten();
            if let Some(entry_id) = entry_id {
                return Some(load_additive_facts(conn, entry_id));
            }
        }
        None
    }

    /// Return the sourced publisher profile whose key matches the normalized
    /// publisher text. Legacy schema-1 through schema-5 catalogs expose an
    /// empty compatibility view and therefore return no profile. This is
    /// catalog metadata only; it is not identity proof, trust, enforcement,
    /// or a Scorecard input.
    pub fn publisher_profile_for(&self, publisher: &str) -> Option<CatalogPublisherProfile> {
        let key = normalize_publisher_key(publisher);
        if key.is_empty() {
            return None;
        }
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile_compat WHERE publisher_key=?1",
            ) && let Ok(Some(row)) = stmt
                .query_row([key.as_str()], |row| {
                    Ok(CatalogPublisherProfile {
                        publisher_key: row.get(0)?,
                        canonical_name: row.get(1)?,
                        homepage_url: row.get(2)?,
                        domain_suffix: row.get(3)?,
                        purpose: row.get(4)?,
                        source_type: row.get(5)?,
                        source_ref: row.get(6)?,
                    })
                })
                .optional()
            {
                return Some(row);
            }
        }
        None
    }

    /// Return sourced explanatory metadata for one port. Legacy schema-1/2/3/4
    /// catalogs expose an empty compatibility view and therefore return no row.
    /// The fact is display/review metadata only, never an enforcement or
    /// Scorecard decision input.
    pub fn port_metadata_for_port(&self, port: u16) -> Option<CatalogPortMetadata> {
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT port,protocols,purpose,cleartext,usually_internal,note,source_type,source_ref FROM port_metadata_compat WHERE port=?1",
            ) && let Ok(Some(row)) = stmt
                .query_row([port], |row| {
                    Ok(CatalogPortMetadata {
                        port: row.get::<_, u16>(0)?,
                        protocols: row.get(1)?,
                        purpose: row.get(2)?,
                        cleartext: row.get::<_, i64>(3)? != 0,
                        usually_internal: row.get::<_, i64>(4)? != 0,
                        note: row.get(5)?,
                        source_type: row.get(6)?,
                        source_ref: row.get(7)?,
                    })
                })
                .optional()
            {
                return Some(row);
            }
        }
        None
    }

    /// Return sourced global purpose tags for the longest matching domain
    /// suffix. Legacy schema-1/2/3 catalogs expose an empty compatibility
    /// view and therefore return no tags. These tags are explanatory review
    /// metadata only; they are not enforcement, firewall, or Scorecard inputs.
    pub fn domain_purpose_tags_for_domain(&self, domain: &str) -> Vec<CatalogDomainPurposeTag> {
        let domain = domain.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() {
            return Vec::new();
        }
        let labels = domain
            .split('.')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        for start in 0..labels.len() {
            let candidate = labels[start..].join(".");
            let mut tags = Vec::new();
            for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
                .into_iter()
                .flatten()
            {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags_compat WHERE domain_suffix=?1 ORDER BY purpose,source_type,source_ref",
                ) && let Ok(rows) = stmt.query_map([candidate.as_str()], |row| {
                    Ok(CatalogDomainPurposeTag {
                        domain_suffix: row.get(0)?,
                        purpose: row.get(1)?,
                        source_type: row.get(2)?,
                        source_ref: row.get(3)?,
                    })
                }) {
                    tags.extend(rows.flatten());
                }
            }
            tags.sort_by(|left, right| {
                (&left.purpose, &left.source_type, &left.source_ref).cmp(&(
                    &right.purpose,
                    &right.source_type,
                    &right.source_ref,
                ))
            });
            tags.dedup();
            if !tags.is_empty() {
                return tags;
            }
        }
        Vec::new()
    }

    pub fn lookup_domain(&self, domain: &str) -> Option<CatalogMatch> {
        let domain = domain.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() {
            return None;
        }
        let mut exact_host_matches = Vec::new();
        for conn in [self.conn.as_ref(), self.ccbysa_conn.as_ref()]
            .into_iter()
            .flatten()
        {
            exact_host_matches.extend(lookup_identifier_all(conn, "domain", &domain));
            exact_host_matches.extend(lookup_identifier_all(conn, "domain_suffix", &domain));
        }
        if !exact_host_matches.is_empty() {
            exact_host_matches.sort_by_key(|found| catalog_source_rank(&found.source_id));
            return exact_host_matches.into_iter().next();
        }
        let labels = domain
            .split('.')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        for start in 1..labels.len() {
            let candidate = labels[start..].join(".");
            if let Some(found) = self.lookup_both("domain_suffix", &candidate, "", "exact") {
                return Some(found);
            }
        }
        None
    }

    pub fn lookup_port(&self, port: u16, protocol: &str) -> Option<CatalogMatch> {
        self.lookup_both(
            "port",
            &port.to_string(),
            &protocol.to_lowercase(),
            "port_only",
        )
    }
}

fn load_additive_facts(conn: &Connection, entry_id: i64) -> CatalogEntryAdditiveFacts {
    let mut facts = CatalogEntryAdditiveFacts::default();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT if_blocked,if_blocked_source_type,if_blocked_source_ref,background_class,background_class_source_type,background_class_source_ref,dual_use,dual_use_source_type,dual_use_source_ref FROM entry_profile_compat WHERE entry_id=?1",
    ) && let Ok(Some(row_values)) = stmt
        .query_row([entry_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })
        .optional()
    {
        facts.if_blocked = row_values.0;
        facts.if_blocked_source_type = row_values.1;
        facts.if_blocked_source_ref = row_values.2;
        facts.background_class = row_values.3;
        facts.background_class_source_type = row_values.4;
        facts.background_class_source_ref = row_values.5;
        facts.dual_use = row_values.6 != 0;
        facts.dual_use_source_type = row_values.7;
        facts.dual_use_source_ref = row_values.8;
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT domain_suffix,purpose,source_type,source_ref FROM entry_expected_domains_compat WHERE entry_id=?1 ORDER BY domain_suffix,purpose",
    ) && let Ok(rows) = stmt.query_map([entry_id], |row| {
        Ok(CatalogExpectedDomainFact {
            domain_suffix: row.get(0)?,
            purpose: row.get(1)?,
            source_type: row.get(2)?,
            source_ref: row.get(3)?,
        })
    }) {
        facts.expected_domains = rows.flatten().collect();
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT os,install_folder,source_type,source_ref FROM entry_location_hints_compat WHERE entry_id=?1 ORDER BY os,install_folder",
    ) && let Ok(rows) = stmt.query_map([entry_id], |row| {
        Ok(CatalogLocationHintFact {
            os: row.get(0)?,
            install_folder: row.get(1)?,
            source_type: row.get(2)?,
            source_ref: row.get(3)?,
        })
    }) {
        facts.location_hints = rows.flatten().collect();
    }
    facts
}

pub fn identity_catalog_bundle_id(identity: &crate::identify::ItemIdentity) -> Option<String> {
    identity
        .service_identifiers
        .iter()
        .find(|(kind, _)| kind == "bundle_id")
        .map(|(_, value)| value.clone())
        .or_else(|| crate::identify::macos_bundle_identity(&identity.exe_path))
}

pub fn find_user_match_with_confidence(
    userdb: &crate::userdb::UserDb,
    identity: &crate::identify::ItemIdentity,
) -> Option<(crate::userdb::UserEntry, &'static str)> {
    for (kind, value) in &identity.service_identifiers {
        if let Some(entry) = userdb.lookup_identifier(kind, value) {
            return Some((entry, "exact"));
        }
    }
    if !identity.exe_path.is_empty()
        && let Some(entry) = userdb.lookup_identifier("exe_path", &identity.exe_path)
    {
        return Some((entry, "exact"));
    }
    for value in [
        identity.exe_name.clone(),
        crate::identify::normalize_exe_name(&identity.exe_name),
        identity.app_name.to_lowercase(),
    ] {
        if !value.is_empty()
            && let Some(entry) = userdb.lookup_identifier("exe_name", &value)
        {
            return Some((entry, "probable"));
        }
    }
    None
}

pub fn find_user_match(
    userdb: &crate::userdb::UserDb,
    identity: &crate::identify::ItemIdentity,
) -> Option<crate::userdb::UserEntry> {
    find_user_match_with_confidence(userdb, identity).map(|(entry, _)| entry)
}

pub fn user_entry_as_match(entry: &crate::userdb::UserEntry) -> CatalogMatch {
    CatalogMatch {
        kind: entry.kind.clone(),
        platform: entry.platform.clone(),
        name: entry.name.clone(),
        display_name: entry.display_name.clone(),
        summary: entry.summary.clone(),
        description: entry.description.clone(),
        publisher: entry.publisher.clone(),
        category: entry.category.clone(),
        homepage_url: entry.homepage_url.clone(),
        os_versions: entry.os_versions.clone(),
        default_startup: entry.default_startup.clone(),
        recommendation: entry.recommendation.clone(),
        source_id: "USER".into(),
        source_label: "Your entry".into(),
        source_url: entry.homepage_url.clone(),
        attribution: "User-provided information".into(),
        licence: "User data".into(),
        icon: String::new(),
        confidence: "exact".into(),
        alternative_descriptions: 0,
        alternative_text: String::new(),
        user_overridden: false,
    }
}

pub fn lookup_process_catalog_only(
    catalog: &Catalog,
    identity: &crate::identify::ItemIdentity,
    app_name: &str,
    exe: &str,
) -> Option<CatalogMatch> {
    let bundle_id = identity_catalog_bundle_id(identity);
    let mut found = None;
    if !identity.exe_path.is_empty() {
        found = catalog.lookup_exe_path(&identity.exe_path);
    }
    if found.is_none()
        && let Some(bundle_id) = bundle_id.as_deref()
    {
        found = catalog.lookup_bundle_id_name_only(bundle_id);
    }
    if found.is_none() && !identity.signing_identity.is_empty() {
        found = catalog.lookup_bundle_id_name_only(&identity.signing_identity);
    }
    if found.is_none() {
        for (kind, value) in &identity.service_identifiers {
            if kind == "bundle_id" {
                continue;
            }
            found = catalog.lookup_service_identifier(kind, value);
            if found.is_some() {
                break;
            }
        }
    }
    if found.is_none() {
        found = catalog.lookup_process_with_bundle_id(app_name, exe, bundle_id.as_deref());
    }
    found
}

pub fn lookup_process_catalog_with_user(
    catalog: &Catalog,
    userdb: &crate::userdb::UserDb,
    identity: &crate::identify::ItemIdentity,
    app_name: &str,
    exe: &str,
) -> Option<CatalogMatch> {
    if let Some((entry, confidence)) = find_user_match_with_confidence(userdb, identity) {
        let mut found = user_entry_as_match(&entry);
        found.confidence = confidence.into();
        return Some(found);
    }
    lookup_process_catalog_only(catalog, identity, app_name, exe)
}

fn process_name_values(app: &str, exe: &str) -> Vec<String> {
    process_name_values_for_platform(app, exe, cfg!(windows))
}

fn process_name_values_for_platform(app: &str, exe: &str, windows: bool) -> Vec<String> {
    let file = cross_platform_file_name(exe);
    let stem = cross_platform_file_stem(file);
    let mut values = Vec::new();
    if windows {
        push_process_name_value(&mut values, file);
        push_process_name_value(&mut values, app);
        push_process_name_value(&mut values, stem);
    } else {
        push_process_name_value(&mut values, app);
        push_process_name_value(&mut values, stem);
        push_process_name_value(&mut values, file);
    }
    values
}

fn push_process_name_value(values: &mut Vec<String>, value: &str) {
    let value = value.trim().to_lowercase();
    if !value.is_empty() && !values.contains(&value) {
        values.push(value);
    }
}

fn cross_platform_file_name(path: &str) -> &str {
    path.trim().rsplit(['/', '\\']).next().unwrap_or_default()
}

fn cross_platform_file_stem(file_name: &str) -> &str {
    let Some(dot) = file_name.rfind('.') else {
        return file_name;
    };
    if dot == 0 {
        file_name
    } else {
        &file_name[..dot]
    }
}

fn linux_package_alias_candidates(exe: &str) -> Vec<String> {
    let path = exe.trim().replace('\\', "/");
    let mut candidates = Vec::new();
    if let Some(rest) = path.strip_prefix("/app/")
        && let Some(first) = rest.split('/').next()
        && first.contains('.')
    {
        push_package_alias_candidate(&mut candidates, first);
    }
    if let Some(position) = path.find("/flatpak/app/") {
        let rest = &path[position + "/flatpak/app/".len()..];
        if let Some(first) = rest.split('/').next() {
            push_package_alias_candidate(&mut candidates, first);
        }
    }
    let snap_rest = path.strip_prefix("/snap/").or_else(|| {
        path.find("/snapd/snap/")
            .map(|pos| &path[pos + "/snapd/snap/".len()..])
    });
    if let Some(rest) = snap_rest
        && let Some(first) = rest.split('/').next()
    {
        push_package_alias_candidate(&mut candidates, first);
    }
    candidates.truncate(2);
    candidates
}

fn push_package_alias_candidate(candidates: &mut Vec<String>, value: &str) {
    let value = value.trim().to_lowercase();
    if value.is_empty()
        || value.len() > 120
        || value.chars().any(|ch| ch.is_control())
        || matches!(
            value.as_str(),
            "bin" | "lib" | "libexec" | "share" | "current"
        )
        || candidates.contains(&value)
    {
        return;
    }
    candidates.push(value);
}

fn strip_trailing_version_suffix(value: &str) -> Option<String> {
    for (start, _) in value.char_indices() {
        if !version_suffix_matches(&value[start..]) {
            continue;
        }
        let stripped = &value[..start];
        return (stripped.chars().count() >= 3).then(|| stripped.to_string());
    }
    None
}

fn version_suffix_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut position = 0;
    if matches!(bytes.get(position), Some(b'-' | b'_')) {
        position += 1;
    }
    if bytes.get(position) == Some(&b'v') {
        position += 1;
    }
    if !bytes.get(position).is_some_and(u8::is_ascii_digit) {
        return false;
    }
    while bytes.get(position).is_some_and(u8::is_ascii_digit) {
        position += 1;
    }
    loop {
        if bytes.get(position) != Some(&b'.') {
            break;
        }
        position += 1;
        if !bytes.get(position).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while bytes.get(position).is_some_and(u8::is_ascii_digit) {
            position += 1;
        }
    }
    position == bytes.len()
}

fn current_catalog_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// Protected executable-path evidence is explicit per operating system. In
/// particular, other Unix-like platforms must not inherit Linux distribution
/// package paths merely because process-alias fallback historically treats
/// non-Windows/non-macOS inventory as Linux-shaped.
fn current_protected_path_platform() -> Option<&'static str> {
    if cfg!(target_os = "windows") {
        Some("windows")
    } else if cfg!(target_os = "macos") {
        Some("macos")
    } else if cfg!(target_os = "linux") {
        Some("linux")
    } else {
        None
    }
}

fn lookup_process_alias_identifier(conn: &Connection, value: &str) -> Option<CatalogMatch> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence,e.icon
         FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
         WHERE i.id_type='process_alias' AND i.value=?1 AND (i.platform='any' OR i.platform=?2)
         ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 WHEN 'SRC-WINGET' THEN 7 ELSE 3 END, e.id LIMIT 1",
    ).ok()?;
    let mut rows = stmt
        .query(rusqlite::params![value, current_catalog_platform()])
        .ok()?;
    let row = rows.next().ok()??;
    Some(catalog_match(row, "probable"))
}

fn lookup_protected_exe_path_identifier(
    conn: &Connection,
    value: &str,
    platform: &str,
) -> Option<CatalogMatch> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence,e.icon
         FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
         WHERE i.id_type='exe_path' AND i.value=?1 AND i.platform=?2
         ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 WHEN 'SRC-WINGET' THEN 7 ELSE 3 END, e.id LIMIT 1",
    ).ok()?;
    let mut rows = stmt.query(rusqlite::params![value, platform]).ok()?;
    let row = rows.next().ok()??;
    Some(catalog_match(row, "protected_path"))
}

fn lookup_identifier(
    conn: &Connection,
    id_type: &str,
    value: &str,
    protocol: &str,
    confidence: &str,
) -> Option<CatalogMatch> {
    if protocol.is_empty() {
        let mut stmt = conn.prepare_cached(
            "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence,e.icon
             FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
             WHERE i.id_type=?1 AND i.value=?2 ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 WHEN 'SRC-WINGET' THEN 7 ELSE 3 END, e.id LIMIT 1",
        ).ok()?;
        let mut rows = stmt.query(rusqlite::params![id_type, value]).ok()?;
        let row = rows.next().ok()??;
        Some(catalog_match(row, confidence))
    } else {
        let mut stmt = conn.prepare_cached(
            "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence,e.icon
             FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
             WHERE i.id_type=?1 AND i.value=?2 AND i.protocol=?3 ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 WHEN 'SRC-WINGET' THEN 7 ELSE 3 END, e.id LIMIT 1",
        ).ok()?;
        let mut rows = stmt
            .query(rusqlite::params![id_type, value, protocol])
            .ok()?;
        let row = rows.next().ok()??;
        Some(catalog_match(row, confidence))
    }
}

fn lookup_identifier_all(conn: &Connection, id_type: &str, value: &str) -> Vec<CatalogMatch> {
    let mut stmt = match conn.prepare_cached(
        "SELECT e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.os_versions,e.default_startup,e.recommendation,e.source_id,e.source_url,e.attribution,e.licence,e.icon
         FROM identifier i JOIN entry_compat e ON e.id=i.entry_id
         WHERE i.id_type=?1 AND i.value=?2 ORDER BY CASE e.source_id WHEN 'SRC-MSDOCS' THEN 1 WHEN 'SRC-WIN-LOCAL' THEN 2 WHEN 'SRC-MAC-LOCAL' THEN 2 WHEN 'SRC-LINUX-LOCAL' THEN 2 WHEN 'SRC-PROJECT' THEN 3 WHEN 'SRC-V2FLY' THEN 4 WHEN 'SRC-WIKI' THEN 5 WHEN 'SRC-IANA' THEN 6 WHEN 'SRC-WINGET' THEN 7 ELSE 3 END, e.id",
    ) {
        Ok(stmt) => stmt,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(rusqlite::params![id_type, value], |row| {
        Ok(catalog_match(row, "exact"))
    })
    .map(|rows| rows.flatten().collect())
    .unwrap_or_default()
}

fn catalog_source_rank(source_id: &str) -> usize {
    match source_id {
        "SRC-MSDOCS" | "SRC-WIN-LOCAL" | "SRC-MAC-LOCAL" | "SRC-LINUX-LOCAL" => 0,
        "SRC-PROJECT" => 1,
        "SRC-V2FLY" => 2,
        "SRC-WIKI" => 3,
        "SRC-IANA" => 4,
        "SRC-WINGET" => 5,
        _ => 2,
    }
}

fn catalog_match(row: &rusqlite::Row<'_>, confidence: &str) -> CatalogMatch {
    let get = |index: usize| row.get::<_, String>(index).unwrap_or_default();
    let source_id = get(12);
    let source_url = get(13);
    let attribution = get(14);
    let licence = get(15);
    let icon = get(16);
    CatalogMatch {
        kind: get(0),
        platform: get(1),
        name: get(2),
        display_name: get(3),
        summary: get(4),
        description: get(5),
        publisher: get(6),
        category: get(7),
        homepage_url: get(8),
        os_versions: get(9),
        default_startup: get(10),
        recommendation: get(11),
        source_id: source_id.clone(),
        source_label: if source_id.is_empty() {
            licence.clone()
        } else {
            let source_name = match source_id.as_str() {
                "SRC-IANA" => "IANA",
                "SRC-MSDOCS" => "Microsoft Learn",
                "SRC-V2FLY" => "v2fly domain-list-community",
                "SRC-WIN-LOCAL" => "Collected Windows service data",
                "SRC-MAC-LOCAL" => "Collected macOS service data",
                "SRC-LINUX-LOCAL" => "This system",
                "SRC-WIKI" => "Wikipedia",
                "SRC-PROJECT" => "Space Net Monitor catalog",
                _ => source_id.as_str(),
            };
            format!("{source_name}, {licence}")
        },
        source_url,
        attribution,
        licence,
        icon,
        confidence: confidence.to_string(),
        alternative_descriptions: 0,
        alternative_text: String::new(),
        user_overridden: false,
    }
}

fn checksum_valid(conn: &Connection) -> bool {
    let expected = conn
        .query_row("SELECT value FROM meta WHERE key='sha256'", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap_or_default();
    if expected.is_empty() {
        return false;
    }
    catalog_content_checksum(conn)
        .map(|actual| actual == expected)
        .unwrap_or(false)
}

fn catalog_content_checksum(conn: &Connection) -> Option<String> {
    let entry_sql = if entry_table_has_icon(conn).ok()? {
        "SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,COALESCE(icon,'') FROM entry ORDER BY id"
    } else {
        // Schema 1 predates brand-icon mappings. Keep its checksum tuple
        // unchanged so previously imported valid catalogs remain readable.
        "SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution FROM entry ORDER BY id"
    };
    let mut queries = vec![
        entry_sql,
        "SELECT CAST(entry_id AS TEXT),id_type,value,COALESCE(protocol,''),COALESCE(platform,'') FROM identifier ORDER BY entry_id,id_type,value,COALESCE(protocol,'')",
        "SELECT CAST(entry_id AS TEXT),CAST(related_entry_id AS TEXT),relation FROM related ORDER BY entry_id,related_entry_id,relation",
    ];
    let additive_shape = additive_table_shape(conn).ok()?;
    if matches!(
        additive_shape,
        AdditiveTableShape::ExactV3
            | AdditiveTableShape::ExactV4
            | AdditiveTableShape::ExactV5
            | AdditiveTableShape::ExactV6
    ) {
        queries.extend([
            "SELECT CAST(entry_id AS TEXT),domain_suffix,purpose,source_type,source_ref FROM entry_expected_domains ORDER BY entry_id,domain_suffix,purpose,source_type,source_ref",
            "SELECT CAST(entry_id AS TEXT),os,install_folder,source_type,source_ref FROM entry_location_hints ORDER BY entry_id,os,install_folder,source_type,source_ref",
            "SELECT CAST(entry_id AS TEXT),if_blocked,if_blocked_source_type,if_blocked_source_ref,background_class,background_class_source_type,background_class_source_ref,CAST(dual_use AS TEXT),dual_use_source_type,dual_use_source_ref FROM entry_profile ORDER BY entry_id",
        ]);
    }
    if matches!(
        additive_shape,
        AdditiveTableShape::ExactV4 | AdditiveTableShape::ExactV5 | AdditiveTableShape::ExactV6
    ) {
        queries.push(
            "SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags ORDER BY domain_suffix,purpose,source_type,source_ref",
        );
    }
    if matches!(
        additive_shape,
        AdditiveTableShape::ExactV5 | AdditiveTableShape::ExactV6
    ) {
        queries.push(
            "SELECT CAST(port AS TEXT),protocols,purpose,CAST(cleartext AS TEXT),CAST(usually_internal AS TEXT),note,source_type,source_ref FROM port_metadata ORDER BY port",
        );
    }
    if matches!(additive_shape, AdditiveTableShape::ExactV6) {
        queries.push(
            "SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile ORDER BY publisher_key",
        );
    }
    let mut hasher = Sha256::new();
    for sql in queries {
        let mut stmt = conn.prepare(sql).ok()?;
        let column_count = stmt.column_count();
        let rows = stmt
            .query_map([], |row| {
                Ok((0..column_count)
                    .map(|index| row.get::<_, String>(index).unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .ok()?;
        for row in rows.flatten() {
            hasher.update(row.as_bytes());
            hasher.update(b"\n");
        }
    }
    Some(snm_core::hex_lower(hasher.finalize()))
}

fn open_valid_catalog(path: &Path) -> Option<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let schema = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap_or_default();
    let supported_schema = catalog_shape_supported(&conn, &schema).ok()?;
    if !supported_schema || !checksum_valid(&conn) {
        return None;
    }
    install_entry_compat_view(&conn).ok()?;
    install_additive_compat_views(&conn).ok()?;
    Some(conn)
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

fn table_column_names(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    // All callers pass schema-internal constant table names; SQLite does not
    // support binding object names in PRAGMA statements.
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    rows.collect()
}

fn table_columns_match(
    conn: &Connection,
    table: &str,
    expected: &[&str],
) -> rusqlite::Result<bool> {
    let columns = table_column_names(conn, table)?;
    Ok(columns.len() == expected.len()
        && columns
            .iter()
            .map(String::as_str)
            .zip(expected.iter().copied())
            .all(|(actual, expected)| actual == expected))
}

fn base_catalog_shape_valid(conn: &Connection, has_icon: bool) -> rusqlite::Result<bool> {
    let mut entry_columns = vec![
        "id",
        "kind",
        "platform",
        "name",
        "display_name",
        "summary",
        "description",
        "publisher",
        "category",
        "homepage_url",
        "os_versions",
        "default_startup",
        "recommendation",
        "source_id",
        "source_url",
        "source_version",
        "licence",
        "attribution",
    ];
    if has_icon {
        entry_columns.push("icon");
    }
    Ok(table_columns_match(conn, "meta", &["key", "value"])?
        && table_columns_match(conn, "entry", &entry_columns)?
        && table_columns_match(
            conn,
            "identifier",
            &["entry_id", "id_type", "value", "protocol", "platform"],
        )?
        && table_columns_match(
            conn,
            "related",
            &["entry_id", "related_entry_id", "relation"],
        )?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdditiveTableShape {
    Absent,
    ExactV3,
    ExactV4,
    ExactV5,
    ExactV6,
    Invalid,
}

fn additive_table_shape(conn: &Connection) -> rusqlite::Result<AdditiveTableShape> {
    let expected_tables: [(&str, &[&str]); 3] = [
        (
            "entry_expected_domains",
            &[
                "entry_id",
                "domain_suffix",
                "purpose",
                "source_type",
                "source_ref",
            ],
        ),
        (
            "entry_location_hints",
            &[
                "entry_id",
                "os",
                "install_folder",
                "source_type",
                "source_ref",
            ],
        ),
        (
            "entry_profile",
            &[
                "entry_id",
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
        ),
    ];
    let mut present = 0usize;
    let mut exact = true;
    for (table, columns) in expected_tables {
        let actual = table_column_names(conn, table)?;
        if actual.is_empty() {
            exact = false;
            continue;
        }
        present += 1;
        if actual.len() != columns.len()
            || !actual
                .iter()
                .map(String::as_str)
                .zip(columns.iter().copied())
                .all(|(actual, expected)| actual == expected)
        {
            exact = false;
        }
    }
    let v3_exact = present == expected_tables.len() && exact;
    let domain_columns = table_column_names(conn, "domain_purpose_tags")?;
    let domain_absent = domain_columns.is_empty();
    let domain_exact = table_columns_match(
        conn,
        "domain_purpose_tags",
        &["domain_suffix", "purpose", "source_type", "source_ref"],
    )?;
    let port_columns = table_column_names(conn, "port_metadata")?;
    let port_absent = port_columns.is_empty();
    let port_exact = table_columns_match(
        conn,
        "port_metadata",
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
    let publisher_columns = table_column_names(conn, "publisher_profile")?;
    let publisher_absent = publisher_columns.is_empty();
    let publisher_exact = table_columns_match(
        conn,
        "publisher_profile",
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
    Ok(
        if present == 0 && domain_absent && port_absent && publisher_absent {
            AdditiveTableShape::Absent
        } else if v3_exact && domain_absent && port_absent && publisher_absent {
            AdditiveTableShape::ExactV3
        } else if v3_exact && domain_exact && port_absent && publisher_absent {
            AdditiveTableShape::ExactV4
        } else if v3_exact && domain_exact && port_exact && publisher_absent {
            AdditiveTableShape::ExactV5
        } else if v3_exact && domain_exact && port_exact && publisher_exact {
            AdditiveTableShape::ExactV6
        } else {
            AdditiveTableShape::Invalid
        },
    )
}

fn catalog_shape_supported(conn: &Connection, schema: &str) -> rusqlite::Result<bool> {
    let has_icon = entry_table_has_icon(conn)?;
    if !base_catalog_shape_valid(conn, has_icon)? {
        return Ok(false);
    }
    let additive = additive_table_shape(conn)?;
    Ok(match (schema, has_icon, additive) {
        // Schema 1/2 remain readable unchanged. Schema 3/4/5 are additive-only:
        // the base tables keep the schema-2 shape, schema 3 has exactly the
        // three entry fact tables, schema 4 additionally has the exact global
        // domain-purpose tag table, schema 5 additionally has the exact
        // global port metadata table, and schema 6 additionally has the exact
        // global publisher profile table.
        ("1", false, AdditiveTableShape::Absent) => true,
        ("2", true, AdditiveTableShape::Absent) => true,
        ("3", true, AdditiveTableShape::ExactV3) => true,
        ("4", true, AdditiveTableShape::ExactV4) => true,
        ("5", true, AdditiveTableShape::ExactV5) => true,
        ("6", true, AdditiveTableShape::ExactV6) => true,
        _ => false,
    })
}

fn install_entry_compat_view(conn: &Connection) -> rusqlite::Result<()> {
    // All read queries use this compatibility view. Schema 1 catalogs get an
    // empty icon column while schema 2/3/4/5/6 exposes the curated brand mapping.
    // The view is temporary and therefore works for read-only catalog files.
    let sql = if entry_table_has_icon(conn)? {
        "CREATE TEMP VIEW IF NOT EXISTS entry_compat AS
         SELECT id,kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,COALESCE(icon,'') AS icon FROM entry"
    } else {
        "CREATE TEMP VIEW IF NOT EXISTS entry_compat AS
         SELECT id,kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,'' AS icon FROM entry"
    };
    conn.execute_batch(sql)
}

fn install_additive_compat_views(conn: &Connection) -> rusqlite::Result<()> {
    let shape = additive_table_shape(conn)?;
    if matches!(
        shape,
        AdditiveTableShape::ExactV3
            | AdditiveTableShape::ExactV4
            | AdditiveTableShape::ExactV5
            | AdditiveTableShape::ExactV6
    ) {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS entry_expected_domains_compat AS
             SELECT entry_id,domain_suffix,purpose,source_type,source_ref FROM entry_expected_domains;
             CREATE TEMP VIEW IF NOT EXISTS entry_location_hints_compat AS
             SELECT entry_id,os,install_folder,source_type,source_ref FROM entry_location_hints;
             CREATE TEMP VIEW IF NOT EXISTS entry_profile_compat AS
             SELECT entry_id,if_blocked,if_blocked_source_type,if_blocked_source_ref,background_class,background_class_source_type,background_class_source_ref,dual_use,dual_use_source_type,dual_use_source_ref FROM entry_profile",
        )?;
    } else {
        // Schema 1/2 catalogs are never migrated in place. These empty
        // temporary views give schema-3+ fact readers one stable query shape
        // while returning no additive facts for legacy files.
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS entry_expected_domains_compat AS
             SELECT CAST(NULL AS INTEGER) AS entry_id, CAST(NULL AS TEXT) AS domain_suffix, CAST(NULL AS TEXT) AS purpose, CAST(NULL AS TEXT) AS source_type, CAST(NULL AS TEXT) AS source_ref WHERE 0;
             CREATE TEMP VIEW IF NOT EXISTS entry_location_hints_compat AS
             SELECT CAST(NULL AS INTEGER) AS entry_id, CAST(NULL AS TEXT) AS os, CAST(NULL AS TEXT) AS install_folder, CAST(NULL AS TEXT) AS source_type, CAST(NULL AS TEXT) AS source_ref WHERE 0;
             CREATE TEMP VIEW IF NOT EXISTS entry_profile_compat AS
             SELECT CAST(NULL AS INTEGER) AS entry_id, CAST(NULL AS TEXT) AS if_blocked, CAST(NULL AS TEXT) AS if_blocked_source_type, CAST(NULL AS TEXT) AS if_blocked_source_ref, CAST(NULL AS TEXT) AS background_class, CAST(NULL AS TEXT) AS background_class_source_type, CAST(NULL AS TEXT) AS background_class_source_ref, CAST(NULL AS INTEGER) AS dual_use, CAST(NULL AS TEXT) AS dual_use_source_type, CAST(NULL AS TEXT) AS dual_use_source_ref WHERE 0",
        )?;
    }
    if matches!(
        shape,
        AdditiveTableShape::ExactV4 | AdditiveTableShape::ExactV5 | AdditiveTableShape::ExactV6
    ) {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS domain_purpose_tags_compat AS
             SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags",
        )
    } else {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS domain_purpose_tags_compat AS
             SELECT CAST(NULL AS TEXT) AS domain_suffix, CAST(NULL AS TEXT) AS purpose, CAST(NULL AS TEXT) AS source_type, CAST(NULL AS TEXT) AS source_ref WHERE 0",
        )
    }?;
    if matches!(
        shape,
        AdditiveTableShape::ExactV5 | AdditiveTableShape::ExactV6
    ) {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS port_metadata_compat AS
             SELECT port,protocols,purpose,cleartext,usually_internal,note,source_type,source_ref FROM port_metadata",
        )
    } else {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS port_metadata_compat AS
             SELECT CAST(NULL AS INTEGER) AS port, CAST(NULL AS TEXT) AS protocols, CAST(NULL AS TEXT) AS purpose, CAST(NULL AS INTEGER) AS cleartext, CAST(NULL AS INTEGER) AS usually_internal, CAST(NULL AS TEXT) AS note, CAST(NULL AS TEXT) AS source_type, CAST(NULL AS TEXT) AS source_ref WHERE 0",
        )
    }?;
    if matches!(shape, AdditiveTableShape::ExactV6) {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS publisher_profile_compat AS
             SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile",
        )
    } else {
        conn.execute_batch(
            "CREATE TEMP VIEW IF NOT EXISTS publisher_profile_compat AS
             SELECT CAST(NULL AS TEXT) AS publisher_key, CAST(NULL AS TEXT) AS canonical_name, CAST(NULL AS TEXT) AS homepage_url, CAST(NULL AS TEXT) AS domain_suffix, CAST(NULL AS TEXT) AS purpose, CAST(NULL AS TEXT) AS source_type, CAST(NULL AS TEXT) AS source_ref WHERE 0",
        )
    }
}

fn catalog_path(file_name: &str) -> Option<PathBuf> {
    if file_name == "catalog.sqlite"
        && let Some(path) = std::env::var_os("SPACENETMON_CATALOG")
    {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let exe = std::env::current_exe().ok();
    let exe_dir = exe.as_deref().and_then(Path::parent);
    catalog_candidates(file_name, exe_dir)
        .into_iter()
        .find(|path| path.exists())
}

fn catalog_candidates(file_name: &str, exe_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if file_name == "catalog.sqlite" {
        candidates.push(imported_catalog_path());
    }
    candidates.push(PathBuf::from("assets").join(file_name));
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("assets").join(file_name));
        candidates.push(dir.join("../assets").join(file_name));
        candidates.push(dir.join("../../assets").join(file_name));
        candidates.push(dir.join("../Resources/catalog").join(file_name));
        candidates.push(dir.join("../share/spacenetmon/catalog").join(file_name));
    }
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join(file_name),
    );
    candidates
}

pub fn imported_catalog_path() -> PathBuf {
    crate::userdb::user_db_path()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("imported-catalog.sqlite")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogBuildDateEvidence {
    /// No primary catalog file or build/version date exists. Missing catalog
    /// data is explicit evidence but is not itself the PB-H03 age trigger.
    Missing,
    Present {
        timestamp_unix_ms: i64,
    },
    /// A file or metadata field exists but cannot be read or interpreted.
    Unavailable,
}

fn parse_fixed_digits(value: &str, range: std::ops::Range<usize>) -> Option<i32> {
    let part = value.get(range)?;
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

fn parse_catalog_date_or_timestamp_ms(value: &str) -> Option<i64> {
    let value = value.trim();
    let year = parse_fixed_digits(value, 0..4)?;
    if value.as_bytes().get(4) != Some(&b'-') {
        return None;
    }
    let month = parse_fixed_digits(value, 5..7)?;
    if value.as_bytes().get(7) != Some(&b'-') {
        return None;
    }
    let day = parse_fixed_digits(value, 8..10)?;
    let month = time::Month::try_from(u8::try_from(month).ok()?).ok()?;
    let date = time::Date::from_calendar_date(year, month, u8::try_from(day).ok()?).ok()?;
    if value.len() == 10 {
        return Some(
            time::PrimitiveDateTime::new(date, time::Time::MIDNIGHT)
                .assume_utc()
                .unix_timestamp()
                .saturating_mul(1000),
        );
    }
    if value.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    let hour = parse_fixed_digits(value, 11..13)?;
    if value.as_bytes().get(13) != Some(&b':') {
        return None;
    }
    let minute = parse_fixed_digits(value, 14..16)?;
    if value.as_bytes().get(16) != Some(&b':') {
        return None;
    }
    let second = parse_fixed_digits(value, 17..19)?;
    let time_of_day = time::Time::from_hms(
        u8::try_from(hour).ok()?,
        u8::try_from(minute).ok()?,
        u8::try_from(second).ok()?,
    )
    .ok()?;
    let mut rest = &value[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        rest = &fraction[digits..];
    }
    let offset_seconds = if rest == "Z" {
        0
    } else if rest.len() == 6 && matches!(rest.as_bytes()[0], b'+' | b'-') {
        let sign = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        if rest.as_bytes()[3] != b':' {
            return None;
        }
        let hours = parse_fixed_digits(rest, 1..3)?;
        let minutes = parse_fixed_digits(rest, 4..6)?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        sign * (hours * 3600 + minutes * 60)
    } else {
        return None;
    };
    let local = time::PrimitiveDateTime::new(date, time_of_day)
        .assume_utc()
        .unix_timestamp();
    Some(
        local
            .saturating_sub(i64::from(offset_seconds))
            .saturating_mul(1000),
    )
}

fn catalog_meta_value(conn: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT value FROM meta WHERE key=?1",
        rusqlite::params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
}

/// Reads only the primary catalog's already-existing build/version metadata.
/// The caller uses this on the review worker; no catalog rebuild, validation
/// write, or new polling path is involved.
pub fn primary_catalog_build_date_evidence() -> CatalogBuildDateEvidence {
    let Some(path) = catalog_path("catalog.sqlite") else {
        return CatalogBuildDateEvidence::Missing;
    };
    let Ok(conn) = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return CatalogBuildDateEvidence::Unavailable;
    };
    let build_date = match catalog_meta_value(&conn, "build_date") {
        Ok(value) => value,
        Err(_) => return CatalogBuildDateEvidence::Unavailable,
    };
    if let Some(value) = build_date.filter(|value| !value.trim().is_empty()) {
        return parse_catalog_date_or_timestamp_ms(&value)
            .map_or(CatalogBuildDateEvidence::Unavailable, |timestamp_unix_ms| {
                CatalogBuildDateEvidence::Present { timestamp_unix_ms }
            });
    }
    let catalog_version = match catalog_meta_value(&conn, "catalog_version") {
        Ok(value) => value,
        Err(_) => return CatalogBuildDateEvidence::Unavailable,
    };
    let Some(value) = catalog_version.filter(|value| !value.trim().is_empty()) else {
        return CatalogBuildDateEvidence::Missing;
    };
    parse_catalog_date_or_timestamp_ms(&value)
        .map_or(CatalogBuildDateEvidence::Unavailable, |timestamp_unix_ms| {
            CatalogBuildDateEvidence::Present { timestamp_unix_ms }
        })
}

pub fn validate_catalog_file(path: &Path) -> Result<(), String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| err.to_string())?;
    let schema = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|err| err.to_string())?;
    let supported_schema =
        catalog_shape_supported(&conn, &schema).map_err(|err| err.to_string())?;
    if !supported_schema {
        return Err(format!(
            "unsupported catalog schema version or table shape {schema}"
        ));
    }
    if !checksum_valid(&conn) {
        return Err("catalog checksum verification failed".into());
    }
    Ok(())
}

fn copy_validated_catalog_file(path: &Path, destination: &Path) -> Result<(), String> {
    validate_catalog_file(path)?;
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    std::fs::copy(path, destination).map_err(|err| err.to_string())?;
    Ok(())
}

pub fn import_catalog_file(path: &Path) -> Result<PathBuf, String> {
    let destination = imported_catalog_path();
    copy_validated_catalog_file(path, &destination)?;
    Ok(destination)
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-app/catalog.rs"]
mod tests;
