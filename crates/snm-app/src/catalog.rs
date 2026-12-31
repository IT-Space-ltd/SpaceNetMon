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

    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self {
            conn: None,
            ccbysa_conn: None,
            status: "empty test catalog".into(),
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
mod tests {
    use super::*;

    #[test]
    fn catalog_build_date_parser_accepts_date_and_rfc3339_shapes() {
        assert_eq!(
            parse_catalog_date_or_timestamp_ms("2026-12-25"),
            Some(
                time::Date::from_calendar_date(2026, time::Month::December, 25)
                    .expect("valid date")
                    .midnight()
                    .assume_utc()
                    .unix_timestamp()
                    * 1000
            )
        );
        assert_eq!(
            parse_catalog_date_or_timestamp_ms("2026-12-25T01:02:03.123456789Z"),
            Some(
                time::Date::from_calendar_date(2026, time::Month::December, 25)
                    .expect("valid date")
                    .with_hms(1, 2, 3)
                    .expect("valid time")
                    .assume_utc()
                    .unix_timestamp()
                    * 1000
            )
        );
        assert_eq!(
            parse_catalog_date_or_timestamp_ms("2026-12-25T03:02:03+02:00"),
            parse_catalog_date_or_timestamp_ms("2026-12-25T01:02:03Z")
        );
        assert_eq!(
            parse_catalog_date_or_timestamp_ms("2026-12-25T03:32:03+02:30"),
            parse_catalog_date_or_timestamp_ms("2026-12-25T01:02:03Z")
        );
        for invalid in [
            "",
            "25/12/2026",
            "2026-12-25T01:02:03",
            "2026-02-31",
            "2026-12-25T01:02:03+24:00",
            "2026-12-25T01:02:03+02:60",
        ] {
            assert_eq!(parse_catalog_date_or_timestamp_ms(invalid), None);
        }
    }

    #[test]
    fn loading_catalog_is_explicitly_unavailable_until_validation_finishes() {
        let catalog = Catalog::loading();
        assert!(!catalog.is_available());
        assert_eq!(
            catalog.status,
            "validating offline catalog in the background"
        );
    }

    #[test]
    fn builtin_firewall_rule_seeds_resolve_to_catalog_domains() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        for os in ["linux", "windows", "macos"] {
            let seeds = snm_core::builtin_service_rule_seeds(os);
            assert!(!seeds.is_empty(), "no built-in service seeds for {os}");
            for seed in seeds {
                let entry = catalog
                    .service_entry(seed.catalog_entry)
                    .unwrap_or_else(|| {
                        panic!(
                            "{}: catalog entry '{}' missing",
                            seed.id, seed.catalog_entry
                        )
                    });
                let bare = seed.domain.trim_start_matches("*.");
                assert!(
                    entry
                        .domains
                        .iter()
                        .any(|(value, _)| value == bare || value == seed.domain),
                    "{}: domain {} not among catalog identifiers of {}",
                    seed.id,
                    seed.domain,
                    entry.name
                );
            }
        }
    }

    #[test]
    fn bundled_catalog_reads_core_and_port_entries() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            // Some CI invocations do not have the generated asset yet.
            return;
        }
        assert!(catalog.lookup_port(443, "tcp").is_some());
        assert!(catalog.lookup_domain("www.netflix.com").is_some());
        let dnscache_matches = catalog.lookup_service_identifier_all("win_service", "dnscache");
        assert!(dnscache_matches.len() > 1);
        assert!(
            dnscache_matches
                .iter()
                .any(|item| item.source_label.contains("Wikipedia"))
        );
        assert!(!catalog.related_names("dnscache", "hosted_by").is_empty());
    }

    #[test]
    fn project_additions_are_lookupable_by_platform_identifier_type() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }

        let defender = catalog
            .lookup_process("msmpeng", "MsMpEng.exe")
            .expect("Defender process");
        assert_eq!(defender.name, "msmpeng");
        assert_eq!(defender.confidence, "probable");
        assert_eq!(defender.source_id, "SRC-PROJECT");

        let safari = catalog
            .lookup_bundle_id_name_only("com.apple.Safari")
            .expect("Safari bundle");
        assert_eq!(safari.name, "safari");
        assert_eq!(safari.confidence, "probable");
        assert_eq!(safari.source_id, "SRC-PROJECT");

        let chrony = catalog
            .lookup_service_identifier("systemd_unit", "chrony.service")
            .expect("chrony unit");
        assert_eq!(chrony.name, "chronyd");
        assert_eq!(chrony.confidence, "exact");
        assert_eq!(chrony.source_id, "SRC-PROJECT");

        let ubuntu = catalog
            .lookup_domain("archive.ubuntu.com")
            .expect("Ubuntu archive");
        assert_eq!(ubuntu.name, "ubuntu-package-updates");
        assert_eq!(ubuntu.confidence, "exact");
        assert_eq!(ubuntu.source_id, "SRC-PROJECT");
    }

    #[derive(Debug)]
    struct CoverageNameRow {
        line_number: usize,
        platform: String,
        app_name: String,
        exe_or_bundle_id: String,
        expected_display_name: String,
    }

    fn parse_coverage_names(text: &str) -> Result<Vec<CoverageNameRow>, String> {
        let header = text.lines().next().unwrap_or_default();
        if header != "platform\tapp_name\texe_name_or_bundle_id\texpected_display_name" {
            return Err("coverage-names.tsv has an unexpected header".into());
        }
        let mut rows = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (line_index, line) in text.lines().enumerate().skip(1) {
            let line_number = line_index + 1;
            if line.trim().is_empty() {
                continue;
            }
            if line.contains('\r') {
                return Err(format!(
                    "coverage-names.tsv line {line_number}: use LF line endings"
                ));
            }
            let columns = line.split('\t').collect::<Vec<_>>();
            if columns.len() != 4 {
                return Err(format!(
                    "coverage-names.tsv line {line_number}: expected 4 columns, found {}",
                    columns.len()
                ));
            }
            if columns.iter().any(|column| column.trim().is_empty()) {
                return Err(format!(
                    "coverage-names.tsv line {line_number}: empty coverage column"
                ));
            }
            let platform = columns[0].trim().to_lowercase();
            if !matches!(platform.as_str(), "any" | "linux" | "windows" | "macos") {
                return Err(format!(
                    "coverage-names.tsv line {line_number}: unsupported platform {platform}"
                ));
            }
            let row = CoverageNameRow {
                line_number,
                platform,
                app_name: columns[1].trim().to_string(),
                exe_or_bundle_id: columns[2].trim().to_string(),
                expected_display_name: columns[3].trim().to_string(),
            };
            if !seen.insert((
                row.platform.clone(),
                row.app_name.clone(),
                row.exe_or_bundle_id.clone(),
            )) {
                return Err(format!(
                    "coverage-names.tsv line {line_number}: duplicate coverage row"
                ));
            }
            rows.push(row);
        }
        Ok(rows)
    }

    fn coverage_platform_matches(row_platform: &str, identifier_platform: &str) -> bool {
        let identifier_platform = identifier_platform.trim().to_lowercase();
        identifier_platform.is_empty()
            || identifier_platform == "any"
            || row_platform == "any"
            || identifier_platform == row_platform
    }

    const COVERAGE_NO_PROTECTED_PATH_MATCH: &str = "<no protected-path match>";

    fn coverage_identifier_rows(conn: &Connection, value: &str) -> Vec<(String, String, String)> {
        let normalized_name = value.trim().trim_end_matches('.').to_lowercase();
        let normalized_path = snm_core::catalog_path::normalize_runtime_exe_path(value);
        let mut stmt = conn
            .prepare(
                "SELECT e.name,i.id_type,COALESCE(i.platform,'') FROM identifier i
                 JOIN entry_compat e ON e.id=i.entry_id
                 WHERE (i.value=?1 AND i.id_type IN ('exe_name','bundle_id','systemd_unit','win_service'))
                    OR (i.value=?2 AND i.id_type='exe_path')
                    OR (i.value=?3 AND i.id_type='launchd_label')",
            )
            .expect("coverage identifier query");
        stmt.query_map(
            rusqlite::params![normalized_name, normalized_path, value.trim()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .expect("coverage identifier rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("coverage identifier row values")
    }

    #[test]
    fn coverage_names_resolve_through_production_catalog_lookup() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let coverage_path = workspace_root
            .join("catalog-sources")
            .join("coverage-names.tsv");
        let text = std::fs::read_to_string(&coverage_path).expect("coverage-names.tsv must exist");
        let rows = parse_coverage_names(&text).expect("coverage-names.tsv must be valid");
        assert!(
            rows.len() >= 40,
            "CB05 requires at least 40 coverage rows, found {}",
            rows.len()
        );

        let catalog_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join("catalog.sqlite");
        let conn = open_valid_catalog(&catalog_path)
            .expect("bundled checksummed catalog must open for coverage test");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        let conn = catalog.conn.as_ref().expect("coverage catalog connection");
        for row in rows {
            if row.expected_display_name == COVERAGE_NO_PROTECTED_PATH_MATCH {
                assert!(
                    catalog
                        .lookup_exe_path_for_platform(&row.exe_or_bundle_id, &row.platform)
                        .is_none(),
                    "coverage line {}: {} must not match a protected executable path",
                    row.line_number,
                    row.exe_or_bundle_id
                );
                continue;
            }
            let identifier_rows = coverage_identifier_rows(conn, &row.exe_or_bundle_id);
            assert!(
                !identifier_rows.is_empty(),
                "coverage line {}: {} is not an existing process, bundle, service, launchd, or path identifier",
                row.line_number,
                row.exe_or_bundle_id
            );
            let owned_identifier_rows: Vec<_> = identifier_rows
                .iter()
                .filter(|identifier| {
                    identifier.0.eq_ignore_ascii_case(&row.app_name)
                        && coverage_platform_matches(&row.platform, &identifier.2)
                })
                .collect();
            assert!(
                !owned_identifier_rows.is_empty(),
                "coverage line {}: identifier {} is not owned by app entry {} for platform {}",
                row.line_number,
                row.exe_or_bundle_id,
                row.app_name,
                row.platform
            );

            let is_path_row = owned_identifier_rows
                .iter()
                .any(|identifier| identifier.1 == "exe_path");
            let service_row_type = owned_identifier_rows.iter().find_map(|identifier| {
                matches!(
                    identifier.1.as_str(),
                    "launchd_label" | "systemd_unit" | "win_service"
                )
                .then_some(identifier.1.as_str())
            });
            let is_bundle_row = owned_identifier_rows
                .iter()
                .any(|identifier| identifier.1 == "bundle_id");
            let found = if is_path_row {
                catalog.lookup_exe_path_for_platform(&row.exe_or_bundle_id, &row.platform)
            } else if is_bundle_row {
                catalog.lookup_process_with_bundle_id(
                    &row.app_name,
                    "",
                    Some(&row.exe_or_bundle_id),
                )
            } else if let Some(service_id_type) = service_row_type {
                catalog.lookup_service_identifier(service_id_type, &row.exe_or_bundle_id)
            } else {
                catalog.lookup_process(&row.app_name, &row.exe_or_bundle_id)
            };
            let found = found.unwrap_or_else(|| {
                panic!(
                    "coverage line {}: {} did not resolve through catalog lookup",
                    row.line_number, row.exe_or_bundle_id
                )
            });
            if is_path_row {
                assert_eq!(
                    found.confidence, "protected_path",
                    "coverage line {}: executable-path match must use protected-path confidence",
                    row.line_number
                );
            } else if is_bundle_row {
                assert_eq!(
                    found.confidence, "probable",
                    "coverage line {}: bundle-id match must remain name-only confidence",
                    row.line_number
                );
            }
            assert_eq!(
                found.display_name, row.expected_display_name,
                "coverage line {}: wrong display name for {}",
                row.line_number, row.exe_or_bundle_id
            );
        }
        assert!(
            catalog
                .lookup_exe_path_for_platform(r"C:\Users\coverage-user\svchost.exe", "windows")
                .is_none(),
            "a user-writable svchost.exe copy must not match the protected System32 catalog path"
        );
    }

    #[test]
    fn coverage_names_parser_rejects_malformed_rows() {
        let valid_header = "platform\tapp_name\texe_name_or_bundle_id\texpected_display_name\n";
        let error = parse_coverage_names(&format!("{valid_header}linux\tapp\texe\n")).unwrap_err();
        assert!(error.contains("expected 4 columns"), "{error}");
        let error = parse_coverage_names(&format!("{valid_header}plan9\tapp\texe\tExpected\n"))
            .unwrap_err();
        assert!(error.contains("unsupported platform"), "{error}");
        let duplicate =
            format!("{valid_header}linux\tapp\texe\tExpected\nlinux\tapp\texe\tExpected\n");
        let error = parse_coverage_names(&duplicate).unwrap_err();
        assert!(error.contains("duplicate coverage row"), "{error}");
    }

    #[test]
    fn process_aliases_are_platform_scoped_and_carry_catalog_icons() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }

        let firefox = catalog.lookup_process("firefox-esr", "/usr/bin/firefox-esr");
        #[cfg(target_os = "linux")]
        {
            let firefox = firefox.expect("firefox-esr alias on Linux");
            assert_eq!(firefox.name, "firefox");
            assert_eq!(firefox.confidence, "probable");
            assert_eq!(firefox.icon, "brand/firefoxbrowser");
        }
        #[cfg(not(target_os = "linux"))]
        assert!(firefox.is_none());

        let obs32 = catalog.lookup_process("obs32", "obs32");
        if cfg!(target_os = "windows") {
            assert_eq!(obs32.expect("obs32 alias on Windows").name, "obs-studio");
        } else {
            assert!(obs32.is_none(), "Windows-only obs32 alias must not match");
        }

        let insiders = catalog
            .lookup_process("code-insiders", "code-insiders")
            .expect("platform-independent code-insiders alias");
        assert_eq!(insiders.name, "code");

        let vscodium = catalog
            .lookup_process("codium", "/usr/bin/codium")
            .expect("VSCodium process identifier");
        assert_eq!(vscodium.name, "vscodium");
        assert_eq!(vscodium.icon, "brand/vscodium");
    }

    #[test]
    fn bundled_catalog_exposes_core_entry_brand_icons() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        let chrome = catalog
            .lookup_process("chrome", "/opt/google/chrome/chrome")
            .expect("Chrome process");
        assert_eq!(chrome.icon, "brand/googlechrome");
        let netflix = catalog
            .service_entry("netflix")
            .expect("Netflix service entry");
        assert_eq!(netflix.icon, "brand/netflix");
    }

    #[test]
    fn specific_project_domain_rows_win_over_parent_domains() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }

        for host in ["ocsp.apple.com", "test.ocsp.apple.com"] {
            let found = catalog
                .lookup_domain(host)
                .expect("Apple certificate check");
            assert_eq!(found.name, "apple-certificate-checks");
            assert_eq!(found.source_id, "SRC-PROJECT");
        }
        for host in ["archive.ubuntu.com", "mirror.archive.ubuntu.com"] {
            let found = catalog.lookup_domain(host).expect("Ubuntu archive");
            assert_eq!(found.name, "ubuntu-package-updates");
            assert_eq!(found.source_id, "SRC-PROJECT");
        }
    }

    #[test]
    fn catalog_service_entries_expand_domain_identifier_types() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        let entries = catalog.service_entries_with_domains();
        let netflix = entries
            .iter()
            .find(|entry| entry.name == "netflix")
            .expect("Netflix service entry");
        assert!(
            netflix
                .domains
                .iter()
                .any(|(domain, suffix)| { domain == "netflix.com" && *suffix })
        );
        assert!(entries.iter().all(|entry| !entry.domains.is_empty()));
    }

    #[test]
    fn missing_catalog_degrades_to_no_matches() {
        let catalog = Catalog {
            conn: None,
            ccbysa_conn: None,
            status: "catalog not installed".into(),
        };
        assert!(catalog.lookup_process("msmpeng", "MsMpEng.exe").is_none());
        assert!(catalog.lookup_domain("archive.ubuntu.com").is_none());
        assert!(catalog.lookup_port(443, "tcp").is_none());
    }

    #[test]
    fn single_item_lookup_performance() {
        let catalog = Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        let mut timings = Vec::new();
        for index in 0_usize..120 {
            let start = std::time::Instant::now();
            if index.is_multiple_of(2) {
                assert!(catalog.lookup_domain("www.netflix.com").is_some());
            } else {
                assert!(catalog.lookup_port(443, "tcp").is_some());
            }
            timings.push(start.elapsed());
        }
        timings.sort();
        let p95 = timings[(timings.len() as f64 * 0.95) as usize - 1];
        assert!(
            p95 < std::time::Duration::from_millis(5),
            "catalog p95 lookup was {p95:?}"
        );
    }

    #[test]
    #[ignore = "performance benchmark evidence; run serially in the final gate"]
    fn process_lookup_cache_misses_measure_below_one_millisecond() {
        // Open the exact bundled artifacts rather than Catalog::load so a
        // user-imported replacement catalog cannot change the benchmark input.
        let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        let catalog = Catalog {
            conn: Some(
                open_valid_catalog(&assets.join("catalog.sqlite"))
                    .expect("bundled checksummed catalog must open for budget test"),
            ),
            ccbysa_conn: Some(
                open_valid_catalog(&assets.join("catalog-ccbysa.sqlite"))
                    .expect("bundled CC BY-SA catalog must open for budget test"),
            ),
            status: "ready".into(),
        };

        // Each measured sample is the production catalog-only body used after
        // the UI process LRU misses: protected-path/platform gate,
        // service-identifier, three distinct exact-name candidates, aliases,
        // incompatible-alias, and version-fallback lookups for a previously
        // unseen Linux-shaped identity. One untimed identical lookup warms
        // catalog pages and the fixed prepared statements; SQLite does not cache
        // negative query results, and the timed call still bypasses the UI LRU.
        let mut timings = Vec::new();
        for index in 0..160 {
            let prefix = char::from(b'a' + (index % 26) as u8);
            let name = format!("{prefix}zzuncatalogued{index}");
            let exe = format!("/opt/{name}/bin/{name}-worker.bin");
            let identity = crate::identify::ItemIdentity {
                pid: 1,
                app_name: name.clone(),
                exe_path: exe.clone(),
                exe_name: name.clone(),
                service_identifiers: vec![("systemd_unit".to_string(), format!("{name}.service"))],
                enriched: true,
                ..Default::default()
            };
            assert!(lookup_process_catalog_only(&catalog, &identity, &name, &exe).is_none());
            let start = std::time::Instant::now();
            assert!(lookup_process_catalog_only(&catalog, &identity, &name, &exe).is_none());
            timings.push(start.elapsed());
        }
        timings.sort();
        let p50 = timings[timings.len() / 2];
        let p95_index = (timings.len() * 95).div_ceil(100) - 1;
        let p95 = timings[p95_index];
        let maximum = timings[timings.len() - 1];
        let over_budget = timings
            .iter()
            .filter(|timing| **timing >= std::time::Duration::from_millis(1))
            .count();
        println!(
            "CB06 catalog process lookup cache-miss evidence (catalog pages and fixed prepared statements pre-warmed): {} samples, p50 {:?}, p95 {:?}, max {:?}, over_1ms={}",
            timings.len(),
            p50,
            p95,
            maximum,
            over_budget
        );
        assert!(
            p95 < std::time::Duration::from_millis(1),
            "process lookup cache-miss p95 was {p95:?}"
        );
    }

    type LookupTestIdentifier = (usize, String, String, String);

    fn lookup_test_path(label: &str) -> PathBuf {
        schema_test_path(&format!("lookup-{label}"))
    }

    fn write_lookup_test_catalog(
        path: &Path,
        entries: &[(&str, &str)],
        identifiers: &[LookupTestIdentifier],
    ) {
        let _ = std::fs::remove_file(path);
        let conn = Connection::open(path).expect("create lookup test catalog");
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (id INTEGER PRIMARY KEY, kind TEXT, platform TEXT, name TEXT, display_name TEXT, summary TEXT, description TEXT, publisher TEXT, category TEXT, homepage_url TEXT, os_versions TEXT, default_startup TEXT, recommendation TEXT, source_id TEXT, source_url TEXT, source_version TEXT, licence TEXT, attribution TEXT, icon TEXT NOT NULL DEFAULT '');
             CREATE TABLE identifier (entry_id INTEGER, id_type TEXT, value TEXT, protocol TEXT, platform TEXT);
             CREATE TABLE related (entry_id INTEGER, related_entry_id INTEGER, relation TEXT);",
        )
        .expect("lookup test schema");
        for (index, (name, display_name)) in entries.iter().enumerate() {
            conn.execute(
                "INSERT INTO entry VALUES (?1,'process','any',?2,?3,'summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test','')",
                rusqlite::params![index as i64 + 1, name, display_name],
            )
            .expect("lookup test entry");
        }
        for (entry_index, id_type, value, platform) in identifiers {
            let normalized =
                if matches!(id_type.as_str(), "exe_name" | "bundle_id" | "process_alias") {
                    value.to_lowercase()
                } else if id_type.as_str() == "exe_path" {
                    snm_core::catalog_path::normalize_catalog_exe_path(platform, value)
                } else {
                    value.clone()
                };
            conn.execute(
                "INSERT INTO identifier VALUES (?1,?2,?3,'',?4)",
                rusqlite::params![*entry_index as i64, id_type, normalized, platform],
            )
            .expect("lookup test identifier");
        }
        let checksum = catalog_content_checksum(&conn).expect("lookup test checksum");
        conn.execute("INSERT INTO meta VALUES ('sha256', ?1)", [checksum])
            .unwrap();
        conn.execute("INSERT INTO meta VALUES ('schema_version', '2')", [])
            .unwrap();
    }

    fn open_lookup_test_catalog(path: &Path) -> Catalog {
        Catalog {
            conn: Some(open_valid_catalog(path).expect("lookup test catalog must open")),
            ccbysa_conn: None,
            status: "ready".into(),
        }
    }

    fn write_linked_service_test_catalog(path: &Path) {
        write_lookup_test_catalog(
            path,
            &[
                ("test-process", "Test process"),
                ("test-service", "Test service"),
                ("other-process", "Other process"),
                ("service-source", "Service source"),
            ],
            &[
                (
                    2,
                    "domain_suffix".to_string(),
                    "example.com".to_string(),
                    "any".to_string(),
                ),
                (
                    2,
                    "domain_suffix".to_string(),
                    "cdn.example.net".to_string(),
                    "any".to_string(),
                ),
                (
                    2,
                    "domain".to_string(),
                    "exact.example.com".to_string(),
                    "any".to_string(),
                ),
                (
                    3,
                    "domain_suffix".to_string(),
                    "invalid.example".to_string(),
                    "any".to_string(),
                ),
            ],
        );
        {
            let conn = Connection::open(path).expect("open linked-service fixture");
            conn.execute("UPDATE entry SET kind='cloud_app' WHERE id IN (2,4)", [])
                .expect("mark linked-service cloud app entries");
            conn.execute("INSERT INTO related VALUES (1,2,'uses_domains')", [])
                .expect("insert valid linked-service relation");
            conn.execute("INSERT INTO related VALUES (1,3,'uses_domains')", [])
                .expect("insert invalid process-target relation");
            conn.execute("INSERT INTO related VALUES (4,2,'uses_domains')", [])
                .expect("insert invalid cloud-source relation");
            conn.execute("INSERT INTO related VALUES (1,2,'hosted_by')", [])
                .expect("insert unrelated relation");
            let checksum = catalog_content_checksum(&conn).expect("linked-service checksum");
            conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
                .expect("update linked-service checksum");
        }
    }

    #[test]
    fn linked_service_domains_returns_valid_cloud_target_suffixes() {
        let path = lookup_test_path("linked-service-domains");
        write_linked_service_test_catalog(&path);
        let catalog = open_lookup_test_catalog(&path);
        assert_eq!(
            catalog.linked_service_domains("test-process"),
            vec!["cdn.example.net".to_string(), "example.com".to_string()]
        );
    }

    #[test]
    fn linked_service_domains_is_empty_without_valid_link() {
        let path = lookup_test_path("linked-service-domains-empty");
        write_linked_service_test_catalog(&path);
        let catalog = open_lookup_test_catalog(&path);
        assert!(catalog.linked_service_domains("missing").is_empty());
        assert!(catalog.linked_service_domains("other-process").is_empty());
        assert!(catalog.linked_service_domains("service-source").is_empty());
    }

    fn write_bundle_plist(bundle_root: &Path, identifier: &str) {
        let contents = bundle_root.join("Contents");
        std::fs::create_dir_all(contents.join("MacOS")).expect("bundle test directory");
        std::fs::write(
            contents.join("Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key>
<string>{identifier}</string>
</dict></plist>"#
            ),
        )
        .expect("bundle test plist");
    }

    #[test]
    fn process_lookup_protected_path_beats_bundle_and_exe_name() {
        let path = lookup_test_path("protected-order");
        let exe_text = "/System/Library/CoreServices/Ordered";
        let identifiers = vec![
            (
                1,
                "exe_path".to_string(),
                exe_text.to_string(),
                "macos".to_string(),
            ),
            (
                2,
                "bundle_id".to_string(),
                "com.example.ordered".to_string(),
                "macos".to_string(),
            ),
            (
                3,
                "exe_name".to_string(),
                "ordered".to_string(),
                "any".to_string(),
            ),
        ];
        write_lookup_test_catalog(
            &path,
            &[
                ("path-entry", "Protected path entry"),
                ("bundle-entry", "Bundle entry"),
                ("name-entry", "Name entry"),
            ],
            &identifiers,
        );
        let catalog = open_lookup_test_catalog(&path);
        let found = catalog
            .lookup_process_with_bundle_id_for_platform(
                "Ordered",
                exe_text,
                Some("com.example.ordered"),
                "macos",
            )
            .expect("protected path match");
        assert_eq!(found.name, "path-entry");
        assert_eq!(found.confidence, "protected_path");
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn linux_protected_path_lookup_is_limited_to_system_locations() {
        let path = lookup_test_path("linux-protected-path");
        write_lookup_test_catalog(
            &path,
            &[("linux-entry", "Linux entry")],
            &[(
                1,
                "exe_path".to_string(),
                "/usr/lib/systemd/systemd-resolved".to_string(),
                "linux".to_string(),
            )],
        );
        let catalog = open_lookup_test_catalog(&path);
        let found = catalog
            .lookup_process_with_bundle_id_for_platform(
                "systemd-resolved",
                "/usr/lib/systemd/systemd-resolved",
                None,
                "linux",
            )
            .expect("linux protected path match");
        assert_eq!(found.name, "linux-entry");
        assert_eq!(found.confidence, "protected_path");
        assert!(
            catalog
                .lookup_exe_path_for_platform("/tmp/systemd-resolved", "linux")
                .is_none()
        );
        assert!(
            catalog
                .lookup_exe_path_for_platform("/usr/local/bin/systemd-resolved", "linux")
                .is_none()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn strict_exe_file_name_match_excludes_alias_bundle_wrong_entry_and_platform() {
        let path = lookup_test_path("strict-exe-name-evidence");
        write_lookup_test_catalog(
            &path,
            &[
                ("name-entry", "Name entry"),
                ("bundle-entry", "Bundle entry"),
                ("alias-entry", "Alias entry"),
            ],
            &[
                (
                    1,
                    "exe_name".to_string(),
                    "ordered".to_string(),
                    "linux".to_string(),
                ),
                (
                    2,
                    "bundle_id".to_string(),
                    "com.example.ordered".to_string(),
                    "linux".to_string(),
                ),
                (
                    3,
                    "process_alias".to_string(),
                    "ordered".to_string(),
                    "linux".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&path);
        assert!(catalog.exe_file_name_matches_entry_for_platform(
            "name-entry",
            "/tmp/portable/ordered",
            "linux"
        ));
        assert!(catalog.exe_file_name_matches_entry_for_platform(
            "name-entry",
            "/tmp/portable/ordered.exe",
            "linux"
        ));
        assert!(!catalog.exe_file_name_matches_entry_for_platform(
            "bundle-entry",
            "/tmp/portable/ordered",
            "linux"
        ));
        assert!(!catalog.exe_file_name_matches_entry_for_platform(
            "alias-entry",
            "/tmp/portable/ordered",
            "linux"
        ));
        assert!(!catalog.exe_file_name_matches_entry_for_platform(
            "name-entry",
            "/tmp/portable/ordered",
            "windows"
        ));
        assert!(!catalog.exe_file_name_matches_entry_for_platform(
            "other-entry",
            "/tmp/portable/ordered",
            "linux"
        ));
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn windows_user_copy_does_not_match_protected_system32_path() {
        let path = lookup_test_path("windows-protected-path-negative");
        write_lookup_test_catalog(
            &path,
            &[("svchost-entry", "Windows service host")],
            &[(
                1,
                "exe_path".to_string(),
                r"C:\Windows\System32\svchost.exe".to_string(),
                "windows".to_string(),
            )],
        );
        let catalog = open_lookup_test_catalog(&path);
        assert!(
            catalog
                .lookup_exe_path_for_platform(r"C:\Windows\System32\Svchost.EXE", "windows")
                .is_some()
        );
        assert!(
            catalog
                .lookup_exe_path_for_platform(r"C:\Users\alice\svchost.exe", "windows")
                .is_none()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn protected_path_lookup_requires_runtime_platform_and_location() {
        let path = lookup_test_path("protected-platform-location");
        write_lookup_test_catalog(
            &path,
            &[
                ("configd", "configd"),
                ("unprotected", "Unprotected fixture"),
            ],
            &[
                (
                    1,
                    "exe_path".to_string(),
                    "/usr/libexec/configd".to_string(),
                    "macos".to_string(),
                ),
                (
                    2,
                    "exe_path".to_string(),
                    "/tmp/configd".to_string(),
                    "macos".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&path);
        assert!(
            catalog
                .lookup_exe_path_for_platform("/usr/libexec/configd", "macos")
                .is_some()
        );
        assert!(
            catalog
                .lookup_exe_path_for_platform("/usr/libexec/configd", "linux")
                .is_none()
        );
        assert!(
            catalog
                .lookup_exe_path_for_platform("/tmp/configd", "macos")
                .is_none()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn protected_path_platform_helper_is_explicit_for_the_host() {
        #[cfg(target_os = "linux")]
        assert_eq!(current_protected_path_platform(), Some("linux"));
        #[cfg(target_os = "macos")]
        assert_eq!(current_protected_path_platform(), Some("macos"));
        #[cfg(target_os = "windows")]
        assert_eq!(current_protected_path_platform(), Some("windows"));
        #[cfg(all(
            not(target_os = "linux"),
            not(target_os = "macos"),
            not(target_os = "windows")
        ))]
        assert_eq!(current_protected_path_platform(), None);
    }

    #[test]
    fn systemd_unit_lookup_preserves_case() {
        let path = lookup_test_path("systemd-case");
        write_lookup_test_catalog(
            &path,
            &[("networkmanager", "NetworkManager")],
            &[(
                1,
                "systemd_unit".to_string(),
                "NetworkManager.service".to_string(),
                "linux".to_string(),
            )],
        );
        let catalog = open_lookup_test_catalog(&path);
        assert!(
            catalog
                .lookup_service_identifier("systemd_unit", "NetworkManager.service")
                .is_some()
        );
        assert!(
            catalog
                .lookup_service_identifier("systemd_unit", "networkmanager.service")
                .is_none()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn launchd_label_lookup_preserves_case() {
        let path = lookup_test_path("launchd-case");
        write_lookup_test_catalog(
            &path,
            &[("reportcrash", "ReportCrash")],
            &[(
                1,
                "launchd_label".to_string(),
                "com.apple.ReportCrash.Root".to_string(),
                "macos".to_string(),
            )],
        );
        let catalog = open_lookup_test_catalog(&path);
        assert!(
            catalog
                .lookup_service_identifier("launchd_label", "com.apple.ReportCrash.Root")
                .is_some()
        );
        assert!(
            catalog
                .lookup_service_identifier("launchd_label", "com.apple.reportcrash.root")
                .is_none()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn nested_helper_bundle_resolves_outermost_bundle_with_name_only_confidence() {
        let path = lookup_test_path("outermost-helper");
        let root = std::env::temp_dir().join(format!(
            "spacenetmon-catalog-helper-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let outer = root.join("Example.app");
        write_bundle_plist(&outer, "com.example.outer");
        let inner = outer.join("Contents/Frameworks/Example Helper.app");
        write_bundle_plist(&inner, "com.example.helper");
        let exe = inner.join("Contents/MacOS/Example Helper");
        let exe_text = exe.to_string_lossy().into_owned();
        let identifiers = vec![
            (
                1,
                "bundle_id".to_string(),
                "com.example.outer".to_string(),
                "macos".to_string(),
            ),
            (
                2,
                "bundle_id".to_string(),
                "com.example.helper".to_string(),
                "macos".to_string(),
            ),
            (
                3,
                "exe_name".to_string(),
                "example helper".to_string(),
                "macos".to_string(),
            ),
        ];
        write_lookup_test_catalog(
            &path,
            &[
                ("outer-app", "Outer app"),
                ("inner-helper", "Inner helper"),
                ("helper-name", "Helper executable"),
            ],
            &identifiers,
        );
        let catalog = open_lookup_test_catalog(&path);
        let found = catalog
            .lookup_process("Example Helper", &exe_text)
            .expect("outer bundle match");
        assert_eq!(found.name, "outer-app");
        assert_eq!(found.confidence, "probable");
        drop(catalog);
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn process_lookup_orders_exe_name_alias_then_single_version_fallback() {
        let exact_path = lookup_test_path("exact-before-alias");
        write_lookup_test_catalog(
            &exact_path,
            &[
                ("exact-name", "Exact executable"),
                ("alias-target", "Alias target"),
                ("version-target", "Version target"),
            ],
            &[
                (
                    1,
                    "exe_name".to_string(),
                    "node-v20".to_string(),
                    "any".to_string(),
                ),
                (
                    2,
                    "process_alias".to_string(),
                    "node-v20".to_string(),
                    "any".to_string(),
                ),
                (
                    3,
                    "exe_name".to_string(),
                    "node".to_string(),
                    "any".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&exact_path);
        let found = catalog
            .lookup_process_with_bundle_id("node-v20", "node-v20", None)
            .expect("exact executable name match");
        assert_eq!(found.name, "exact-name");
        drop(catalog);
        let _ = std::fs::remove_file(exact_path);

        let alias_path = lookup_test_path("alias-before-version");
        write_lookup_test_catalog(
            &alias_path,
            &[
                ("alias-target", "Alias target"),
                ("version-target", "Version target"),
            ],
            &[
                (
                    1,
                    "process_alias".to_string(),
                    "node-v20".to_string(),
                    "any".to_string(),
                ),
                (
                    2,
                    "exe_name".to_string(),
                    "node".to_string(),
                    "any".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&alias_path);
        let found = catalog
            .lookup_process_with_bundle_id("node-v20", "node-v20", None)
            .expect("process alias match");
        assert_eq!(found.name, "alias-target");
        assert_eq!(found.confidence, "probable");
        drop(catalog);
        let _ = std::fs::remove_file(alias_path);

        let version_path = lookup_test_path("version-fallback");
        write_lookup_test_catalog(
            &version_path,
            &[("version-target", "Version target")],
            &[(
                1,
                "exe_name".to_string(),
                "node".to_string(),
                "any".to_string(),
            )],
        );
        let catalog = open_lookup_test_catalog(&version_path);
        let found = catalog
            .lookup_process_with_bundle_id("node-v20", "node-v20", None)
            .expect("version-stripped match");
        assert_eq!(found.name, "version-target");
        assert_eq!(found.confidence, "probable");
        drop(catalog);
        let _ = std::fs::remove_file(version_path);
    }

    #[test]
    fn incompatible_platform_alias_blocks_numeric_suffix_fallback() {
        let incompatible_platform = if cfg!(target_os = "windows") {
            "linux"
        } else {
            "windows"
        };
        let path = lookup_test_path("incompatible-alias-version-fallback");
        write_lookup_test_catalog(
            &path,
            &[
                ("alias-target", "Alias target"),
                ("version-target", "Version target"),
            ],
            &[
                (
                    1,
                    "process_alias".to_string(),
                    "obs32".to_string(),
                    incompatible_platform.to_string(),
                ),
                (
                    2,
                    "exe_name".to_string(),
                    "obs".to_string(),
                    "any".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&path);
        assert!(
            catalog
                .lookup_process_with_bundle_id("obs32", "obs32", None)
                .is_none(),
            "an alias curated only for another platform must not become a generic version fallback"
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn version_suffix_grammar_and_length_bound_are_exact() {
        assert_eq!(
            strip_trailing_version_suffix("node-v20").as_deref(),
            Some("node")
        );
        assert_eq!(
            strip_trailing_version_suffix("tool_v2").as_deref(),
            Some("tool")
        );
        assert_eq!(
            strip_trailing_version_suffix("tool-1.2").as_deref(),
            Some("tool")
        );
        assert_eq!(
            strip_trailing_version_suffix("python3.12").as_deref(),
            Some("python")
        );
        assert_eq!(strip_trailing_version_suffix("ab12"), None);
        assert_eq!(strip_trailing_version_suffix("tool-beta"), None);
    }

    #[test]
    fn python_dotted_executable_keeps_python3_stem_before_version_fallback() {
        let path = lookup_test_path("python-version-order");
        write_lookup_test_catalog(
            &path,
            &[("python3-entry", "Python 3"), ("python-entry", "Python")],
            &[
                (
                    1,
                    "exe_name".to_string(),
                    "python3".to_string(),
                    "any".to_string(),
                ),
                (
                    2,
                    "exe_name".to_string(),
                    "python".to_string(),
                    "any".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&path);
        let found = catalog
            .lookup_process_with_bundle_id("python3.12", "/usr/bin/python3.12", None)
            .expect("python3 executable stem match");
        assert_eq!(found.name, "python3-entry");
        assert_eq!(found.confidence, "probable");
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn linux_flatpak_and_snap_package_names_are_alias_candidates() {
        assert_eq!(
            linux_package_alias_candidates(
                "/var/lib/flatpak/app/org.example.Packed/current/active/files/bin/helper"
            ),
            vec!["org.example.packed".to_string()]
        );
        assert_eq!(
            linux_package_alias_candidates("/snap/packed-snap/current/bin/helper"),
            vec!["packed-snap".to_string()]
        );
        assert_eq!(
            linux_package_alias_candidates("/app/org.example.Container/bin/helper"),
            vec!["org.example.container".to_string()]
        );
        assert!(linux_package_alias_candidates("/app/bin/helper").is_empty());

        let path = lookup_test_path("package-aliases");
        write_lookup_test_catalog(
            &path,
            &[
                ("flatpak-target", "Flatpak target"),
                ("snap-target", "Snap target"),
            ],
            &[
                (
                    1,
                    "process_alias".to_string(),
                    "org.example.packed".to_string(),
                    "linux".to_string(),
                ),
                (
                    2,
                    "process_alias".to_string(),
                    "packed-snap".to_string(),
                    "linux".to_string(),
                ),
            ],
        );
        let catalog = open_lookup_test_catalog(&path);
        let flatpak = catalog.lookup_process_with_bundle_id(
            "helper",
            "/var/lib/flatpak/app/org.example.packed/current/active/files/bin/helper",
            None,
        );
        let snap = catalog.lookup_process_with_bundle_id(
            "helper",
            "/snap/packed-snap/current/bin/helper",
            None,
        );
        if cfg!(target_os = "linux") {
            let flatpak = flatpak.expect("flatpak package alias");
            assert_eq!(flatpak.name, "flatpak-target");
            assert_eq!(flatpak.confidence, "probable");
            let snap = snap.expect("snap package alias");
            assert_eq!(snap.name, "snap-target");
            assert_eq!(snap.confidence, "probable");
        } else {
            assert!(flatpak.is_none());
            assert!(snap.is_none());
        }
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn process_name_platform_casing_candidates_preserve_windows_exe_extension() {
        let windows = process_name_values_for_platform(
            "defender",
            "C:\\Program Files\\Defender\\MsMpEng.EXE",
            true,
        );
        assert_eq!(windows.first().map(String::as_str), Some("msmpeng.exe"));
        assert!(windows.iter().any(|value| value == "msmpeng"));
        let linux = process_name_values_for_platform("python3.12", "/usr/bin/python3.12", false);
        assert_eq!(linux[0], "python3.12");
        assert_eq!(linux[1], "python3");
    }

    fn write_schema_test_catalog(path: &Path, schema: &str, include_icon: bool) {
        let _ = std::fs::remove_file(path);
        let conn = Connection::open(path).expect("create compatibility catalog");
        let icon_column = if include_icon {
            ", icon TEXT NOT NULL DEFAULT ''"
        } else {
            ""
        };
        conn.execute_batch(&format!(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (id INTEGER PRIMARY KEY, kind TEXT, platform TEXT, name TEXT, display_name TEXT, summary TEXT, description TEXT, publisher TEXT, category TEXT, homepage_url TEXT, os_versions TEXT, default_startup TEXT, recommendation TEXT, source_id TEXT, source_url TEXT, source_version TEXT, licence TEXT, attribution TEXT{icon_column});
             CREATE TABLE identifier (entry_id INTEGER, id_type TEXT, value TEXT, protocol TEXT, platform TEXT);
             CREATE TABLE related (entry_id INTEGER, related_entry_id INTEGER, relation TEXT);"
        ))
        .expect("compatibility schema");
        if include_icon {
            conn.execute(
                "INSERT INTO entry VALUES (1,'process','linux','test','Test','summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test','brand/example')",
                [],
            )
            .unwrap();
        } else {
            conn.execute(
                "INSERT INTO entry VALUES (1,'process','linux','test','Test','summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test')",
                [],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO identifier VALUES (1,'exe_name','test','','linux')",
            [],
        )
        .unwrap();
        let checksum = catalog_content_checksum(&conn).expect("compatibility checksum");
        conn.execute("INSERT INTO meta VALUES ('sha256', ?1)", [checksum])
            .unwrap();
        conn.execute("INSERT INTO meta VALUES ('schema_version', ?1)", [schema])
            .unwrap();
    }

    fn create_schema_three_test_tables(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE entry_expected_domains (
               entry_id INTEGER NOT NULL REFERENCES entry(id),
               domain_suffix TEXT NOT NULL,
               purpose TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL,
               UNIQUE(entry_id, domain_suffix)
             );
             CREATE TABLE entry_location_hints (
               entry_id INTEGER NOT NULL REFERENCES entry(id),
               os TEXT NOT NULL,
               install_folder TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL,
               UNIQUE(entry_id, os, install_folder)
             );
             CREATE TABLE entry_profile (
               entry_id INTEGER PRIMARY KEY REFERENCES entry(id),
               if_blocked TEXT NOT NULL DEFAULT '',
               if_blocked_source_type TEXT NOT NULL DEFAULT '',
               if_blocked_source_ref TEXT NOT NULL DEFAULT '',
               background_class TEXT NOT NULL DEFAULT '',
               background_class_source_type TEXT NOT NULL DEFAULT '',
               background_class_source_ref TEXT NOT NULL DEFAULT '',
               dual_use INTEGER NOT NULL DEFAULT 0,
               dual_use_source_type TEXT NOT NULL DEFAULT '',
               dual_use_source_ref TEXT NOT NULL DEFAULT ''
             );",
        )
        .expect("schema 3 additive test tables");
    }

    fn write_schema_three_test_catalog(path: &Path, include_facts: bool) {
        write_schema_test_catalog(path, "3", true);
        let conn = Connection::open(path).expect("open schema 3 compatibility catalog");
        create_schema_three_test_tables(&conn);
        if include_facts {
            conn.execute(
                "INSERT INTO entry_expected_domains VALUES (1,'example.com','sync','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO entry_location_hints VALUES (1,'linux','/opt/example','real-install','install:linux-test-host')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO entry_profile VALUES (1,'Synchronization stops.','official-doc','https://example.com/effect','on-demand','real-install','install:linux-test-host',1,'official-doc','https://example.com/dual-use')",
                [],
            )
            .unwrap();
        }
        let checksum = catalog_content_checksum(&conn).expect("schema 3 checksum");
        conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
            .unwrap();
    }

    fn create_domain_purpose_test_table(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE domain_purpose_tags (
               domain_suffix TEXT NOT NULL,
               purpose TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL,
               UNIQUE(domain_suffix, purpose)
             );",
        )
        .expect("schema 4 domain-purpose test table");
    }

    fn write_schema_four_test_catalog(path: &Path, include_tags: bool) {
        write_schema_test_catalog(path, "4", true);
        let conn = Connection::open(path).expect("open schema 4 compatibility catalog");
        create_schema_three_test_tables(&conn);
        create_domain_purpose_test_table(&conn);
        if include_tags {
            conn.execute(
                "INSERT INTO domain_purpose_tags VALUES ('example.com','cloud-api','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO domain_purpose_tags VALUES ('example.com','cdn','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO domain_purpose_tags VALUES ('update.example.com','update','official-doc','https://example.com/update-docs')",
                [],
            )
            .unwrap();
        }
        let checksum = catalog_content_checksum(&conn).expect("schema 4 checksum");
        conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
            .unwrap();
    }

    fn create_port_metadata_test_table(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE port_metadata (
               port INTEGER PRIMARY KEY,
               protocols TEXT NOT NULL,
               purpose TEXT NOT NULL,
               cleartext INTEGER NOT NULL,
               usually_internal INTEGER NOT NULL,
               note TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL
             );",
        )
        .expect("schema 5 port metadata test table");
    }

    fn write_schema_five_test_catalog(path: &Path, include_port_metadata: bool) {
        write_schema_test_catalog(path, "5", true);
        let conn = Connection::open(path).expect("open schema 5 compatibility catalog");
        create_schema_three_test_tables(&conn);
        create_domain_purpose_test_table(&conn);
        create_port_metadata_test_table(&conn);
        if include_port_metadata {
            conn.execute(
                "INSERT INTO port_metadata VALUES (443,'tcp+udp','web',0,0,'HTTPS uses encrypted transport for web traffic.','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
        }
        let checksum = catalog_content_checksum(&conn).expect("schema 5 checksum");
        conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
            .unwrap();
    }

    fn create_publisher_profile_test_table(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE publisher_profile (
               publisher_key TEXT PRIMARY KEY,
               canonical_name TEXT NOT NULL,
               homepage_url TEXT NOT NULL,
               domain_suffix TEXT NOT NULL,
               purpose TEXT NOT NULL,
               source_type TEXT NOT NULL,
               source_ref TEXT NOT NULL
             );",
        )
        .expect("schema 6 publisher profile test table");
    }

    fn write_schema_six_test_catalog(path: &Path, include_profiles: bool) {
        write_schema_test_catalog(path, "6", true);
        let conn = Connection::open(path).expect("open schema 6 compatibility catalog");
        create_schema_three_test_tables(&conn);
        create_domain_purpose_test_table(&conn);
        create_port_metadata_test_table(&conn);
        create_publisher_profile_test_table(&conn);
        if include_profiles {
            conn.execute(
                "INSERT INTO publisher_profile VALUES ('example','Example Corporation','https://example.com/','example.com','update','official-doc','https://example.com/docs')",
                [],
            )
            .unwrap();
        }
        let checksum = catalog_content_checksum(&conn).expect("schema 6 checksum");
        conn.execute("UPDATE meta SET value=?1 WHERE key='sha256'", [checksum])
            .unwrap();
    }

    fn schema_test_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spacenetmon-catalog-schema-test-{}-{}-{label}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    }

    #[test]
    fn schema_one_catalogs_remain_readable_with_empty_icons() {
        let path = schema_test_path("schema1");
        write_schema_test_catalog(&path, "1", false);
        assert!(validate_catalog_file(&path).is_ok());
        let conn = open_valid_catalog(&path).expect("schema 1 catalog opens");
        let icon: String = conn
            .query_row("SELECT icon FROM entry_compat WHERE id=1", [], |row| {
                row.get(0)
            })
            .expect("compatibility icon column");
        assert_eq!(icon, "");
        let expected_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry_expected_domains_compat",
                [],
                |row| row.get(0),
            )
            .expect("schema 1 empty expected-domain compatibility view");
        assert_eq!(expected_count, 0);
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_two_catalogs_expose_icons_and_checksum_them() {
        let path = schema_test_path("schema2");
        write_schema_test_catalog(&path, "2", true);
        assert!(validate_catalog_file(&path).is_ok());
        let conn = open_valid_catalog(&path).expect("schema 2 catalog opens");
        let icon: String = conn
            .query_row("SELECT icon FROM entry_compat WHERE id=1", [], |row| {
                row.get(0)
            })
            .expect("schema 2 icon column");
        assert_eq!(icon, "brand/example");
        let profile_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM entry_profile_compat", [], |row| {
                row.get(0)
            })
            .expect("schema 2 empty profile compatibility view");
        assert_eq!(profile_count, 0);
        drop(conn);

        let conn = Connection::open(&path).expect("reopen schema 2 catalog");
        conn.execute("UPDATE entry SET icon='brand/other' WHERE id=1", [])
            .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_three_catalogs_expose_additive_facts_and_checksum_them() {
        let path = schema_test_path("schema3-facts");
        write_schema_three_test_catalog(&path, true);
        assert!(validate_catalog_file(&path).is_ok());
        let conn = open_valid_catalog(&path).expect("schema 3 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        let facts = catalog
            .additive_facts_for_entry("test")
            .expect("schema 3 additive facts");
        assert_eq!(facts.if_blocked, "Synchronization stops.");
        assert_eq!(facts.if_blocked_source_type, "official-doc");
        assert_eq!(facts.background_class, "on-demand");
        assert!(facts.dual_use);
        assert_eq!(facts.expected_domains.len(), 1);
        assert_eq!(facts.expected_domains[0].domain_suffix, "example.com");
        assert_eq!(facts.expected_domains[0].purpose, "sync");
        assert_eq!(facts.location_hints.len(), 1);
        assert_eq!(facts.location_hints[0].install_folder, "/opt/example");
        drop(catalog);

        let conn = Connection::open(&path).expect("reopen schema 3 catalog");
        conn.execute(
            "UPDATE entry_expected_domains SET purpose='api' WHERE entry_id=1",
            [],
        )
        .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_four_catalogs_expose_domain_purpose_tags_with_longest_suffix_match() {
        let path = schema_test_path("schema4-tags");
        write_schema_four_test_catalog(&path, true);
        assert!(validate_catalog_file(&path).is_ok());
        let conn = open_valid_catalog(&path).expect("schema 4 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        let parent_tags = catalog.domain_purpose_tags_for_domain("API.Example.COM.");
        assert_eq!(parent_tags.len(), 2);
        assert_eq!(parent_tags[0].purpose, "cdn");
        assert_eq!(parent_tags[1].purpose, "cloud-api");
        assert_eq!(parent_tags[0].domain_suffix, "example.com");
        let update_tags = catalog.domain_purpose_tags_for_domain("update.example.com");
        assert_eq!(update_tags.len(), 1);
        assert_eq!(update_tags[0].purpose, "update");
        assert_eq!(update_tags[0].domain_suffix, "update.example.com");
        let nested_update_tags = catalog.domain_purpose_tags_for_domain("host.update.example.com");
        assert_eq!(nested_update_tags.len(), 1);
        assert_eq!(nested_update_tags[0].purpose, "update");
        assert!(
            catalog
                .domain_purpose_tags_for_domain("notexample.com")
                .is_empty()
        );
        assert!(
            catalog
                .domain_purpose_tags_for_domain("unrelated.test")
                .is_empty()
        );
        drop(catalog);

        let conn = Connection::open(&path).expect("reopen schema 4 catalog");
        conn.execute(
            "UPDATE domain_purpose_tags SET purpose='telemetry' WHERE domain_suffix='example.com' AND purpose='cdn'",
            [],
        )
        .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_five_catalogs_expose_port_metadata_and_checksum_it() {
        let path = schema_test_path("schema5-port-metadata");
        write_schema_five_test_catalog(&path, true);
        assert!(validate_catalog_file(&path).is_ok());
        let conn = open_valid_catalog(&path).expect("schema 5 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        let metadata = catalog
            .port_metadata_for_port(443)
            .expect("schema 5 port metadata");
        assert_eq!(metadata.port, 443);
        assert_eq!(metadata.protocols, "tcp+udp");
        assert_eq!(metadata.purpose, "web");
        assert!(!metadata.cleartext);
        assert!(!metadata.usually_internal);
        assert_eq!(
            metadata.note,
            "HTTPS uses encrypted transport for web traffic."
        );
        assert_eq!(metadata.source_type, "official-doc");
        assert!(catalog.port_metadata_for_port(80).is_none());
        drop(catalog);

        let conn = Connection::open(&path).expect("reopen schema 5 catalog");
        conn.execute("UPDATE port_metadata SET note='changed' WHERE port=443", [])
            .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_six_catalogs_expose_publisher_profiles_and_checksum_them() {
        let path = schema_test_path("schema6-publisher-profiles");
        write_schema_six_test_catalog(&path, true);
        assert!(validate_catalog_file(&path).is_ok());
        let conn = open_valid_catalog(&path).expect("schema 6 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        let profile = catalog
            .publisher_profile_for("Example, Inc. Corporation")
            .expect("normalized publisher profile");
        assert_eq!(profile.publisher_key, "example");
        assert_eq!(profile.canonical_name, "Example Corporation");
        assert_eq!(profile.homepage_url, "https://example.com/");
        assert_eq!(profile.domain_suffix, "example.com");
        assert_eq!(profile.purpose, "update");
        assert_eq!(profile.source_type, "official-doc");
        assert_eq!(
            catalog
                .publisher_profile_for("Example Corporation")
                .expect("canonical publisher profile")
                .publisher_key,
            "example"
        );
        assert!(catalog.publisher_profile_for("missing publisher").is_none());
        drop(catalog);

        let conn = Connection::open(&path).expect("reopen schema 6 catalog");
        conn.execute(
            "UPDATE publisher_profile SET canonical_name='Changed' WHERE publisher_key='example'",
            [],
        )
        .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_five_catalogs_return_no_publisher_profile() {
        let path = schema_test_path("schema5-empty-publisher-profile");
        write_schema_five_test_catalog(&path, true);
        let conn = open_valid_catalog(&path).expect("schema 5 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        assert!(
            catalog
                .publisher_profile_for("Example Corporation")
                .is_none()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_six_shape_and_schema_five_boundary_are_exact() {
        let path = schema_test_path("schema6-missing-publisher-profile");
        write_schema_five_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open schema-shaped catalog");
        conn.execute("UPDATE meta SET value='6' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);

        // Schema 5 remains readable, but must not silently acquire the newer
        // global publisher profile table without the schema-6 version label.
        let path = schema_test_path("schema5-with-publisher-profile");
        write_schema_six_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open relabelled schema 6 catalog");
        conn.execute("UPDATE meta SET value='5' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);

        let path = schema_test_path("schema6-shape-extra");
        write_schema_six_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open exact schema 6 catalog");
        conn.execute(
            "ALTER TABLE publisher_profile ADD COLUMN unexpected TEXT",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn port_metadata_evidence_display_is_stable_and_protocol_aware() {
        let metadata = CatalogPortMetadata {
            port: 443,
            protocols: "tcp+udp".into(),
            purpose: "web".into(),
            cleartext: false,
            usually_internal: false,
            note: "HTTPS uses encrypted transport for web traffic.".into(),
            source_type: "official-doc".into(),
            source_ref: "https://example.com/docs".into(),
        };
        assert_eq!(
            metadata.evidence_display(),
            "port 443 (TCP+UDP, web): encrypted transport; not usually internal; HTTPS uses encrypted transport for web traffic."
        );
        assert_eq!(
            metadata.evidence_display_for_protocol(Some("tcp")),
            "port 443 (TCP, web): encrypted transport; not usually internal; HTTPS uses encrypted transport for web traffic."
        );
        assert_eq!(
            metadata.evidence_display_for_protocol(Some("sctp")),
            metadata.evidence_display()
        );
        let dns = CatalogPortMetadata {
            port: 53,
            protocols: "udp".into(),
            purpose: "dns".into(),
            cleartext: true,
            usually_internal: false,
            note: "DNS queries use cleartext UDP transport on this port.".into(),
            source_type: "official-doc".into(),
            source_ref: "https://example.com/dns".into(),
        };
        assert_eq!(
            dns.evidence_display_for_protocol(Some("udp")),
            "port 53 (UDP, DNS): cleartext baseline; not usually internal; DNS queries use cleartext UDP transport on this port."
        );
    }

    #[test]
    fn schema_four_catalogs_return_no_port_metadata() {
        let path = schema_test_path("schema4-empty-port-metadata");
        write_schema_four_test_catalog(&path, false);
        let conn = open_valid_catalog(&path).expect("schema 4 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        assert!(catalog.port_metadata_for_port(443).is_none());
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_five_shape_and_schema_four_boundary_are_exact() {
        let path = schema_test_path("schema5-missing-port-metadata");
        write_schema_four_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open schema-shaped catalog");
        conn.execute("UPDATE meta SET value='5' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);

        // Schema 4 remains readable, but must not silently acquire the newer
        // global port metadata table without the schema-5 version label.
        let path = schema_test_path("schema4-with-port-metadata");
        write_schema_five_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open relabelled schema 5 catalog");
        conn.execute("UPDATE meta SET value='4' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);

        let path = schema_test_path("schema5-shape-extra");
        write_schema_five_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open exact schema 5 catalog");
        conn.execute("ALTER TABLE port_metadata ADD COLUMN unexpected TEXT", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_four_shape_and_schema_three_boundary_are_exact() {
        let path = schema_test_path("schema4-missing-domain-tags");
        write_schema_three_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open schema-shaped catalog");
        conn.execute("UPDATE meta SET value='4' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);

        // Schema 3 remains readable, but must not silently acquire the newer
        // global tag table without the schema-4 version label.
        let path = schema_test_path("schema3-with-domain-tags");
        write_schema_four_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open relabelled schema 4 catalog");
        conn.execute("UPDATE meta SET value='3' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_three_catalogs_return_no_domain_purpose_tags() {
        let path = schema_test_path("schema3-empty-domain-tags");
        write_schema_three_test_catalog(&path, false);
        let conn = open_valid_catalog(&path).expect("schema 3 catalog opens");
        let catalog = Catalog {
            conn: Some(conn),
            ccbysa_conn: None,
            status: "ready".into(),
        };
        assert!(
            catalog
                .domain_purpose_tags_for_domain("example.com")
                .is_empty()
        );
        drop(catalog);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_three_shape_and_legacy_boundaries_are_exact() {
        let path = schema_test_path("schema3-shape-extra");
        write_schema_three_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open exact schema 3 catalog");
        conn.execute(
            "ALTER TABLE entry_expected_domains ADD COLUMN unexpected TEXT",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);

        // Additive tables are not merely optional schema-2 extensions: a file
        // labelled schema 2 must not silently acquire schema-3 facts.
        let path = schema_test_path("schema2-with-additive");
        write_schema_three_test_catalog(&path, false);
        let conn = Connection::open(&path).expect("open relabelled catalog");
        conn.execute("UPDATE meta SET value='2' WHERE key='schema_version'", [])
            .unwrap();
        drop(conn);
        assert!(validate_catalog_file(&path).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn schema_shape_and_version_must_agree() {
        for (schema, include_icon) in [
            ("1", true),
            ("2", false),
            ("3", true),
            ("4", true),
            ("5", true),
            ("6", true),
        ] {
            let path = schema_test_path("shape");
            write_schema_test_catalog(&path, schema, include_icon);
            assert!(validate_catalog_file(&path).is_err());
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn import_catalog_file_rejects_unknown_schema_before_copying() {
        let source = schema_test_path("import-unknown-schema-source");
        let destination = schema_test_path("import-unknown-schema-destination");
        write_schema_test_catalog(&source, "7", true);

        let err = copy_validated_catalog_file(&source, &destination)
            .expect_err("unknown schema catalog must be refused");

        assert!(
            err.contains("unsupported catalog schema version or table shape 7"),
            "unexpected error: {err}"
        );
        assert!(!destination.exists());
        let _ = std::fs::remove_file(source);
        let _ = std::fs::remove_file(destination);
    }

    #[test]
    fn import_catalog_file_rejects_checksum_corruption_before_copying() {
        let source = schema_test_path("import-corrupt-checksum-source");
        let destination = schema_test_path("import-corrupt-checksum-destination");
        write_schema_test_catalog(&source, "2", true);
        let conn = Connection::open(&source).expect("open checksum test catalog");
        conn.execute("UPDATE entry SET summary='corrupted' WHERE id=1", [])
            .unwrap();
        drop(conn);

        let err = copy_validated_catalog_file(&source, &destination)
            .expect_err("checksum-corrupt catalog must be refused");

        assert_eq!(err, "catalog checksum verification failed");
        assert!(!destination.exists());
        let _ = std::fs::remove_file(source);
        let _ = std::fs::remove_file(destination);
    }

    #[test]
    fn executable_relative_packaged_catalogs_precede_source_tree_fallback() {
        let candidates = catalog_candidates("catalog.sqlite", Some(Path::new("/prefix/bin")));
        let unix_share = candidates
            .iter()
            .position(|path| {
                path.as_path()
                    == Path::new("/prefix/bin/../share/spacenetmon/catalog/catalog.sqlite")
            })
            .expect("Unix executable-relative catalog candidate");
        let macos_resources = candidates
            .iter()
            .position(|path| {
                path.as_path() == Path::new("/prefix/bin/../Resources/catalog/catalog.sqlite")
            })
            .expect("macOS executable-relative catalog candidate");
        let source_tree = candidates
            .iter()
            .position(|path| {
                path.as_path()
                    == Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("assets")
                        .join("catalog.sqlite")
                        .as_path()
            })
            .expect("source-tree fallback candidate");
        assert!(unix_share < source_tree);
        assert!(macos_resources < source_tree);
    }

    #[test]
    fn bulk_winget_source_never_outranks_project_curated_rows() {
        assert!(catalog_source_rank("SRC-PROJECT") < catalog_source_rank("SRC-WINGET"));
        assert!(catalog_source_rank("SRC-WINGET") > catalog_source_rank("SRC-IANA"));
        assert_eq!(
            catalog_source_rank("SRC-UNKNOWN"),
            catalog_source_rank("SRC-V2FLY")
        );
    }

    #[test]
    fn checksum_corruption_is_detected() {
        let path = std::env::temp_dir().join(format!(
            "spacenetmon-catalog-test-{}.sqlite",
            std::process::id()
        ));
        let conn = Connection::open(&path).expect("create test catalog");
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (id INTEGER PRIMARY KEY, kind TEXT, platform TEXT, name TEXT, display_name TEXT, summary TEXT, description TEXT, publisher TEXT, category TEXT, homepage_url TEXT, os_versions TEXT, default_startup TEXT, recommendation TEXT, source_id TEXT, source_url TEXT, source_version TEXT, licence TEXT, attribution TEXT);
             CREATE TABLE identifier (entry_id INTEGER, id_type TEXT, value TEXT, protocol TEXT, platform TEXT);
             CREATE TABLE related (entry_id INTEGER, related_entry_id INTEGER, relation TEXT);
             INSERT INTO entry VALUES (1,'process','any','test','Test','summary','description','publisher','category','','','','','SRC-TEST','local:test','test','CC0','test');"
        ).expect("schema");
        let checksum = catalog_content_checksum(&conn).expect("checksum");
        conn.execute("INSERT INTO meta VALUES ('sha256', ?1)", [checksum])
            .unwrap();
        conn.execute("INSERT INTO meta VALUES ('schema_version', '1')", [])
            .unwrap();
        assert!(validate_catalog_file(&path).is_ok());
        conn.execute("UPDATE entry SET summary='corrupted' WHERE id=1", [])
            .unwrap();
        assert!(validate_catalog_file(&path).is_err());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }
}
