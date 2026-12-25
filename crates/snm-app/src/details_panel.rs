use crate::*;

pub(crate) fn format_unix_time(ts: i64) -> String {
    if ts <= 0 {
        return "—".into();
    }
    let offset = local_offset();
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.to_offset(offset).format(FMT_LOCAL_FULL).ok())
        .unwrap_or_else(|| "—".into())
}

pub(crate) fn connection_observation(state: &AppState, conn: &Connection) -> ConnectionObservation {
    let (first_seen, last_seen) = state
        .activity
        .peek(&conn.key)
        .map(|activity| {
            (
                format_unix_time(instant_to_unix(activity.first_seen)),
                format_unix_time(instant_to_unix(activity.last_seen)),
            )
        })
        .unwrap_or_else(|| ("—".into(), "—".into()));
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let exact = capture.conn_bytes.contains_key(&conn.key);
    let active_minutes = capture
        .conn_minute_activity
        .peek(&conn.key)
        .map(|minutes| minutes.len())
        .unwrap_or(0);
    let measurement = if exact {
        "exact packet capture".to_string()
    } else if capture.status.starts_with("Capture disabled")
        || capture.status.starts_with("Capture unavailable")
        || capture.status.starts_with("Capture permission")
    {
        format!("socket table only — {}", capture.status)
    } else {
        "packet capture active; no packets attributed to this socket yet".to_string()
    };
    ConnectionObservation {
        first_seen,
        last_seen,
        active_minutes,
        measurement,
    }
}

pub(crate) fn lookup_connection_capture_bytes(
    state: &AppState,
    key: &str,
) -> crate::capture::ByteCounts {
    state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .conn_bytes
        .peek(key)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn cached_domain_lookup(state: &mut AppState, host: &str) -> Option<CatalogMatch> {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let result = cached_domain_lookup_inner(state, host);
    add_profile_micros(&state.profile_catalog_lookup_us, started);
    result
}

pub(crate) fn cached_domain_lookup_inner(state: &mut AppState, host: &str) -> Option<CatalogMatch> {
    let normalized = crate::identify::normalize_domain(host);
    if normalized.is_empty() || normalized == "-" {
        return None;
    }
    if let Some(cached) = state.domain_catalog_cache.get_cloned(&normalized) {
        return cached;
    }
    let found = state.catalog.lookup_domain(&normalized);
    // Catalog lookups are negative-cache heavy because most destinations are
    // unknown. Incremental LRU eviction keeps hot names resident without the
    // periodic hit-loss caused by clearing the whole cache.
    state.domain_catalog_cache.insert(normalized, found.clone());
    found
}

pub(crate) fn connection_category_icon(state: &mut AppState, conn: &Connection) -> slint::Image {
    let mut catalog_match = if conn.remote_host.is_empty() || conn.remote_host == "-" {
        None
    } else {
        cached_domain_lookup(state, &conn.remote_host)
    };
    let mut category = catalog_match
        .as_ref()
        .map(|found| found.category.clone())
        .filter(|category| !category.trim().is_empty());
    if category.is_none() && conn.remote_port != 0 {
        catalog_match = lookup_port_catalog_match(state, conn.remote_port, &conn.proto);
        category = catalog_match
            .as_ref()
            .map(|found| found.category.clone())
            .filter(|category| !category.trim().is_empty());
    }
    if category.is_none() && !conn.service_category.trim().is_empty() {
        category = Some(conn.service_category.clone());
    }
    let category = category.unwrap_or_else(|| {
        if conn.is_local {
            "local".into()
        } else if !conn.remote_host.is_empty() && conn.remote_host != "-" {
            "domain".into()
        } else if !conn.service.trim().is_empty() {
            "service".into()
        } else {
            "unknown".into()
        }
    });
    if let Some(found) = catalog_match
        && state.icon_preferences.show_brand_logos
        && !found.icon.trim().is_empty()
    {
        return icons::catalog_or_category_icon(&found.icon, &category, state.icon_preferences);
    }
    icons::category_icon(&category)
}

pub(crate) fn lookup_app_capture_bytes(
    state: &AppState,
    app_name: &str,
) -> crate::capture::ByteCounts {
    state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .app_bytes
        .get(app_name)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn lookup_connection_capture_metadata(
    state: &AppState,
    key: &str,
) -> crate::capture::FlowMetadata {
    state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .conn_metadata
        .peek(key)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn identity_cache_key(full: bool, pid: u32, exe: &str) -> String {
    format!(
        "{}:{pid}:{}",
        if full { "full" } else { "fast" },
        exe.trim()
    )
}

pub(crate) fn cached_identity_fast(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> crate::identify::ItemIdentity {
    let exe = exe.trim();
    let key = identity_cache_key(false, pid, exe);
    if pid == 0 && exe.is_empty() {
        return crate::identify::collect_identity_fast(pid, app_name, exe);
    }
    if let Some(identity) = state.identity_cache.borrow_mut().get_cloned(&key) {
        return identity;
    }
    let identity = crate::identify::collect_identity_fast(pid, app_name, exe);
    // Process IDs and executable paths churn on long-running systems. Identity
    // data is only a lookup accelerator, so incremental LRU eviction keeps it
    // bounded without dropping every warm process entry at once.
    state
        .identity_cache
        .borrow_mut()
        .insert(key, identity.clone());
    identity
}

pub(crate) fn schedule_full_identity(state: &AppState, pid: u32, app_name: &str, exe: &str) {
    let exe = exe.trim();
    if exe.is_empty() {
        return;
    }
    let key = identity_cache_key(true, pid, exe);
    if state.identity_cache.borrow_mut().get_cloned(&key).is_some() {
        return;
    }
    let tx = IDENTITY_REQUEST_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(tx) = tx else { return };
    if !state
        .identity_full_inflight
        .borrow_mut()
        .insert(key.clone())
    {
        return;
    }
    let request = IdentityResolutionRequest {
        key,
        pid,
        app_name: app_name.to_string(),
        exe: exe.to_string(),
    };
    if tx.try_send(request).is_err() {
        state
            .identity_full_inflight
            .borrow_mut()
            .remove(&identity_cache_key(true, pid, exe));
    }
}

pub(crate) fn cached_detail_identity(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> crate::identify::ItemIdentity {
    let key = identity_cache_key(true, pid, exe);
    if let Some(identity) = state.identity_cache.borrow_mut().get_cloned(&key) {
        return identity;
    }
    schedule_full_identity(state, pid, app_name, exe);
    cached_identity_fast(state, pid, app_name, exe)
}

pub(crate) fn cached_catalog_identity(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> crate::identify::ItemIdentity {
    let full_key = identity_cache_key(true, pid, exe.trim());
    if let Some(identity) = state.identity_cache.borrow_mut().get_cloned(&full_key) {
        return identity;
    }
    cached_identity_fast(state, pid, app_name, exe)
}

pub(crate) fn lookup_process_catalog_match(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> Option<CatalogMatch> {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let result = lookup_process_catalog_match_inner(state, pid, app_name, exe);
    add_profile_micros(&state.profile_catalog_lookup_us, started);
    result
}

pub(crate) fn lookup_process_catalog_match_inner(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> Option<CatalogMatch> {
    let identity = cached_catalog_identity(state, pid, app_name, exe);
    let item_key = identity.strongest_key();
    let key = format!(
        "user_catalog={}|{}|exe_path={}|enriched={}",
        state.userdb.catalog_revision(),
        item_key,
        identity.exe_path,
        identity.enriched
    );
    if let Some(cached) = state.process_catalog_cache.borrow_mut().get_cloned(&key) {
        return cached;
    }
    let found = if let Some((entry, confidence)) =
        crate::catalog::find_user_match_with_confidence(&state.userdb, &identity)
    {
        let mut found = crate::catalog::user_entry_as_match(&entry);
        found.confidence = confidence.into();
        Some(found)
    } else {
        crate::catalog::lookup_process_catalog_only(&state.catalog, &identity, app_name, exe).map(
            |mut found| {
                let overrides = state.userdb.overrides(&item_key);
                if let Some(value) = overrides.get("display_name") {
                    found.display_name = value.clone();
                    found.user_overridden = true;
                }
                if let Some(value) = overrides.get("summary") {
                    found.summary = value.clone();
                    found.user_overridden = true;
                }
                if let Some(value) = overrides.get("description") {
                    found.description = value.clone();
                    found.user_overridden = true;
                }
                if let Some(value) = overrides.get("category") {
                    found.category = value.clone();
                    found.user_overridden = true;
                }
                found
            },
        )
    };
    state
        .process_catalog_cache
        .borrow_mut()
        .insert(key, found.clone());
    found
}

pub(crate) fn schedule_metadata_lookup(state: &AppState, exe: &str) {
    let exe = exe.trim();
    if exe.is_empty() || !std::path::Path::new(exe).is_absolute() {
        return;
    }
    let now = std::time::Instant::now();
    {
        let mut requests = state.metadata_request_states.borrow_mut();
        if let Some(existing) = requests.get(exe) {
            let retry_after = if existing.completed {
                METADATA_COMPLETED_RETRY
            } else {
                METADATA_PENDING_RETRY
            };
            if existing.requested_at.elapsed() < retry_after {
                return;
            }
        }
        let submitter = METADATA_SUBMITTER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(submitter) = submitter else {
            return;
        };
        match submitter.submit(exe) {
            app_metadata::MetadataSubmitOutcome::Queued
            | app_metadata::MetadataSubmitOutcome::Duplicate => {
                requests.insert(
                    exe.to_string(),
                    MetadataUiRequestState {
                        completed: false,
                        requested_at: now,
                    },
                );
            }
            app_metadata::MetadataSubmitOutcome::Full
            | app_metadata::MetadataSubmitOutcome::InvalidPath => {}
        }
    }
}

pub(crate) fn uncataloged_process_metadata(
    state: &AppState,
    exe: &str,
) -> Option<app_metadata::AppMetadata> {
    let exe = exe.trim();
    if exe.is_empty() {
        return None;
    }
    schedule_metadata_lookup(state, exe);
    app_metadata::cached_metadata_for_path(exe).flatten()
}

pub(crate) fn firewall_prompt_metadata_line(metadata: &app_metadata::AppMetadata) -> String {
    let publisher = if metadata.publisher.is_empty() {
        "publisher unknown"
    } else {
        metadata.publisher.as_str()
    };
    format!(
        "Application: not in the offline catalog · from the app itself: {}, {}",
        metadata.display_name, publisher
    )
}

pub(crate) fn firewall_prompt_metadata_fallback(
    state: &AppState,
    process_key: &str,
    exe: &str,
    process_has_catalog_match: bool,
) -> Option<String> {
    let exe = exe.trim();
    if exe.is_empty()
        || process_has_catalog_match
        || !state.userdb.overrides(process_key).is_empty()
    {
        return None;
    }
    uncataloged_process_metadata(state, exe)
        .filter(|metadata| !metadata.display_name.is_empty())
        .map(|metadata| firewall_prompt_metadata_line(&metadata))
}

pub(crate) fn lookup_port_catalog_match(
    state: &AppState,
    port: u16,
    protocol: &str,
) -> Option<CatalogMatch> {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let result = lookup_port_catalog_match_inner(state, port, protocol);
    add_profile_micros(&state.profile_catalog_lookup_us, started);
    result
}

pub(crate) fn lookup_port_catalog_match_inner(
    state: &AppState,
    port: u16,
    protocol: &str,
) -> Option<CatalogMatch> {
    let key = format!("{port}/{}", protocol.to_lowercase());
    if let Some(cached) = state.port_catalog_cache.borrow_mut().get_cloned(&key) {
        return cached;
    }
    let found = state.catalog.lookup_port(port, protocol);
    state
        .port_catalog_cache
        .borrow_mut()
        .insert(key, found.clone());
    found
}

pub(crate) fn observed_hosts_for_conn(state: &AppState, selected: &Connection) -> Vec<String> {
    let mut hosts = state
        .rows
        .values()
        .filter(|conn| conn.pid == selected.pid && conn.app == selected.app)
        .map(|conn| conn.remote_host.clone())
        .filter(|host| !host.is_empty() && host != "-")
        .collect::<Vec<_>>();
    if hosts.is_empty() && !selected.remote_host.is_empty() && selected.remote_host != "-" {
        hosts.push(selected.remote_host.clone());
    }
    hosts.sort();
    hosts.dedup();
    hosts
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn catalog_detail_rows(
    state: &AppState,
    app_name: &str,
    exe: &str,
    pid: u32,
    host: &str,
    seen_hosts: &[String],
    remote_port: u16,
    proto: &str,
) -> CatalogPresentation {
    let cloud_only = exe.is_empty() && !host.trim().is_empty() && host != "-";
    let identity = if cloud_only {
        cached_identity_fast(state, pid, app_name, exe)
    } else {
        cached_detail_identity(state, pid, app_name, exe)
    };
    let item_key = if cloud_only {
        format!("domain:{}", crate::identify::normalize_domain(host))
    } else {
        identity.strongest_key()
    };
    let identifiers = if cloud_only {
        format!(
            "domain={}
{}",
            crate::identify::normalize_domain(host),
            identity.identifiers_text()
        )
    } else {
        identity.identifiers_text()
    };
    let note = state.userdb.note(&item_key);
    let overrides = state.userdb.overrides(&item_key);
    let mut presentation = CatalogPresentation {
        item_key: item_key.clone(),
        identifiers,
        note,
        has_overrides: !overrides.is_empty(),
        edit_display_name: overrides.get("display_name").cloned().unwrap_or_default(),
        edit_category: overrides.get("category").cloned().unwrap_or_default(),
        edit_summary: overrides.get("summary").cloned().unwrap_or_default(),
        edit_description: overrides.get("description").cloned().unwrap_or_default(),
        ..Default::default()
    };
    let rows = &mut presentation.rows;

    if state.catalog.status != "ready" {
        rows.push(detail_section("Catalog status"));
        rows.push(detail_row(
            "Offline catalog",
            &format!("Limited matching ({})", state.catalog.status),
        ));
    }

    let user_match = if cloud_only {
        state
            .userdb
            .lookup_identifier("domain", &crate::identify::normalize_domain(host))
    } else {
        crate::catalog::find_user_match(&state.userdb, &identity)
    };
    let mut matches = Vec::new();
    let mut user_source = false;
    if let Some(entry) = user_match {
        matches.push(crate::catalog::user_entry_as_match(&entry));
        user_source = true;
    } else {
        let bundle_id = crate::catalog::identity_catalog_bundle_id(&identity);
        if let Some(found) = (!identity.exe_path.is_empty())
            .then(|| state.catalog.lookup_exe_path(&identity.exe_path))
            .flatten()
        {
            matches.push(found);
        } else if let Some(found) = bundle_id
            .as_deref()
            .and_then(|value| state.catalog.lookup_bundle_id_name_only(value))
        {
            matches.push(found);
        } else if !identity.signing_identity.is_empty()
            && let Some(found) = state
                .catalog
                .lookup_bundle_id_name_only(&identity.signing_identity)
        {
            matches.push(found);
        }
        if matches.is_empty() {
            for (kind, value) in &identity.service_identifiers {
                if kind == "bundle_id" {
                    continue;
                }
                let mut all = state.catalog.lookup_service_identifier_all(kind, value);
                if let Some(mut first) = all.first().cloned() {
                    first.alternative_descriptions = all.len().saturating_sub(1);
                    first.alternative_text = all
                        .iter()
                        .skip(1)
                        .take(5)
                        .map(|item| {
                            let text = if item.description.is_empty() {
                                item.summary.clone()
                            } else {
                                item.description.clone()
                            };
                            format!("{}: {}", item.source_label, text)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    all.clear();
                    if !matches
                        .iter()
                        .any(|existing: &CatalogMatch| existing.name == first.name)
                    {
                        matches.push(first);
                    }
                }
            }
        }
        if matches.is_empty()
            && let Some(found) =
                state
                    .catalog
                    .lookup_process_with_bundle_id(app_name, exe, bundle_id.as_deref())
        {
            matches.push(found);
        }
        if matches.is_empty()
            && !host.trim().is_empty()
            && host != "-"
            && let Some(found) = state.catalog.lookup_domain(host)
        {
            matches.push(found);
        }
    }

    let metadata_fallback = if !cloud_only && matches.is_empty() && overrides.is_empty() {
        uncataloged_process_metadata(state, exe)
    } else {
        None
    };

    presentation.has_match = !matches.is_empty();
    if let Some(first) = matches.first() {
        presentation.kind = first.kind.replace('_', " ");
        presentation.platform = first.platform.clone();
    } else {
        presentation.kind = "process".into();
        presentation.platform = current_platform().into();
    }
    let has_signature_warning = identity.enriched
        && matches.iter().any(|found| {
            (((cfg!(windows) && found.publisher == "Microsoft")
                || (cfg!(target_os = "macos") && found.publisher == "Apple"))
                && identity.publisher.is_empty())
                || (!found.publisher.is_empty()
                    && !identity.publisher.is_empty()
                    && !identity
                        .publisher
                        .to_lowercase()
                        .contains(&found.publisher.to_lowercase()))
        });
    if identity.unexpected_location || has_signature_warning {
        rows.push(detail_section("Warnings"));
    }
    if identity.unexpected_location {
        rows.push(detail_row(
            "Unexpected location",
            "This executable is not in the usual operating-system location",
        ));
    }
    for found in &matches {
        let vendor_signed_platform = (cfg!(windows) && found.publisher == "Microsoft")
            || (cfg!(target_os = "macos") && found.publisher == "Apple");
        if identity.enriched && vendor_signed_platform && identity.publisher.is_empty() {
            rows.push(detail_row(
                "Signature warning",
                "Signature missing, invalid, or unavailable for a vendor system binary",
            ));
        } else if identity.enriched
            && !found.publisher.is_empty()
            && !identity.publisher.is_empty()
            && !identity
                .publisher
                .to_lowercase()
                .contains(&found.publisher.to_lowercase())
        {
            rows.push(detail_row(
                "Publisher warning",
                &format!(
                    "Catalog expects {}; this item reports {}",
                    found.publisher, identity.publisher
                ),
            ));
        }
    }

    if matches.is_empty() {
        let port_only = remote_port != 0 && state.catalog.lookup_port(remote_port, proto).is_some();
        if !port_only {
            rows.push(detail_section("About this item"));
            rows.push(detail_row("Catalog", "No description in the catalog"));
        }
        append_local_system_rows(state, rows, &identity);
    } else {
        let multiple_services = matches.len() > 1;
        for found in &matches {
            rows.push(detail_section(if multiple_services {
                "About this service"
            } else {
                "About this item"
            }));
            append_match_rows(state, rows, found, &overrides, user_source);
        }
    }

    if let Some(metadata) = metadata_fallback.as_ref() {
        append_metadata_detail_rows(rows, metadata);
    }

    append_network_rows(state, rows, &matches, host, seen_hosts, remote_port, proto);

    if !matches.is_empty() || remote_port != 0 {
        rows.push(detail_section("Source and licence"));
        let mut attributions = Vec::new();
        for found in &matches {
            if !found.source_label.trim().is_empty() && !attributions.contains(&found.source_label)
            {
                attributions.push(found.source_label.clone());
            }
        }
        if attributions.is_empty() {
            attributions.push("User entry".to_string());
        }
        if remote_port != 0
            && let Some(port) = state.catalog.lookup_port(remote_port, proto)
            && !attributions.contains(&port.source_label)
        {
            attributions.push(format!("Ports: {}", port.source_label));
        }
        rows.push(detail_row("Information", &attributions.join("\n")));
    }
    presentation
}

pub(crate) fn append_metadata_detail_rows(
    rows: &mut Vec<DetailRow>,
    metadata: &app_metadata::AppMetadata,
) {
    rows.push(detail_section("About this app (from the app itself)"));
    if !metadata.display_name.is_empty() {
        rows.push(detail_row("Name (not verified)", &metadata.display_name));
    }
    if !metadata.publisher.is_empty() {
        rows.push(detail_row("Publisher (not verified)", &metadata.publisher));
    }
    if !metadata.version.is_empty() {
        rows.push(detail_row("Version (not verified)", &metadata.version));
    }
    if !metadata.description.is_empty() {
        rows.push(detail_row(
            "Description (not verified)",
            &metadata.description,
        ));
    }
    if !metadata.copyright.is_empty() {
        rows.push(detail_row("Copyright (not verified)", &metadata.copyright));
    }
    rows.push(detail_row(
        "Category hint (not verified)",
        &metadata.category_hint,
    ));
    rows.push(detail_row(
        "Source (not verified)",
        metadata_origin_label(metadata.origin),
    ));
}

pub(crate) fn metadata_origin_label(origin: app_metadata::AppMetadataOrigin) -> &'static str {
    match origin {
        app_metadata::AppMetadataOrigin::MacosPlist => "macOS Info.plist",
        app_metadata::AppMetadataOrigin::WindowsVersionInfo => "Windows version resource",
        app_metadata::AppMetadataOrigin::LinuxDesktop => "Linux desktop entry",
    }
}

pub(crate) fn append_match_rows(
    state: &AppState,
    rows: &mut Vec<DetailRow>,
    found: &CatalogMatch,
    overrides: &std::collections::HashMap<String, String>,
    user_source: bool,
) {
    if found.confidence == "probable" {
        rows.push(detail_row("Match confidence", "Matched by file name only"));
    }
    let value_for = |field: &str, original: &str| {
        overrides
            .get(field)
            .cloned()
            .unwrap_or_else(|| original.to_string())
    };
    let edited = |field: &str| {
        if overrides.contains_key(field) {
            " (edited by you)"
        } else {
            ""
        }
    };
    let display_name = value_for(
        "display_name",
        if found.display_name.is_empty() {
            &found.name
        } else {
            &found.display_name
        },
    );
    rows.push(detail_row(
        &format!("Display name{}", edited("display_name")),
        &display_name,
    ));
    rows.push(detail_row("Identifier", &found.name));
    let summary = value_for("summary", &found.summary);
    if !summary.trim().is_empty() {
        rows.push(detail_row(
            &format!("Summary{}", edited("summary")),
            &summary,
        ));
    }
    let description = value_for("description", &found.description);
    if !description.trim().is_empty() && description != summary {
        rows.push(detail_row(
            &format!("Description{}", edited("description")),
            &description,
        ));
    }
    if !found.publisher.is_empty() {
        rows.push(detail_row("Publisher", &found.publisher));
    }
    let category = value_for("category", &found.category);
    if !category.trim().is_empty() {
        rows.push(detail_row(
            &format!("Category{}", edited("category")),
            &category,
        ));
    }
    if !found.kind.is_empty() {
        rows.push(detail_row("Item kind", &found.kind.replace('_', " ")));
    }
    if !found.os_versions.is_empty() {
        rows.push(detail_row("Applies to", &found.os_versions));
    }
    if !found.default_startup.is_empty() {
        rows.push(detail_row("Default startup", &found.default_startup));
    }
    if !found.recommendation.is_empty() {
        rows.push(detail_row(
            "Vendor recommendation",
            &format!(
                "{}: {}",
                found.source_label.split(',').next().unwrap_or("Vendor"),
                found.recommendation
            ),
        ));
    }
    if found.alternative_descriptions != 0 {
        rows.push(detail_row(
            "Other descriptions",
            &format!(
                "{} additional source description(s):\n{}",
                found.alternative_descriptions, found.alternative_text
            ),
        ));
    }
    if !found.homepage_url.is_empty() {
        rows.push(detail_link_row(
            "Homepage",
            &found.homepage_url,
            &found.homepage_url,
        ));
    }
    let hosted_by = state.catalog.related_names(&found.name, "hosted_by");
    if !hosted_by.is_empty() {
        rows.push(detail_row("Hosted in / related", &hosted_by.join("\n")));
    }
    if !user_source {
        rows.push(detail_link_row(
            "Source",
            &found.source_label,
            &found.source_url,
        ));
        rows.push(detail_row("Licence", &found.licence));
        if !found.attribution.is_empty() {
            rows.push(detail_row("Attribution", &found.attribution));
        }
    }
}

pub(crate) fn append_local_system_rows(
    state: &AppState,
    rows: &mut Vec<DetailRow>,
    identity: &crate::identify::ItemIdentity,
) {
    if identity.service_identifiers.is_empty() && identity.exe_name.is_empty() {
        return;
    }
    let key = identity.strongest_key();
    let cached_local = state.userdb.local_cache(&key);
    let systemd_description = if identity.system_description.is_empty() {
        cached_local
            .as_ref()
            .map(|(value, _)| value.clone())
            .unwrap_or_default()
    } else {
        identity.system_description.clone()
    };
    let man_summary = if identity.manual_summary.is_empty() {
        cached_local
            .as_ref()
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    } else {
        identity.manual_summary.clone()
    };
    if identity.enriched
        && cached_local.is_none()
        && (!systemd_description.is_empty() || !man_summary.is_empty())
    {
        state
            .userdb
            .cache_local(&key, &systemd_description, &man_summary);
    }
    if systemd_description.is_empty()
        && man_summary.is_empty()
        && identity.package_summary.is_empty()
        && identity.desktop_comment.is_empty()
        && identity.desktop_name.is_empty()
        && identity.service_descriptions.is_empty()
        && identity.service_documentation.is_empty()
        && identity.service_file.is_empty()
        && identity.package.is_empty()
        && identity.signing_identity.is_empty()
    {
        return;
    }
    rows.push(detail_section("From this system"));
    if let Some((kind, unit)) = identity.service_identifiers.first() {
        rows.push(detail_row(
            if kind == "systemd_unit" {
                "systemd unit"
            } else {
                "Service"
            },
            unit,
        ));
        if kind == "systemd_unit" {
            if !identity.service_documentation.is_empty() {
                rows.push(detail_row("Documentation", &identity.service_documentation));
            }
            if !identity.service_file.is_empty() {
                rows.push(detail_row("Unit file", &identity.service_file));
            }
        }
    }
    if !identity.desktop_name.is_empty() {
        rows.push(detail_row("Desktop application", &identity.desktop_name));
    }
    if !identity.desktop_comment.is_empty() {
        rows.push(detail_row(
            "Application description",
            &identity.desktop_comment,
        ));
    }
    if !identity.package_summary.is_empty() && identity.package_summary != identity.desktop_comment
    {
        rows.push(detail_row("Package description", &identity.package_summary));
    }
    if !systemd_description.is_empty() {
        rows.push(detail_row("Unit description", &systemd_description));
    }
    for (service, description) in &identity.service_descriptions {
        rows.push(detail_row(&format!("{service} description"), description));
    }
    if !man_summary.is_empty() {
        rows.push(detail_row("Manual page", &man_summary));
    }
    if !identity.package.is_empty() {
        rows.push(detail_row("Package", &identity.package));
    }
    if !identity.signing_identity.is_empty() {
        rows.push(detail_row("Signing identity", &identity.signing_identity));
    }
}

pub(crate) fn append_network_rows(
    state: &AppState,
    rows: &mut Vec<DetailRow>,
    matches: &[CatalogMatch],
    host: &str,
    seen_hosts: &[String],
    remote_port: u16,
    proto: &str,
) {
    let host_normalized = crate::identify::normalize_domain(host);
    let mut known_domains = Vec::<String>::new();
    for found in matches {
        for domain in state.catalog.domains_for_entry(&found.name) {
            if !known_domains.contains(&domain) {
                known_domains.push(domain);
            }
        }
    }
    if !known_domains.is_empty() || (!host_normalized.is_empty() && host_normalized != "-") {
        rows.push(detail_section("Network details"));
    }
    if !known_domains.is_empty() {
        let normalized_seen = seen_hosts
            .iter()
            .map(|host| crate::identify::normalize_domain(host))
            .filter(|host| !host.is_empty() && host != "-")
            .collect::<Vec<_>>();
        let text = known_domains
            .iter()
            .take(12)
            .map(|domain| {
                if normalized_seen
                    .iter()
                    .any(|seen| seen == domain || seen.ends_with(&format!(".{domain}")))
                {
                    format!("{domain} (seen this session)")
                } else {
                    domain.clone()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        rows.push(detail_row("Known domains", &text));
        let mut unknown = Vec::new();
        for seen in normalized_seen
            .iter()
            .filter(|seen| *seen != &host_normalized || host_normalized.is_empty())
        {
            if seen.is_empty() || seen == "-" {
                continue;
            }
            let belongs_to_known = known_domains
                .iter()
                .any(|domain| seen == domain || seen.ends_with(&format!(".{domain}")));
            if !belongs_to_known
                && !unknown
                    .iter()
                    .any(|(existing, _): &(String, String)| existing == seen)
            {
                let label = if let Some(other) = state.catalog.lookup_domain(seen) {
                    format!(
                        "{seen} belongs to {}",
                        if other.display_name.is_empty() {
                            other.name
                        } else {
                            other.display_name
                        }
                    )
                } else {
                    seen.clone()
                };
                unknown.push((seen.clone(), label));
            }
        }
        if !host_normalized.is_empty() && host_normalized != "-" {
            let belongs_to_known = known_domains.iter().any(|domain| {
                host_normalized == *domain || host_normalized.ends_with(&format!(".{domain}"))
            });
            if !belongs_to_known
                && !unknown
                    .iter()
                    .any(|(existing, _)| existing == &host_normalized)
            {
                let label = if let Some(other) = state.catalog.lookup_domain(&host_normalized) {
                    format!(
                        "{host_normalized} belongs to {}",
                        if other.display_name.is_empty() {
                            other.name
                        } else {
                            other.display_name
                        }
                    )
                } else {
                    host_normalized.clone()
                };
                unknown.push((host_normalized.clone(), label));
            }
        }
        if !unknown.is_empty() {
            rows.push(detail_row(
                "Not in catalog entry",
                &unknown
                    .into_iter()
                    .take(8)
                    .map(|(_, label)| label)
                    .collect::<Vec<_>>()
                    .join("\n"),
            ));
        }
    }
    if remote_port != 0
        && let Some(port) = state.catalog.lookup_port(remote_port, proto)
    {
        rows.push(detail_section("Port information"));
        rows.push(detail_row(
            "IANA service",
            &format!(
                "{}/{} — {}",
                remote_port,
                proto.to_lowercase(),
                if port.display_name.is_empty() {
                    port.name.clone()
                } else {
                    port.display_name.clone()
                }
            ),
        ));
        if !port.summary.is_empty() {
            rows.push(detail_row("Description", &port.summary));
        }
        if !port.description.is_empty() && port.description != port.summary {
            rows.push(detail_row("Details", &port.description));
        }
        rows.push(detail_link_row(
            "Source",
            &port.source_label,
            &port.source_url,
        ));
    }
}

pub(crate) fn set_catalog_panel_state(
    app: &AppWindow,
    catalog_rows: &CatalogPresentation,
    context_kind: &str,
) {
    app.set_details_item_key(catalog_rows.item_key.clone().into());
    app.set_details_identifiers(catalog_rows.identifiers.clone().into());
    app.set_details_note(catalog_rows.note.clone().into());
    app.set_details_has_match(catalog_rows.has_match);
    app.set_details_has_overrides(catalog_rows.has_overrides);
    app.set_details_context_kind(context_kind.into());
    app.set_details_kind(catalog_rows.kind.clone().into());
    app.set_details_platform(catalog_rows.platform.clone().into());
    app.set_details_edit_display_name(catalog_rows.edit_display_name.clone().into());
    app.set_details_edit_category(catalog_rows.edit_category.clone().into());
    app.set_details_edit_summary(catalog_rows.edit_summary.clone().into());
    app.set_details_edit_description(catalog_rows.edit_description.clone().into());
    app.set_details_custom_display_name("".into());
    app.set_details_custom_summary("".into());
    app.set_details_custom_description("".into());
}

pub(crate) fn clear_catalog_panel_state(app: &AppWindow) {
    app.set_details_item_key("".into());
    app.set_details_identifiers("".into());
    app.set_details_note("".into());
    app.set_details_has_match(false);
    app.set_details_has_overrides(false);
    app.set_details_context_kind("".into());
    app.set_details_protection_visible(false);
    app.set_details_protection_verdict("".into());
    app.set_details_score_visible(false);
    app.set_details_score_decision(-1);
    app.set_details_score_assistant_visible(false);
    app.set_details_score_assistant_case_id("".into());
    app.set_details_score_mark_choice_open(false);
    app.set_details_show_domain_action(false);
    app.set_details_rule_choice_open(false);
    app.set_details_kind("".into());
    app.set_details_platform("".into());
    app.set_details_edit_open(false);
    app.set_network_device_edit_open(false);
    app.set_network_device_forwarding_available(false);
}

/// Correlate a socket-table row with a recorded daemon TLS decision. The
/// daemon keys records by canonical remote `ip:port` when it knows it and by
/// CONNECT/SNI host otherwise.
pub(crate) fn tls_flow_decision_matches(
    conn: &Connection,
    flow: &snm_core::TlsFlowDecision,
) -> bool {
    if !flow.remote.is_empty()
        && let Ok(addr) = flow.remote.parse::<std::net::SocketAddr>()
    {
        return conn.remote_port == addr.port() && conn.remote_ip == addr.ip().to_string();
    }
    !flow.host.is_empty()
        && conn.remote_port == flow.port
        && crate::identify::normalize_domain(&conn.remote_host) == flow.host
}

/// Real per-connection TLS inspection state for the detail sidebar. Only
/// decisions recorded by the daemon are reported as inspected/blocked/passed
/// through; everything else is an honest scope/platform/unknown statement.
pub(crate) fn connection_tls_text(
    conn: &Connection,
    status: Option<&TlsInspectionStatus>,
) -> String {
    let Some(status) = status else {
        return "Unknown — TLS inspection status is unavailable".into();
    };
    if !status.implementation_available {
        return "Unavailable — the connected daemon was built without TLS inspection".into();
    }
    if !status.enabled {
        return "Not inspected — TLS inspection is off".into();
    }
    if conn.proto.eq_ignore_ascii_case("udp") {
        return if status.config.quic_mode == snm_core::TlsQuicMode::Block {
            "Not decrypted — the scoped QUIC/HTTP3 gate only reads the Initial SNI; UDP payloads are never intercepted"
                .into()
        } else {
            "Not inspected — TLS inspection applies to TCP only".into()
        };
    }
    if conn.remote_port == 0 || conn.remote_ip.is_empty() {
        return "Not inspected — no remote endpoint (listener or unconnected socket)".into();
    }
    if !status.proxy_running {
        return "Not inspected — TLS inspection is enabled but the proxy is not running".into();
    }
    if let Some(flow) = status
        .recent_flows
        .iter()
        .find(|flow| tls_flow_decision_matches(conn, flow))
    {
        return match flow.state.as_str() {
            "inspected" => {
                if flow.detail.is_empty() {
                    "Inspected by Space Net Monitor".into()
                } else {
                    format!("Inspected by Space Net Monitor ({})", flow.detail)
                }
            }
            "blocked" => {
                if flow.detail.is_empty() {
                    "Blocked by TLS inspection".into()
                } else {
                    format!("Blocked — {}", flow.detail)
                }
            }
            _ => {
                if flow.detail.is_empty() {
                    "Passed through uninspected".into()
                } else {
                    format!("Passed through — {}", flow.detail)
                }
            }
        };
    }
    // No recorded decision: report what the configured scope says, marked
    // clearly as configuration rather than an observed outcome.
    let normalized = crate::identify::normalize_domain(&conn.remote_host);
    let host = if normalized.is_empty() || normalized == "-" {
        conn.remote_ip.clone()
    } else {
        normalized
    };
    let application = (!conn.exe.is_empty()).then(|| snm_core::TlsApplicationIdentity {
        executable_path: conn.exe.clone(),
        ..Default::default()
    });
    let action = snm_core::tls_scope_action(
        &status.config,
        &host,
        conn.remote_port,
        application.as_ref(),
    );
    match action {
        snm_core::TlsInspectionAction::Block => {
            "Not inspected — a block-scope TLS entry covers this destination; no decision was recorded"
                .into()
        }
        snm_core::TlsInspectionAction::Inspect => {
            if snm_core::tls_never_intercept_matches(
                &host,
                &status.config.effective_never_intercept(),
            ) {
                "Passed through — never-intercept list".into()
            } else if !cfg!(target_os = "linux") {
                "In inspect scope — transparent redirection is unsupported on this platform; only explicit CONNECT-proxy connections are inspected"
                    .into()
            } else if !status.transparent_active {
                "In inspect scope — no recorded decision; only explicit CONNECT-proxy connections are inspected"
                    .into()
            } else {
                "In inspect scope — no recorded decision (flow may predate tracking or use another path)"
                    .into()
            }
        }
        snm_core::TlsInspectionAction::PassThrough => {
            "Not in TLS inspection scope — pass-through".into()
        }
    }
}

pub(crate) fn connection_protection_rows(
    conn: &Connection,
    security_indicator: Option<&crate::security::BlacklistMatch>,
) -> Vec<DetailRow> {
    let mut rows = vec![detail_section("Protection")];
    let firewall = firewall_ui::last_firewall_status();
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone());
    let normalized_host = crate::identify::normalize_domain(&conn.remote_host);
    let dns_query = adblock.as_ref().and_then(|status| {
        if normalized_host.is_empty() || normalized_host == "-" {
            None
        } else {
            status
                .recent_queries
                .iter()
                .rev()
                .find(|query| crate::identify::normalize_domain(&query.name) == normalized_host)
        }
    });
    let dns_blocked = dns_query.is_some_and(|query| query.result == "blocked");

    let mut verdict = "Not enforced".to_string();
    let mut decided_by = "No enforcement decision is available".to_string();
    let mut rule_count = 0_usize;
    let mut blocked_attempts = 0_u64;
    let mut last_blocked_unix_ms = 0_u64;

    if let Some(status) = firewall.as_ref() {
        blocked_attempts = status
            .blocked
            .iter()
            .filter(|event| {
                event.destination == conn.remote_ip
                    && (conn.remote_port == 0 || event.destination_port == Some(conn.remote_port))
            })
            .map(|event| {
                last_blocked_unix_ms = last_blocked_unix_ms.max(event.time_unix_ms);
                u64::from(event.count)
            })
            .sum();
        if !status.enabled {
            verdict = "Not enforced".into();
            decided_by = "Firewall enforcement is off".into();
        } else {
            let enabled_groups = status
                .rule_groups
                .iter()
                .filter(|group| group.enabled)
                .map(|group| group.name.clone())
                .collect::<HashSet<_>>();
            rule_count = status
                .rules
                .iter()
                .filter(|rule| enabled_groups.contains(&rule.group))
                .filter(|rule| connection_firewall_rule_matches(rule, conn))
                .count();
            let threat_sources = firewall_ui::last_threat_indicator_sources();
            if let Some(event) = firewall_ui::exact_blocked_event_for_connection(status, conn) {
                verdict = "Blocked".into();
                decided_by =
                    firewall_ui::blocked_decision_explanation(status, event, &threat_sources);
            } else if let Some(essential) = firewall_ui::protected_essential_decision(status, conn)
            {
                verdict = "Allowed".into();
                decided_by = essential;
            } else {
                verdict = if status.active {
                    "Allowed"
                } else {
                    "Not enforced"
                }
                .into();
                decided_by = format!(
                    "unknown; no exact enforcement decision evidence is available for this live socket. Compatible configured rule(s): {rule_count}, but configuration alone is not decision evidence"
                );
            }
        }
    }

    if dns_blocked {
        verdict = "Blocked".into();
        if let Some(query) = dns_query {
            decided_by = query
                .list_id
                .and_then(|id| {
                    adblock.as_ref().and_then(|status| {
                        status
                            .lists
                            .iter()
                            .find(|list| list.list_id == id)
                            .map(|list| {
                                format!(
                                    "adblock DNS block by list \"{}\" ({}){}",
                                    list.name,
                                    list.category,
                                    query
                                        .matched_pattern
                                        .as_ref()
                                        .map(|pattern| format!(", matched pattern {pattern}"))
                                        .unwrap_or_default()
                                )
                            })
                    })
                })
                .unwrap_or_else(|| {
                    "adblock DNS block (exact list unavailable in the resolver evidence)".into()
                });
        } else {
            decided_by = "adblock DNS block (no exact resolver query evidence is available)".into();
        }
    }
    if security_indicator.is_some() && matches!(verdict.as_str(), "Allowed" | "Not enforced") {
        verdict = "Listed".into();
    }

    rows.push(detail_row("Verdict", &verdict));
    rows.push(detail_row("Path", "Local"));
    rows.push(detail_row(
        "TLS",
        &connection_tls_text(conn, firewall_ui::last_tls_status().as_ref()),
    ));
    rows.push(detail_row("Decided by", &decided_by));
    let mut listed_entries = Vec::new();
    if let Some(query) = dns_query {
        let category = query
            .list_id
            .and_then(|list_id| {
                adblock.as_ref().and_then(|status| {
                    status
                        .lists
                        .iter()
                        .find(|list| list.list_id == list_id)
                        .map(|list| list.category.as_str())
                })
            })
            .unwrap_or("adblock");
        let listed = match (&query.matched_pattern, query.list_id) {
            (Some(pattern), Some(list)) => {
                format!("{pattern} in adblock list {list} ({category})")
            }
            (Some(pattern), None) => format!("{pattern} in adblock data ({category})"),
            (None, Some(list)) => format!("adblock list {list} ({category})"),
            _ => "no adblock list match".into(),
        };
        listed_entries.push(listed);
    }
    if let Some(indicator) = security_indicator {
        let source_lower = indicator.source.to_lowercase();
        let category = if source_lower.contains("phish") {
            "phishing"
        } else if source_lower.contains("malware") || source_lower.contains("feodo") {
            "malware"
        } else if source_lower.contains("track") {
            "tracker"
        } else if source_lower.contains("ad") {
            "ad"
        } else {
            "threat intelligence"
        };
        listed_entries.push(format!(
            "{} {} in {} ({category})",
            indicator.kind, indicator.value, indicator.source
        ));
    }
    if !listed_entries.is_empty() {
        rows.push(detail_row("Listed in", &listed_entries.join("\n")));
    }
    rows.push(detail_link_row(
        "Rules for this destination",
        &rule_count.to_string(),
        "spacenetmon://firewall/rules/destination",
    ));
    rows.push(detail_row("Direction", "Outbound"));
    let blocked_text = if blocked_attempts == 0 {
        "0".into()
    } else {
        format!(
            "{} · last {}",
            blocked_attempts,
            format_unix_time((last_blocked_unix_ms / 1000) as i64)
        )
    };
    rows.push(detail_row("Blocked attempts", &blocked_text));
    let dns_text = if let Some(query) = dns_query {
        let upstream = adblock
            .as_ref()
            .map(|status| {
                if status.encrypted_dns.enabled {
                    format!(
                        "; encrypted DNS {} via {}",
                        status.encrypted_dns_status.last_protocol,
                        if status.encrypted_dns_status.last_server.is_empty() {
                            "configured upstream"
                        } else {
                            status.encrypted_dns_status.last_server.as_str()
                        }
                    )
                } else {
                    "; plaintext upstream".into()
                }
            })
            .unwrap_or_default();
        format!("{} by the local resolver{upstream}", query.result)
    } else {
        "No recent local resolver log entry for this name".into()
    };
    rows.push(detail_row("DNS", &dns_text));
    if let Ok(prompts) = LAST_FIREWALL_PROMPTS.lock()
        && let Some(prompt) = prompts.iter().find(|prompt| {
            (prompt.destination == conn.remote_ip || prompt.destination == conn.remote_host)
                && (conn.remote_port == 0 || prompt.destination_port == Some(conn.remote_port))
                && prompt.protocol == conn.proto
        })
    {
        let remaining = prompt.expires_unix_ms.saturating_sub(epoch_millis()) / 1000;
        rows.push(detail_row(
            "Waiting",
            &format!("firewall prompt; {remaining}s before fallback"),
        ));
    }
    rows
}

pub(crate) fn detail_row_value(rows: &[DetailRow], label: &str) -> String {
    rows.iter()
        .find(|row| !row.is_section && row.label.as_str() == label)
        .map(|row| row.value.to_string().replace('\n', " "))
        .unwrap_or_default()
}

pub(crate) fn firewall_rule_matches_application(
    rule: &snm_core::FirewallRule,
    app_name: &str,
    executables: &[String],
) -> bool {
    let Some(program) = rule.program.as_deref() else {
        return false;
    };
    let program_name = std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program);
    executables.iter().any(|exe| exe == program)
        || program_name.eq_ignore_ascii_case(app_name)
        || program.eq_ignore_ascii_case(app_name)
}

pub(crate) fn sha256_file_text(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(snm_core::hex_lower(hasher.finalize()))
}

pub(crate) fn inbound_service_allows_port(
    service: &snm_core::InboundService,
    port: u16,
    protocol: &str,
) -> bool {
    service.enabled
        && (service.protocol == protocol
            || service.protocol == "tcp_udp" && matches!(protocol, "tcp" | "udp"))
        && service
            .ports
            .iter()
            .any(|range| range.start <= port && port <= range.end)
}

pub(crate) fn app_protection_rows(conns: &[Connection]) -> (Vec<DetailRow>, String) {
    let app_name = conns
        .first()
        .map(|conn| conn.app.as_str())
        .unwrap_or_default();
    let mut executables = conns
        .iter()
        .map(|conn| conn.exe.clone())
        .filter(|exe| !exe.is_empty())
        .collect::<Vec<_>>();
    executables.sort();
    executables.dedup();
    let pids = conns
        .iter()
        .map(|conn| conn.pid)
        .filter(|pid| *pid != 0)
        .collect::<HashSet<_>>();

    // Preserve the per-endpoint aggregate verdict for the header badge. The
    // rows themselves follow the application-specific requirement layout.
    let per_connection = conns
        .iter()
        .map(|conn| connection_protection_rows(conn, None))
        .collect::<Vec<_>>();
    let mut verdict_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rows in &per_connection {
        let verdict = detail_row_value(rows, "Verdict");
        if !verdict.is_empty() {
            *verdict_counts.entry(verdict).or_insert(0) += 1;
        }
    }
    let badge = if verdict_counts.contains_key("Blocked") {
        "Blocked"
    } else if verdict_counts.contains_key("Ask") {
        "Ask"
    } else if verdict_counts.contains_key("Allowed") {
        "Allowed"
    } else {
        "Not enforced"
    }
    .to_string();

    let firewall = firewall_ui::last_firewall_status();
    let (rule_total, rule_enabled) = firewall
        .as_ref()
        .map(|status| {
            let matching = status
                .rules
                .iter()
                .filter(|rule| firewall_rule_matches_application(rule, app_name, &executables))
                .collect::<Vec<_>>();
            (
                matching.len(),
                matching.iter().filter(|rule| rule.enabled).count(),
            )
        })
        .unwrap_or((0, 0));

    let listen_sockets = LAST_FIREWALL_LISTEN_SOCKETS
        .lock()
        .map(|sockets| {
            sockets
                .iter()
                .filter(|socket| {
                    pids.contains(&socket.pid)
                        || socket.process_name == app_name
                        || executables.iter().any(|exe| exe == &socket.process_path)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let inbound_text = if listen_sockets.is_empty() {
        "No listening ports observed for this application".to_string()
    } else if let Some(status) = firewall.as_ref() {
        let mut lines = listen_sockets
            .iter()
            .take(8)
            .map(|socket| {
                let Some((protocol, port_text)) = socket.key.split_once(':') else {
                    return format!("{} · policy unknown", socket.endpoint);
                };
                let Ok(port) = port_text.parse::<u16>() else {
                    return format!("{} · policy unknown", socket.endpoint);
                };
                let allowed = if status.input_policy == "allow_all" {
                    true
                } else {
                    status
                        .inbound_services
                        .iter()
                        .any(|service| inbound_service_allows_port(service, port, protocol))
                };
                format!(
                    "{} · {} by input policy{}",
                    socket.endpoint,
                    if allowed { "allowed" } else { "not allowed" },
                    if allowed { "" } else { "; use Allow inbound" }
                )
            })
            .collect::<Vec<_>>();
        if listen_sockets.len() > 8 {
            lines.push(format!("… {} more", listen_sockets.len() - 8));
        }
        lines.join("\n")
    } else {
        "Firewall daemon unavailable; inbound policy cannot be evaluated".to_string()
    };

    let today_start = (epoch_millis() / 86_400_000) * 86_400_000;
    let mut recent_blocked = firewall
        .as_ref()
        .map(|status| {
            status
                .blocked
                .iter()
                .filter(|event| {
                    event.process_name == app_name
                        || event
                            .process_path
                            .as_ref()
                            .is_some_and(|path| executables.iter().any(|exe| exe == path))
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    recent_blocked.sort_by_key(|event| event.time_unix_ms);
    recent_blocked.reverse();
    let blocked_today_count = recent_blocked
        .iter()
        .filter(|event| event.time_unix_ms >= today_start)
        .map(|event| u64::from(event.count))
        .sum::<u64>();
    let blocked_today = format!(
        "{blocked_today_count} outbound block(s); DNS blocks cannot currently be attributed to an application"
    );

    let executable_pin = firewall
        .as_ref()
        .map(|status| {
            let pinned = status
                .rules
                .iter()
                .filter(|rule| firewall_rule_matches_application(rule, app_name, &executables))
                .filter_map(|rule| rule.program_sha256.as_deref())
                .collect::<Vec<_>>();
            if pinned.is_empty() {
                "not pinned".to_string()
            } else if let Some(hash) = executables.first().and_then(|exe| sha256_file_text(exe)) {
                if pinned.iter().any(|pinned| *pinned == hash) {
                    "unchanged".to_string()
                } else {
                    "changed since the pinned rule was created".to_string()
                }
            } else {
                "pinned, but the current executable hash is unavailable".to_string()
            }
        })
        .unwrap_or_else(|| "unknown; firewall daemon unavailable".to_string());

    let recent_decisions = if recent_blocked.is_empty() {
        "No recorded decisions yet; successful allows are not currently kept as decision history"
            .to_string()
    } else {
        let threat_sources = firewall_ui::last_threat_indicator_sources();
        recent_blocked
            .iter()
            .take(5)
            .map(|event| {
                format!(
                    "{} · blocked · {}:{} {} · decided by {}",
                    format_unix_time((event.time_unix_ms / 1000) as i64),
                    event.destination,
                    event.destination_port.unwrap_or(0),
                    event.protocol,
                    firewall
                        .as_ref()
                        .map(|status| {
                            firewall_ui::blocked_decision_explanation(
                                status,
                                event,
                                &threat_sources,
                            )
                        })
                        .unwrap_or_else(|| {
                            "unknown; firewall status is unavailable".to_string()
                        }),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let inbound_allow_key = firewall.as_ref().and_then(|status| {
        listen_sockets.iter().find_map(|socket| {
            let (protocol, port_text) = socket.key.split_once(':')?;
            let port = port_text.parse::<u16>().ok()?;
            let allowed = if status.input_policy == "allow_all" {
                true
            } else {
                status
                    .inbound_services
                    .iter()
                    .any(|service| inbound_service_allows_port(service, port, protocol))
            };
            (!allowed).then(|| socket.key.clone())
        })
    });
    let inbound_row = if let Some(key) = inbound_allow_key {
        let mut row = detail_link_row(
            "Inbound",
            &inbound_text,
            &format!("spacenetmon://firewall/inbound/allow/{key}"),
        );
        row.action_label = "allow".into();
        row
    } else {
        detail_row("Inbound", &inbound_text)
    };
    let rows = vec![
        detail_section("Protection"),
        detail_link_row(
            "Rules",
            &if firewall.is_some() {
                format!(
                    "{rule_enabled} enabled / {rule_total} total application-scoped rules; destination-only rules are not counted"
                )
            } else {
                "unknown; firewall daemon unavailable".into()
            },
            "spacenetmon://firewall/rules/application",
        ),
        inbound_row,
        detail_row("Blocked today", &blocked_today),
        detail_row("Executable pin", &executable_pin),
        detail_row("Recent decisions", &recent_decisions),
    ];
    (rows, badge)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn show_connection_details(
    app: &AppWindow,
    conn: &Connection,
    icon: slint::Image,
    geo: crate::geo::GeoInfo,
    capture_bytes: crate::capture::ByteCounts,
    capture_metadata: crate::capture::FlowMetadata,
    observation: ConnectionObservation,
    catalog_rows: CatalogPresentation,
    security_indicator: Option<crate::security::BlacklistMatch>,
    score_details: ScoreDetailsPresentation,
) {
    let scope = if conn.is_local {
        "local/private network"
    } else {
        "remote/public network"
    };
    let service = if conn.service.is_empty() {
        "unidentified".to_string()
    } else {
        conn.service.clone()
    };
    let mut rows = vec![
        detail_section("Process"),
        detail_row("Application", &conn.app),
        detail_row("PID", &conn.pid.to_string()),
        detail_row("Executable", &conn.exe),
    ];
    set_catalog_panel_state(app, &catalog_rows, "connection");
    rows.extend(vec![
        detail_section("Connection"),
        detail_row("Protocol", &conn.proto),
        detail_row("State", &conn.state),
        detail_row("Local", &format!("{}:{}", conn.local_ip, conn.local_port)),
        detail_row("First seen", &observation.first_seen),
        detail_row("Last seen", &observation.last_seen),
        detail_section("Remote endpoint"),
        detail_row("Hostname", &conn.remote_host),
        detail_row("IP address", &conn.remote_ip),
        detail_row(
            "Country",
            format!("{} {}", geo.country_code, geo.country_name).trim(),
        ),
        detail_row("ASN", &geo.asn_org),
        detail_row("Port", &conn.remote_port.to_string()),
        detail_section("Service"),
        detail_row("Name", &service),
        detail_row("Category", &conn.service_category),
        detail_row("Network scope", scope),
        detail_section("Captured network data"),
        detail_row("Measurement", &observation.measurement),
        detail_row(
            "Download",
            &if observation.measurement.starts_with("socket table only") {
                "not measured".to_string()
            } else {
                fmt_volume(capture_bytes.rx as f64)
            },
        ),
        detail_row(
            "Upload",
            &if observation.measurement.starts_with("socket table only") {
                "not measured".to_string()
            } else {
                fmt_volume(capture_bytes.tx as f64)
            },
        ),
        detail_row("Capture minutes", &observation.active_minutes.to_string()),
    ]);
    let score_attention_first = score_details.attention_first;
    let score_row_count = score_details.rows.len();
    app.set_details_score_visible(score_details.score_visible);
    app.set_details_score_decision(score_details.decision);
    app.set_details_score_assistant_visible(!score_details.assistant_case_id.is_empty());
    app.set_details_score_assistant_case_id(score_details.assistant_case_id.clone().into());
    if score_attention_first {
        rows.splice(0..0, score_details.rows.clone());
    } else if let Some(position) = rows
        .iter()
        .position(|row| row.is_section && row.label.as_str() == "Captured network data")
    {
        rows.splice(position..position, score_details.rows.clone());
    } else {
        rows.extend(score_details.rows.clone());
    }
    let protection_rows = connection_protection_rows(conn, security_indicator.as_ref());
    let protection_verdict = protection_rows
        .iter()
        .find(|row| !row.is_section && row.label.as_str() == "Verdict")
        .map(|row| row.value.to_string())
        .unwrap_or_default();
    app.set_details_protection_visible(cfg!(any(target_os = "linux", target_os = "windows")));
    app.set_details_protection_verdict(protection_verdict.clone().into());
    app.set_details_show_domain_action(
        !conn.remote_host.is_empty()
            && conn.remote_host != "-"
            && conn.remote_host.parse::<std::net::IpAddr>().is_err(),
    );
    let protection_first = matches!(protection_verdict.as_str(), "Blocked" | "Listed");
    if protection_first {
        if score_attention_first {
            rows.splice(score_row_count..score_row_count, protection_rows);
        } else {
            rows.splice(0..0, protection_rows);
        }
    } else if let Some(position) = rows
        .iter()
        .position(|row| row.is_section && row.label.as_str() == "Captured network data")
    {
        rows.splice(position..position, protection_rows);
    } else {
        rows.extend(protection_rows);
    }
    if !capture_metadata.tls_sni.is_empty()
        || !capture_metadata.http_host.is_empty()
        || !capture_metadata.user_agent.is_empty()
    {
        rows.push(detail_section("Observed connection metadata"));
        rows.push(detail_row("TLS server name", &capture_metadata.tls_sni));
        rows.push(detail_row("HTTP host", &capture_metadata.http_host));
        rows.push(detail_row("User-Agent", &capture_metadata.user_agent));
    }
    rows.extend(catalog_rows.rows);
    app.set_details_title(conn.app.clone().into());
    app.set_details_subtitle(conn.endpoint_label().into());
    app.set_details_stat_left_label("Protocol".into());
    app.set_details_stat_left_value(conn.proto.clone().into());
    app.set_details_stat_right_label("State".into());
    app.set_details_stat_right_value(conn.state.clone().into());
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}

pub(crate) fn compact_middle_text(value: &str, max_chars: usize) -> String {
    let chars = value.chars().collect::<Vec<_>>();
    if chars.len() <= max_chars || max_chars < 8 {
        return value.to_string();
    }
    let left = (max_chars - 1) / 2;
    let right = max_chars - 1 - left;
    format!(
        "{}…{}",
        chars[..left].iter().collect::<String>(),
        chars[chars.len() - right..].iter().collect::<String>()
    )
}

pub(crate) fn show_app_details(
    app: &AppWindow,
    state: &mut AppState,
    app_name: &str,
    icon: slint::Image,
) {
    let conns = if let Some(keys) = state.cloud_apps.get(app_name) {
        keys.iter()
            .filter_map(|key| state.rows.get(key).cloned())
            .collect::<Vec<_>>()
    } else {
        state
            .rows
            .values()
            .filter(|conn| conn.app == app_name)
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut pids = conns
        .iter()
        .map(|conn| conn.pid)
        .filter(|pid| *pid != 0)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    pids.sort_unstable();
    let pids = pids
        .into_iter()
        .map(|pid| pid.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let exes = conns
        .iter()
        .map(|conn| conn.exe.as_str())
        .filter(|exe| !exe.is_empty())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("\n");
    let destinations_vec = conns
        .iter()
        .filter(|conn| !conn.remote_ip.is_empty())
        .map(|conn| format!("{} ({})", conn.remote_host, conn.remote_ip))
        .collect::<HashSet<_>>()
        .into_iter()
        .take(12)
        .collect::<Vec<_>>();
    let destinations = destinations_vec.join("\n");
    let mut port_numbers = conns
        .iter()
        .filter(|conn| conn.remote_port != 0)
        .map(|conn| conn.remote_port)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    port_numbers.sort_unstable();
    let ports = port_numbers
        .into_iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let services = conns
        .iter()
        .filter(|conn| !conn.service.is_empty())
        .map(|conn| conn.service.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let executable = exes.lines().next().unwrap_or("");
    let (exact_flows, active_capture_minutes, tls_names, http_hosts, user_agents, capture_status) = {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tls_names = Vec::new();
        let mut http_hosts = Vec::new();
        let mut user_agents = Vec::new();
        let mut exact_flows = 0usize;
        let mut active_capture_minutes = 0usize;
        for conn in &conns {
            exact_flows += usize::from(capture.conn_bytes.contains_key(&conn.key));
            active_capture_minutes += capture
                .conn_minute_activity
                .peek(&conn.key)
                .map(|minutes| minutes.len())
                .unwrap_or(0);
            if let Some(metadata) = capture.conn_metadata.peek(&conn.key) {
                for (target, value) in [
                    (&mut tls_names, &metadata.tls_sni),
                    (&mut http_hosts, &metadata.http_host),
                    (&mut user_agents, &metadata.user_agent),
                ] {
                    if !value.is_empty() && !target.contains(value) {
                        target.push(value.clone());
                    }
                }
            }
        }
        tls_names.sort();
        http_hosts.sort();
        user_agents.sort();
        (
            exact_flows,
            active_capture_minutes,
            tls_names,
            http_hosts,
            user_agents,
            capture.status.clone(),
        )
    };
    let mut local_endpoints = conns
        .iter()
        .filter(|conn| conn.local_port != 0)
        .map(|conn| format!("{}:{}", conn.local_ip, conn.local_port))
        .collect::<Vec<_>>();
    local_endpoints.sort();
    local_endpoints.dedup();
    let mut states = conns
        .iter()
        .map(|conn| conn.state.clone())
        .filter(|state| !state.is_empty())
        .collect::<Vec<_>>();
    states.sort();
    states.dedup();
    let activity_times = conns
        .iter()
        .filter_map(|conn| state.activity.peek(&conn.key))
        .flat_map(|activity| {
            [
                instant_to_unix(activity.first_seen),
                instant_to_unix(activity.last_seen),
            ]
        })
        .collect::<Vec<_>>();
    let first_seen = activity_times.iter().min().copied().unwrap_or(0);
    let last_seen = activity_times.iter().max().copied().unwrap_or(0);
    let mut rows = vec![
        detail_section("Process"),
        detail_row("Application", app_name),
        detail_row("Connections", &conns.len().to_string()),
        detail_row("PIDs", &pids),
        detail_row("Executable", &exes),
        detail_section("Endpoints"),
        detail_row("Destinations", &destinations),
        detail_row("Remote ports", &ports),
        detail_row(
            "Local endpoints",
            &local_endpoints
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        detail_row("Connection states", &states.join(", ")),
        detail_section("Services"),
        detail_row("Names", &services),
    ];
    rows.extend(score_details_for_app(
        state,
        &conns,
        app.get_current_tab(),
        app.window().is_visible(),
    ));
    let (app_protection_rows, app_protection_verdict) = app_protection_rows(&conns);
    if let Some(position) = rows
        .iter()
        .position(|row| row.is_section && row.label.as_str() == "Endpoints")
    {
        rows.splice(position..position, app_protection_rows);
    } else {
        rows.extend(app_protection_rows);
    }
    rows.push(detail_section("Captured network data"));
    rows.push(detail_row(
        "Measurement",
        &if exact_flows == 0 {
            "socket table only; exact per-flow byte volumes are unavailable".to_string()
        } else {
            format!(
                "exact packet capture for {exact_flows} of {} observed sockets",
                conns.len()
            )
        },
    ));
    if exact_flows == 0 && !capture_status.is_empty() {
        rows.push(detail_row("Capture status", &capture_status));
    }
    let app_capture_bytes = lookup_app_capture_bytes(state, app_name);
    rows.push(detail_row(
        "Download",
        &if exact_flows == 0 {
            "not measured".to_string()
        } else {
            fmt_volume(app_capture_bytes.rx as f64)
        },
    ));
    rows.push(detail_row(
        "Upload",
        &if exact_flows == 0 {
            "not measured".to_string()
        } else {
            fmt_volume(app_capture_bytes.tx as f64)
        },
    ));
    rows.push(detail_row(
        "Capture minutes",
        &active_capture_minutes.to_string(),
    ));
    rows.push(detail_row("First seen", &format_unix_time(first_seen)));
    rows.push(detail_row("Last seen", &format_unix_time(last_seen)));
    if !tls_names.is_empty() {
        rows.push(detail_row(
            "TLS server names",
            &tls_names
                .into_iter()
                .take(10)
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    if !http_hosts.is_empty() {
        rows.push(detail_row(
            "HTTP hosts",
            &http_hosts
                .into_iter()
                .take(10)
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    if !user_agents.is_empty() {
        rows.push(detail_row(
            "User agents",
            &user_agents
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    if let Some(conn) = conns.first() {
        let cloud_item = state.cloud_apps.contains_key(app_name);
        let seen_hosts = conns
            .iter()
            .map(|item| item.remote_host.clone())
            .filter(|host| !host.is_empty() && host != "-")
            .collect::<Vec<_>>();
        let mut catalog_rows = if cloud_item {
            catalog_detail_rows(
                state,
                app_name,
                "",
                0,
                &conn.remote_host,
                &seen_hosts,
                conn.remote_port,
                &conn.proto,
            )
        } else {
            catalog_detail_rows(state, app_name, &conn.exe, conn.pid, "", &seen_hosts, 0, "")
        };
        let mut seen_ports = HashSet::new();
        let mut port_lines = Vec::new();
        for item in &conns {
            if item.remote_port == 0
                || !seen_ports.insert((item.remote_port, item.proto.to_lowercase()))
            {
                continue;
            }
            if let Some(port) = state.catalog.lookup_port(item.remote_port, &item.proto) {
                let name = if port.display_name.is_empty() {
                    port.name.clone()
                } else {
                    port.display_name.clone()
                };
                port_lines.push(format!(
                    "{}/{} — {}: {}",
                    item.remote_port,
                    item.proto.to_lowercase(),
                    name,
                    port.summary
                ));
            }
        }
        if !port_lines.is_empty() {
            catalog_rows.rows.push(detail_section("Port information"));
            catalog_rows
                .rows
                .push(detail_row("IANA services", &port_lines.join("\n")));
        }
        set_catalog_panel_state(app, &catalog_rows, "application");
        rows.extend(catalog_rows.rows);
    }
    app.set_details_title(app_name.into());
    app.set_details_subtitle(if executable.is_empty() {
        "Application activity".into()
    } else {
        compact_middle_text(executable, 58).into()
    });
    app.set_details_stat_left_label("Connections".into());
    app.set_details_stat_left_value(conns.len().to_string().into());
    app.set_details_stat_right_label("Destinations".into());
    app.set_details_stat_right_value(destinations_vec.len().to_string().into());
    app.set_details_protection_verdict(app_protection_verdict.into());
    app.set_details_score_visible(false);
    app.set_details_score_decision(-1);
    app.set_details_score_assistant_visible(false);
    app.set_details_score_assistant_case_id("".into());
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}

pub(crate) fn show_group_details(
    app: &AppWindow,
    state: &AppState,
    group_key: &str,
    group_label: &str,
    group_kind: i32,
    icon: slint::Image,
) {
    clear_catalog_panel_state(app);
    let kind_name = if group_kind == 1 { "Domain" } else { "Country" };
    let conns = visible_source_connections(state)
        .into_iter()
        .filter(|conn| connection_group(state, conn).0 == group_key)
        .collect::<Vec<_>>();
    let apps = conns
        .iter()
        .map(|conn| conn.app.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let destinations = conns
        .iter()
        .filter(|conn| !conn.remote_ip.is_empty())
        .map(|conn| format!("{} ({})", conn.remote_host, conn.remote_ip))
        .collect::<HashSet<_>>()
        .into_iter()
        .take(12)
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    let countries = conns
        .iter()
        .filter_map(|conn| {
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            (!geo.country_code.is_empty())
                .then(|| format!("{} {}", geo.country_code, geo.country_name))
        })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let rows = vec![
        detail_section(kind_name),
        detail_row("Group", group_label),
        detail_row("Connections", &conns.len().to_string()),
        detail_section("Applications"),
        detail_row("Applications", &apps),
        detail_section("Endpoints"),
        detail_row("Destinations", &destinations),
        detail_row("Countries", &countries),
    ];
    app.set_details_title(group_label.into());
    app.set_details_subtitle(format!("Connections grouped by {}", kind_name.to_lowercase()).into());
    app.set_details_stat_left_label("Connections".into());
    app.set_details_stat_left_value(conns.len().to_string().into());
    app.set_details_stat_right_label("Applications".into());
    app.set_details_stat_right_value(
        apps.split(", ")
            .filter(|value| !value.is_empty())
            .count()
            .to_string()
            .into(),
    );
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}

pub(crate) fn detail_section(label: &str) -> DetailRow {
    DetailRow {
        is_section: true,
        label: label.into(),
        value: "".into(),
        lines: 1,
        action_url: "".into(),
        action_label: "open".into(),
        history_heights: ModelRc::default(),
        history_bands: ModelRc::default(),
    }
}

pub(crate) fn detail_row(label: &str, value: &str) -> DetailRow {
    let value = if value.trim().is_empty() {
        "-"
    } else {
        value.trim()
    };
    let wrapped = wrap_detail_value(value, 42);
    let lines = wrapped.lines().count().max(1) as i32;
    DetailRow {
        is_section: false,
        label: label.into(),
        value: wrapped.into(),
        lines,
        action_url: "".into(),
        action_label: "open".into(),
        history_heights: ModelRc::default(),
        history_bands: ModelRc::default(),
    }
}

pub(crate) fn detail_link_row(label: &str, value: &str, url: &str) -> DetailRow {
    let mut row = detail_row(label, value);
    row.action_url = url.into();
    row
}

pub(crate) fn detail_action_row(
    label: &str,
    value: &str,
    url: &str,
    action_label: &str,
) -> DetailRow {
    let mut row = detail_row(label, value);
    row.action_url = url.into();
    row.action_label = action_label.into();
    row
}

pub(crate) fn wrap_detail_value(value: &str, width: usize) -> String {
    fn wrap_long_word(word: &str, width: usize) -> Vec<String> {
        word.chars()
            .collect::<Vec<_>>()
            .chunks(width)
            .map(|chunk| chunk.iter().collect())
            .collect()
    }
    value
        .lines()
        .flat_map(|line| {
            let mut output = Vec::new();
            let mut current = String::new();
            for word in line.split_whitespace() {
                let words = if word.chars().count() > width {
                    wrap_long_word(word, width)
                } else {
                    vec![word.to_string()]
                };
                for part in words {
                    if part.chars().count() > width {
                        if !current.is_empty() {
                            output.push(std::mem::take(&mut current));
                        }
                        output.push(part);
                        continue;
                    }
                    let candidate_len = if current.is_empty() {
                        part.chars().count()
                    } else {
                        current.chars().count() + 1 + part.chars().count()
                    };
                    if candidate_len > width && !current.is_empty() {
                        output.push(std::mem::take(&mut current));
                    }
                    if !current.is_empty() {
                        current.push(' ');
                    }
                    current.push_str(&part);
                }
            }
            if !current.is_empty() || output.is_empty() {
                output.push(current);
            }
            output
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Per-row diffing model sync: keeps a persistent VecModel per call site and
/// mutates only rows that changed, so Slint re-layouts/repaints minimally
/// instead of rebuilding entire lists on every refresh.
pub(crate) fn set_model<T, F>(app: &AppWindow, key: &'static str, rows: Vec<T>, setter: F)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    let model = MODEL_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let entry = cache
            .entry((std::any::TypeId::of::<T>(), key))
            .or_insert_with(|| Rc::new(Rc::new(VecModel::<T>::default())) as Rc<dyn std::any::Any>);
        entry.downcast_ref::<Rc<VecModel<T>>>().unwrap().clone()
    });
    let row_count = rows.len();
    for (index, row) in rows.into_iter().enumerate() {
        if index < model.row_count() {
            let changed = model.row_data(index).as_ref() != Some(&row);
            if changed {
                model.set_row_data(index, row);
            }
        } else {
            model.push(row);
        }
    }
    while model.row_count() > row_count {
        model.remove(model.row_count() - 1);
    }
    setter(app, ModelRc::from(model));
}

pub(crate) fn cached_vec_model<T>(key: &'static str) -> Option<Rc<VecModel<T>>>
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
{
    MODEL_CACHE.with(|cache| {
        cache
            .borrow()
            .get(&(std::any::TypeId::of::<T>(), key))
            .and_then(|entry| entry.downcast_ref::<Rc<VecModel<T>>>())
            .cloned()
    })
}

/// Replace one persistent row model with a newly allocated empty model. The
/// diffing cache intentionally keeps Vec capacity for normal visible refreshes;
/// hidden-window release must instead drop that capacity and every row object.
pub(crate) fn replace_cached_vec_model<T>(key: &'static str) -> Rc<VecModel<T>>
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
{
    let model = Rc::new(VecModel::<T>::default());
    MODEL_CACHE.with(|cache| {
        cache.borrow_mut().insert(
            (std::any::TypeId::of::<T>(), key),
            Rc::new(Rc::clone(&model)) as Rc<dyn std::any::Any>,
        );
    });
    model
}

pub(crate) fn clear_model_inner<T, F>(app: &AppWindow, key: &'static str, setter: F, force: bool)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    let has_rows = cached_vec_model::<T>(key).is_some_and(|model| model.row_count() > 0);
    if !force && !has_rows {
        return;
    }
    let model = replace_cached_vec_model::<T>(key);
    setter(app, ModelRc::from(model));
}

pub(crate) fn clear_model<T, F>(app: &AppWindow, key: &'static str, setter: F)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    clear_model_inner(app, key, setter, false);
}

/// Force replacement even when the visible row count is already zero: VecModel
/// removal during ordinary refreshes can retain spare Vec capacity. Hidden
/// release runs only once per hide transition, so this does not create churn.
pub(crate) fn force_clear_model<T, F>(app: &AppWindow, key: &'static str, setter: F)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    clear_model_inner(app, key, setter, true);
}

/// Hidden windows do not need tabular row data. Rebuilding these bounded models
/// from the already retained collector snapshot is much cheaper than keeping
/// every hidden tab's rows, decoded row strings, and Vec spare capacity resident
/// indefinitely. Logical state (selection, scorecard results, matcher/catalog
/// snapshots, capture/history state) deliberately remains intact.
pub(crate) fn release_hidden_window_models(app: &AppWindow) {
    force_clear_model(app, "scorecard_rows", AppWindow::set_scorecard_rows);
    force_clear_model(
        app,
        "network_graph_nodes",
        AppWindow::set_network_graph_nodes,
    );
    force_clear_model(
        app,
        "network_graph_edges",
        AppWindow::set_network_graph_edges,
    );
    force_clear_model(
        app,
        "network_device_rule_rows",
        AppWindow::set_network_device_rule_rows,
    );
    force_clear_model(app, "detail_rows", AppWindow::set_detail_rows);
    force_clear_model(app, "conn_rows", AppWindow::set_conn_rows);
    force_clear_model(app, "app_rows", AppWindow::set_app_rows);
    force_clear_model(app, "top_app_rows", AppWindow::set_top_app_rows);
    force_clear_model(app, "top_host_rows", AppWindow::set_top_host_rows);
    force_clear_model(app, "top_service_rows", AppWindow::set_top_service_rows);
    force_clear_model(app, "favorite_rows", AppWindow::set_favorite_rows);
    force_clear_model(app, "favorite_conn_rows", AppWindow::set_favorite_conn_rows);
    force_clear_model(app, "blacklist_rows", AppWindow::set_blacklist_rows);
    force_clear_model(app, "security_feed_rows", AppWindow::set_security_feed_rows);
    force_clear_model(
        app,
        "security_history_rows",
        AppWindow::set_security_history_rows,
    );
    force_clear_model(app, "lan_rows", AppWindow::set_lan_rows);
    force_clear_model(app, "lan_device_rows", AppWindow::set_lan_device_rows);
    force_clear_model(app, "network_rows", AppWindow::set_network_rows);
    force_clear_model(
        app,
        "lan_discovery_interface_rows",
        AppWindow::set_lan_discovery_interface_rows,
    );
    force_clear_model(
        app,
        "security_match_rows",
        AppWindow::set_security_match_rows,
    );
    force_clear_model(app, "event_rows", AppWindow::set_event_rows);
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
}

pub(crate) fn host_filter_matches(conn: &Connection, value: &str) -> bool {
    if conn.remote_host.to_lowercase().contains(value) || conn.remote_ip.contains(value) {
        return true;
    }
    if !value.contains('/') {
        return false;
    }
    let Ok(network) = value.parse::<ipnet::IpNet>() else {
        return false;
    };
    let Ok(address) = conn.remote_ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    network.contains(&address)
}

pub(crate) fn matches_filter(conn: &Connection, query: &str) -> bool {
    query.split_whitespace().all(|token| {
        let token = token.to_lowercase();
        let Some((field, value)) = token.split_once(':') else {
            return conn.app.to_lowercase().contains(&token)
                || conn.remote_host.to_lowercase().contains(&token)
                || conn.remote_ip.to_lowercase().contains(&token)
                || conn.remote_port.to_string().contains(&token)
                || conn.local_port.to_string().contains(&token)
                || conn.proto.to_lowercase().contains(&token)
                || conn.state.to_lowercase().contains(&token)
                || conn.service.to_lowercase().contains(&token)
                || conn.exe.to_lowercase().contains(&token);
        };
        if value.is_empty() {
            return true;
        }
        match field {
            "app" | "process" => {
                conn.app.to_lowercase().contains(value) || scorecard::app_key(conn).contains(value)
            }
            "host" | "domain" | "server" => host_filter_matches(conn, value),
            "ip" | "address" => conn.remote_ip.contains(value) || conn.local_ip.contains(value),
            "remote" => {
                conn.remote_host.to_lowercase().contains(value) || conn.remote_ip.contains(value)
            }
            "port" => conn.remote_port.to_string() == value || conn.local_port.to_string() == value,
            "rport" | "remoteport" => conn.remote_port.to_string() == value,
            "lport" | "localport" => conn.local_port.to_string() == value,
            "proto" | "protocol" => conn.proto.to_lowercase() == value,
            "state" => conn.state.to_lowercase().contains(value),
            "service" => conn.service.to_lowercase().contains(value),
            "path" | "exe" | "executable" => conn.exe.to_lowercase().contains(value),
            "pid" => conn.pid.to_string() == value,
            "lan" | "local" => matches!(value, "1" | "yes" | "true") == conn.is_local,
            _ => {
                conn.app.to_lowercase().contains(&token)
                    || conn.remote_host.to_lowercase().contains(&token)
                    || conn.remote_ip.contains(&token)
                    || conn.exe.to_lowercase().contains(&token)
            }
        }
    })
}

pub(crate) fn favorite_matches(favorite: &Favorite, conn: &Connection) -> bool {
    match favorite.kind.as_str() {
        "app" => conn.app == favorite.value,
        "host" => conn.remote_host == favorite.value || conn.remote_ip == favorite.value,
        _ => false,
    }
}

pub(crate) fn conn_tone(
    conn: &Connection,
    favorites: &[Favorite],
    blacklist_matcher: &BlacklistMatcher,
) -> i32 {
    if matches!(conn.service_category.as_str(), "trojan" | "worm")
        || blacklist_matcher.match_entry(conn).is_some()
    {
        1
    } else if favorites.iter().any(|f| {
        (f.kind == "host" && (f.value == conn.remote_host || f.value == conn.remote_ip))
            || (f.kind == "app" && f.value == conn.app)
    }) {
        2
    } else if conn.is_local {
        3
    } else {
        0
    }
}

pub(crate) fn group_label(state: &AppState, fallback_key: &str, conns: &[Connection]) -> String {
    conns
        .first()
        .map(|conn| connection_group(state, conn).1)
        .unwrap_or_else(|| fallback_key.to_string())
}

pub(crate) fn connection_last_seen(state: &AppState, conn: &Connection) -> std::time::Instant {
    state
        .activity
        .peek(&conn.key)
        .map(|activity| activity.last_seen)
        .unwrap_or_else(std::time::Instant::now)
}

pub(crate) fn group_last_seen(state: &AppState, conns: &[Connection]) -> std::time::Instant {
    conns
        .iter()
        .map(|conn| connection_last_seen(state, conn))
        .max()
        .unwrap_or_else(std::time::Instant::now)
}

pub(crate) fn count_app_names(rows: &[Connection], query: &str) -> usize {
    rows.iter()
        .filter(|conn| query.is_empty() || matches_filter(conn, query))
        .map(|conn| conn.app.as_str())
        .collect::<HashSet<_>>()
        .len()
}

pub(crate) fn format_short_ts(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.format(FMT_UTC_SHORT).ok())
        .unwrap_or_else(|| ts.to_string())
}

pub(crate) fn format_ts(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.format(FMT_UTC_FULL).ok())
        .unwrap_or_else(|| ts.to_string())
}
