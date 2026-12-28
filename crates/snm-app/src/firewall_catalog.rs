use crate::*;

pub(crate) fn render_signature(state: &AppState) -> u64 {
    // Cheap structural hash of everything that can affect the rendered frame.
    // Rates are quantized so sub-pixel jitter does not force repaints.
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for conn in state.rows.values() {
        conn.key.hash(&mut hasher);
        conn.state.hash(&mut hasher);
        conn.remote_host.hash(&mut hasher);
    }
    state.filter.hash(&mut hasher);
    state.group_index.hash(&mut hasher);
    state.sort_index.hash(&mut hasher);
    state.interfaces.len().hash(&mut hasher);
    state.lan_devices.len().hash(&mut hasher);
    state.network_devices.len().hash(&mut hasher);
    state.network_inventory_signature.hash(&mut hasher);
    let discovery = state.lan_discovery.status();
    discovery.running.hash(&mut hasher);
    discovery.probes_done.hash(&mut hasher);
    discovery.probes_total.hash(&mut hasher);
    discovery.probes_in_flight.hash(&mut hasher);
    discovery.last_finished_at.hash(&mut hasher);
    discovery.text.hash(&mut hasher);
    state.geo.country_available().hash(&mut hasher);
    state.geo.asn_available().hash(&mut hasher);
    state.selected_conn_key.hash(&mut hasher);
    state.selected_app.hash(&mut hasher);
    state.selected_map_country.hash(&mut hasher);
    state.selected_overview.hash(&mut hasher);
    state.collapsed_apps.len().hash(&mut hasher);
    state.expanded_apps.len().hash(&mut hasher);
    state.zoom_range.is_some().hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn connection_firewall_rule_matches(
    rule: &snm_core::FirewallRule,
    conn: &Connection,
) -> bool {
    if !rule.enabled
        || matches!(rule.direction, snm_core::RuleDirection::Inbound)
        || rule.remote_host.as_deref().is_some_and(|host| {
            let host = host.trim();
            if host.is_empty() || host.eq_ignore_ascii_case("any") || host == conn.remote_ip {
                false
            } else if let Ok(network) = host.parse::<ipnet::IpNet>() {
                conn.remote_ip
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| !network.contains(&ip))
            } else {
                true
            }
        })
    {
        return false;
    }
    if let Some(protocol) = rule.protocol.as_deref()
        && protocol != "any"
        && protocol != conn.proto
    {
        return false;
    }
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port {
        ports.push(snm_core::PortRange::single(port));
    }
    if !ports.is_empty()
        && !ports
            .iter()
            .any(|range| conn.remote_port >= range.start && conn.remote_port <= range.end)
    {
        return false;
    }
    rule.program.is_none() && rule.program_sha256.is_none() && rule.user.is_none()
}

pub(crate) fn selected_detail_connection(
    app: &AppWindow,
    state: &Rc<RefCell<AppState>>,
) -> Option<Connection> {
    if app.get_details_context_kind().as_str() != "connection" {
        return None;
    }
    let state = state.borrow();
    let key = state.selected_conn_key.as_ref()?;
    state.rows.get(key).cloned().or_else(|| {
        state
            .scorecard_items
            .iter()
            .map(|item| &item.conn)
            .find(|conn| &conn.key == key)
            .cloned()
    })
}

pub(crate) fn adblock_domain_for_connection(conn: &Connection) -> Option<String> {
    let host = conn.remote_host.trim().trim_end_matches('.');
    if host.is_empty() || host == "-" || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let domain = crate::identify::normalize_domain(&registrable_domain(host));
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

pub(crate) fn add_connection_domain_to_adblock(
    conn: &Connection,
    tx: crossbeam_channel::Sender<AdblockUiMessage>,
) -> bool {
    let Some(domain) = adblock_domain_for_connection(conn) else {
        let _ = tx.send(AdblockUiMessage::Notice(
            "This connection does not have a DNS name suitable for domain blocking".into(),
        ));
        return false;
    };
    std::thread::spawn(move || {
        let outcome = (|| -> Result<String, String> {
            let status = adblock_client::status()?;
            let mut lines = status
                .personal_block_content
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>();
            let normalized_lines = lines
                .iter()
                .map(|line| crate::identify::normalize_domain(line))
                .collect::<Vec<_>>();
            if !normalized_lines.iter().any(|line| line == &domain) {
                lines.push(domain.clone());
            }
            adblock_client::set_personal_list(false, lines.join("\n"))?;
            Ok(format!(
                "Added {domain} and its subdomains to the personal adblock blocklist"
            ))
        })();
        let message = match outcome {
            Ok(message) => message,
            Err(e) => format!("Could not block domain: {e}"),
        };
        let _ = tx.send(AdblockUiMessage::Notice(message));
        let _ = tx.send(AdblockUiMessage::Status(
            adblock_client::status().map(Box::new),
        ));
    });
    true
}

pub(crate) fn prepare_firewall_rule_editor_for_connection(app: &AppWindow, conn: &Connection) {
    app.set_current_tab(7);
    app.set_firewall_section(1);
    app.set_firewall_rule_edit_id("".into());
    app.set_firewall_rule_action_index(1);
    app.set_firewall_rule_direction_index(0);
    app.set_firewall_rule_protocol_index(match conn.proto.as_str() {
        "tcp" => 1,
        "udp" => 2,
        _ => 0,
    });
    // Seed the numeric destination because it is the fact directly observed
    // for this connection. The user can deliberately broaden it to a hostname
    // or wildcard domain in the editor; those forms are correlated through
    // the local resolver rather than resolved independently by the firewall.
    app.set_firewall_rule_destination(conn.remote_ip.as_str().into());
    app.set_firewall_rule_ports(if conn.remote_port == 0 {
        "".into()
    } else {
        conn.remote_port.to_string().into()
    });
    let program_editor_enabled = app
        .get_firewall_rule_editor_availability()
        .program_unavailable
        .is_empty();
    app.set_firewall_rule_program(
        if program_editor_enabled {
            conn.exe.as_str()
        } else {
            ""
        }
        .into(),
    );
    app.set_firewall_rule_program_pinned(program_editor_enabled && !conn.exe.is_empty());
    app.set_firewall_rule_interface("".into());
    app.set_firewall_rule_interface_index(0);
    app.set_firewall_rule_group("User rules".into());
    app.set_firewall_rule_note(
        format!(
            "Created from {} connection to {}:{}",
            conn.app, conn.remote_ip, conn.remote_port
        )
        .into(),
    );
    app.set_firewall_rule_priority_high(false);
    app.set_firewall_rule_lifetime_index(0);
    app.set_details_visible(false);
    app.set_status_text(
        "Firewall rule editor prepared; review scope, action and lifetime, then save".into(),
    );
}

pub(crate) fn explain_connection_firewall_decision(
    conn: &Connection,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    let conn = conn.clone();
    std::thread::spawn(move || {
        let message = match firewall_client::status() {
            Ok(status) => {
                let threat_sources = firewall_ui::last_threat_indicator_sources();
                if !status.enabled {
                    format!(
                        "Firewall decision for {}:{}/{}: enforcement is off; no firewall decision was made",
                        conn.remote_ip, conn.remote_port, conn.proto
                    )
                } else if let Some(event) =
                    firewall_ui::exact_blocked_event_for_connection(&status, &conn)
                {
                    format!(
                        "Firewall decision for {}:{}/{}: {}. Evidence: {}",
                        conn.remote_ip,
                        conn.remote_port,
                        conn.proto,
                        firewall_ui::blocked_decision_explanation(&status, event, &threat_sources,),
                        event.decision_source
                    )
                } else if let Some(essential) =
                    firewall_ui::protected_essential_decision(&status, &conn)
                {
                    format!(
                        "Firewall decision for {}:{}/{}: allowed by {}",
                        conn.remote_ip, conn.remote_port, conn.proto, essential
                    )
                } else {
                    format!(
                        "Firewall decision for {}:{}/{}: unknown; no exact recorded enforcement evidence is available for this live socket. The current unmatched-outbound mode is {:?}, but configuration inspection alone cannot prove which rule, list, policy, fallback, or protected essential admitted this flow.",
                        conn.remote_ip, conn.remote_port, conn.proto, status.mode
                    )
                }
            }
            Err(e) => format!("Could not explain firewall decision: {e}"),
        };
        let _ = tx.send(FirewallUiMessage::Notice(message));
    });
}

#[cfg(target_os = "linux")]
pub(crate) fn interpreter_script_argument(args: &[String]) -> Option<String> {
    if args.len() < 2 {
        return None;
    }
    for arg in args.iter().skip(1) {
        if matches!(arg.as_str(), "-m" | "-c" | "-e" | "--eval") {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.clone());
    }
    None
}

pub(crate) fn path_looks_interpreted_script(path: &str) -> bool {
    matches!(
        std::path::Path::new(path)
            .extension()
            .and_then(|ext| ext.to_str()),
        Some("py" | "pyw" | "js" | "mjs" | "cjs" | "rb" | "pl" | "php" | "lua" | "ps1")
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn observed_program_identity(
    pid: u32,
    fallback_exe: &str,
) -> Option<ObservedProgramIdentity> {
    if pid == 0 {
        return None;
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())?;
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    let runtime = std::path::Path::new(&exe)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    let script_candidate = (args.len() >= 2
        && matches!(
            runtime.as_str(),
            "python"
                | "python3"
                | "pypy"
                | "pypy3"
                | "node"
                | "nodejs"
                | "ruby"
                | "perl"
                | "php"
                | "lua"
                | "deno"
                | "bun"
                | "pwsh"
                | "powershell"
        ))
    .then(|| interpreter_script_argument(&args))
    .flatten();
    let script = script_candidate.map(|arg| {
        let path = std::path::PathBuf::from(arg);
        let absolute = if path.is_absolute() {
            path
        } else {
            std::fs::read_link(format!("/proc/{pid}/cwd"))
                .unwrap_or_else(|_| std::path::PathBuf::from("/"))
                .join(path)
        };
        std::fs::canonicalize(&absolute)
            .unwrap_or(absolute)
            .to_string_lossy()
            .into_owned()
    });
    use sha2::{Digest, Sha256};
    let program_sha256 = std::fs::read(format!("/proc/{pid}/exe"))
        .ok()
        .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)));
    let script_sha256 = script.as_deref().and_then(|path| {
        std::fs::read(path)
            .ok()
            .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)))
    });
    // If procfs is gone or does not match the row anymore, fall back to the
    // already normalized executable only when it does not look like a script.
    let looks_script = path_looks_interpreted_script(fallback_exe);
    if looks_script && script.is_none() {
        return None;
    }
    Some(ObservedProgramIdentity {
        program: exe,
        program_sha256,
        script,
        script_sha256,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn observed_program_identity(
    _pid: u32,
    _fallback_exe: &str,
) -> Option<ObservedProgramIdentity> {
    None
}

pub(crate) fn firewall_rule_from_connection_creation(
    conn: &Connection,
    spec: FirewallRuleCreationSpec,
    existing_ids: &HashSet<String>,
    now: u64,
) -> Result<snm_core::FirewallRule, String> {
    let FirewallRuleCreationSpec {
        allow,
        destination,
        any_port,
        lifetime,
        origin,
    } = spec;
    if destination.is_none() && conn.remote_ip.is_empty() {
        return Err("the connection has no usable observed destination".into());
    }
    let mut id = format!("conn-{now:x}");
    while existing_ids.contains(&id) {
        id.push('x');
    }
    let action = if allow {
        snm_core::RuleAction::Allow
    } else {
        snm_core::RuleAction::Block
    };
    let observed_identity = observed_program_identity(conn.pid, &conn.exe);
    let program = observed_identity
        .as_ref()
        .map(|identity| identity.program.clone())
        .or_else(|| {
            (!conn.exe.is_empty() && !path_looks_interpreted_script(&conn.exe)).then(|| {
                std::fs::canonicalize(&conn.exe)
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_else(|| conn.exe.clone())
            })
        });
    let program_sha256 = observed_identity
        .as_ref()
        .and_then(|identity| identity.program_sha256.clone())
        .or_else(|| {
            program.as_deref().and_then(|path| {
                use sha2::{Digest, Sha256};
                std::fs::read(path)
                    .ok()
                    .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)))
            })
        });
    let program_script = observed_identity
        .as_ref()
        .and_then(|identity| identity.script.clone());
    let program_script_sha256 = observed_identity
        .as_ref()
        .and_then(|identity| identity.script_sha256.clone());
    Ok(snm_core::FirewallRule {
        id,
        enabled: true,
        action,
        direction: snm_core::RuleDirection::Outbound,
        program: program.clone(),
        program_sha256,
        program_script,
        program_script_sha256,
        remote_host: destination,
        remote_port: None,
        remote_ports: (!any_port && conn.remote_port != 0)
            .then_some(snm_core::PortRange::single(conn.remote_port))
            .into_iter()
            .collect(),
        protocol: matches!(conn.proto.to_ascii_lowercase().as_str(), "tcp" | "udp")
            .then(|| conn.proto.to_ascii_lowercase()),
        user: None,
        interface: None,
        lifetime,
        priority: snm_core::RulePriority::Normal,
        group: "User rules".into(),
        note: format!(
            "Created from {origin} for {} to {}:{}{}",
            conn.app,
            conn.remote_ip,
            conn.remote_port,
            if program.is_some() {
                "; scoped to the observed executable"
            } else {
                "; application identity unavailable, so destination-scoped"
            }
        ),
        created_unix_ms: now,
        hit_count: 0,
        lifetime_hit_baseline: 0,
        last_hit_unix_ms: 0,
    })
}

pub(crate) fn spawn_firewall_rule_creation(
    conn: &Connection,
    allow: bool,
    destination: Option<String>,
    any_port: bool,
    lifetime: snm_core::RuleLifetime,
    origin: &str,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    let conn = conn.clone();
    let origin = origin.to_string();
    std::thread::spawn(move || {
        let outcome = (|| -> Result<String, String> {
            let mut status = firewall_client::status()?;
            let now = epoch_millis();
            let existing_ids = status
                .rules
                .iter()
                .map(|rule| rule.id.clone())
                .collect::<HashSet<_>>();
            let rule = firewall_rule_from_connection_creation(
                &conn,
                FirewallRuleCreationSpec {
                    allow,
                    destination: destination.clone(),
                    any_port,
                    lifetime,
                    origin: origin.clone(),
                },
                &existing_ids,
                now,
            )?;
            status.rules.push(rule);
            let status = firewall_client::replace_rules(status.rules)?;
            let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
            Ok(format!(
                "Firewall {} rule created for {}",
                if allow { "allow" } else { "block" },
                destination
                    .as_deref()
                    .map(str::to_string)
                    .unwrap_or_else(|| "any destination".to_string())
            ))
        })();
        let message = match outcome {
            Ok(message) => message,
            Err(e) => format!("Could not create firewall rule from connection: {e}"),
        };
        let _ = tx.send(FirewallUiMessage::Notice(message));
    });
}

pub(crate) fn create_firewall_rule_from_connection(
    conn: &Connection,
    allow: bool,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    spawn_firewall_rule_creation(
        conn,
        allow,
        Some(conn.remote_ip.clone()),
        false,
        snm_core::RuleLifetime::Permanent,
        "Connections",
        tx,
    );
}

pub(crate) fn truncate_user_text(text: &str, max_chars: usize) -> String {
    let flattened = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flattened.chars().count() <= max_chars {
        return flattened;
    }
    let mut output = flattened
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect::<String>();
    output.push('…');
    output
}

pub(crate) fn firewall_rule_user_annotation(
    state: &AppState,
    rule: &snm_core::FirewallRule,
) -> String {
    let mut parts = Vec::new();
    if let Some(program) = rule
        .program
        .as_deref()
        .filter(|program| !program.is_empty())
    {
        let process_name = std::path::Path::new(program)
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or(program);
        if let Some(found) = lookup_process_catalog_match(state, 0, process_name, program) {
            parts.push(format!(
                "application {}",
                catalog_match_display_name(&found, process_name)
            ));
        }
        let identity = cached_catalog_identity(state, 0, process_name, program);
        let note = state.userdb.note(&identity.strongest_key());
        if !note.trim().is_empty() {
            parts.push(format!(
                "application note: {}",
                truncate_user_text(&note, 80)
            ));
        }
    }
    if let Some(host) = rule.remote_host.as_deref().map(str::trim)
        && !host.is_empty()
        && !host.eq_ignore_ascii_case("any")
        && host.parse::<std::net::IpAddr>().is_err()
        && !host.contains('/')
    {
        let domain = crate::identify::normalize_domain(host);
        let key = format!("domain:{domain}");
        let overrides = state.userdb.overrides(&key);
        let entry = state.userdb.lookup_identifier("domain", &domain);
        let label = overrides
            .get("display_name")
            .cloned()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                entry.as_ref().and_then(|entry| {
                    let value = if entry.display_name.is_empty() {
                        entry.name.clone()
                    } else {
                        entry.display_name.clone()
                    };
                    (!value.trim().is_empty()).then_some(value)
                })
            });
        if let Some(label) = label {
            parts.push(format!("destination {label}"));
        }
        let description = overrides
            .get("description")
            .or_else(|| overrides.get("summary"))
            .cloned()
            .or_else(|| {
                entry.as_ref().map(|entry| {
                    if entry.description.is_empty() {
                        entry.summary.clone()
                    } else {
                        entry.description.clone()
                    }
                })
            })
            .filter(|value| !value.trim().is_empty());
        if let Some(description) = description {
            parts.push(format!(
                "destination note: {}",
                truncate_user_text(&description, 90)
            ));
        }
        let note = state.userdb.note(&key);
        if !note.trim().is_empty() {
            parts.push(format!("your note: {}", truncate_user_text(&note, 80)));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("user catalog: {}", parts.join(" · "))
    }
}

pub(crate) fn catalog_match_display_name(found: &CatalogMatch, fallback: &str) -> String {
    let display = if found.display_name.is_empty() {
        found.name.as_str()
    } else {
        found.display_name.as_str()
    };
    if display.trim().is_empty() {
        fallback.to_string()
    } else {
        display.to_string()
    }
}

pub(crate) fn catalog_process_display_label(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> String {
    lookup_process_catalog_match(state, pid, app_name, exe)
        .as_ref()
        .map(|found| catalog_match_display_name(found, app_name))
        .unwrap_or_else(|| app_name.to_string())
}

/// Notification text shows the catalog display name with the technical
/// process name kept alongside for disambiguation (CAT-11).
pub(crate) fn catalog_process_notification_label(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> String {
    let display = catalog_process_display_label(state, pid, app_name, exe);
    if display == app_name {
        display
    } else {
        format!("{display} ({app_name})")
    }
}

/// CAT-10: the adblock query-log "Asked by" cell shows the catalog display
/// name and category for the asking application when a local catalog match
/// exists, keeping the technical process name for disambiguation. Name-only
/// matches are marked so a low-confidence label never reads as verified.
pub(crate) fn adblock_query_client_label(
    state: &AppState,
    query: &snm_core::AdblockQueryLogEntry,
) -> String {
    let Some(name) = query.client_process_name.as_deref() else {
        return "—".into();
    };
    let found = lookup_process_catalog_match(
        state,
        query.client_pid.unwrap_or_default(),
        name,
        query.client_exe.as_deref().unwrap_or_default(),
    );
    adblock_client_label_text(found.as_ref(), name)
}

/// Pure formatting for `adblock_query_client_label` so the label can be
/// tested without a catalog or user database.
pub(crate) fn adblock_client_label_text(
    found: Option<&CatalogMatch>,
    process_name: &str,
) -> String {
    let Some(found) = found else {
        return process_name.to_string();
    };
    let display = catalog_match_display_name(found, process_name);
    let mut label = if display == process_name {
        display
    } else {
        format!("{display} ({process_name})")
    };
    if !found.category.is_empty() {
        label.push_str(" · ");
        label.push_str(&found.category);
    }
    if found.confidence == "probable" {
        label.push_str(" · name only");
    }
    label
}

pub(crate) fn catalog_app_display_label(state: &AppState, app_name: &str) -> String {
    let Some(conn) = state.rows.values().find(|conn| conn.app == app_name) else {
        return app_name.to_string();
    };
    catalog_process_display_label(state, conn.pid, &conn.app, &conn.exe)
}

pub(crate) fn catalog_prompt_confidence(label: &str, found: &CatalogMatch) -> String {
    if label == "Application" {
        if found.confidence == "probable" {
            "confidence: name only; another program can imitate this name".into()
        } else if found.confidence == "protected_path" {
            "confidence: matches the protected system file path; no signature check".into()
        } else {
            "confidence: exact service or catalog identifier; no signature check".into()
        }
    } else if label == "Destination" {
        "confidence: offline domain match; not a safety verdict".into()
    } else {
        "confidence: port/protocol match".into()
    }
}

pub(crate) fn catalog_prompt_line(label: &str, found: Option<CatalogMatch>) -> String {
    let Some(found) = found else {
        return format!("{label}: no offline catalog match");
    };
    let summary = if found.summary.is_empty() {
        found.description.clone()
    } else {
        found.summary.clone()
    };
    let publisher = if found.publisher.is_empty() {
        "publisher unknown".to_string()
    } else {
        found.publisher.clone()
    };
    let recommendation = if found.recommendation.is_empty() {
        "no recommendation".to_string()
    } else {
        found.recommendation.clone()
    };
    let confidence = catalog_prompt_confidence(label, &found);
    let display = if found.display_name.is_empty() {
        found.name.clone()
    } else {
        found.display_name.clone()
    };
    let overridden = if found.user_overridden {
        " · name/details edited by you"
    } else {
        ""
    };
    if label == "Destination" {
        let shared_infrastructure = found.category.to_lowercase();
        let infrastructure =
            if shared_infrastructure.contains("cloud") || shared_infrastructure.contains("cdn") {
                " · shared cloud/CDN infrastructure can host unrelated content"
            } else {
                ""
            };
        format!(
            "{label}: associated with {} — {} · {} · {} · {}{}{}",
            display, summary, publisher, recommendation, confidence, infrastructure, overridden
        )
    } else {
        format!(
            "{label}: {} — {} · {} · {} · {}{}",
            display, summary, publisher, recommendation, confidence, overridden
        )
    }
}

pub(crate) fn append_catalog_prompt_note(base: String, note: &str) -> String {
    let note = note.split_whitespace().collect::<Vec<_>>().join(" ");
    if note.is_empty() {
        base
    } else {
        format!("{base} · your note: {note}")
    }
}

pub(crate) fn catalog_prompt_line_with_note(
    label: &str,
    found: Option<CatalogMatch>,
    note: &str,
) -> String {
    append_catalog_prompt_note(catalog_prompt_line(label, found), note)
}

pub(crate) fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
