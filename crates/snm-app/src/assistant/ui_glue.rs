use super::app_health::{AppHealthEvalContext, evaluate_app_health};
use super::baseline_purpose::{BaselinePurposeEvalContext, evaluate_baseline_purpose};
use super::catalog::{CatalogEvalContext, evaluate_catalog};
use super::evidence::{evidence_lines_for_card, present_evidence};
use super::facts::{
    FactCollectorInput, FactSnapshot, FactSource, FactValue, UnixMillis, collect_facts,
    sanitize_fact_text,
};
use super::findings::{Finding, Severity};
use super::glossary::{markdown_escape_plain, merge_glossary_term_ids};
use super::playbooks::{
    PlaybookPlatform, PlaybookSet, RenderedPlaybookCard, embedded_playbooks, render_playbook_card,
};
use super::review::{
    MAX_PRESENTED_FINDINGS, finding_states_for_persistence, ordered_findings, presented_cases,
    review_cases,
};
use super::rules_policy::{RulesPolicyContext, evaluate_rules_policy};
use super::store;
use super::threats_dns_network_tls::{
    ThreatsDnsNetworkTlsContext, evaluate_threats_dns_network_tls,
};
use crate::db::Db;
use crate::network::NetworkInventory;
use crate::scorecard::ScoredItem;
use crossbeam_channel::{Receiver, Sender, bounded};
use serde::Serialize;
use sha2::{Digest, Sha256};
use snm_core::{AdblockStatus, DaemonStatus, FirewallDaemonStatus, TlsInspectionStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const REVIEW_THROTTLE: Duration = Duration::from_secs(60);
pub const INITIAL_PRESENTED_CASES: usize = 10;
pub const SHOW_MORE_STEP: usize = 20;
pub const MAX_PRESENTED_ADJUSTMENTS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssistantReviewTrigger {
    Startup,
    FirewallState,
    AdblockState,
    ScorecardState,
    Manual,
}

impl AssistantReviewTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "app start",
            Self::FirewallState => "firewall state change",
            Self::AdblockState => "adblock state change",
            Self::ScorecardState => "scorecard state change",
            Self::Manual => "manual re-run",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AssistantAppHealthRequest {
    /// Terminal capture availability and counter evidence copied from the
    /// already-running capture worker state.
    pub capture: super::facts::CaptureHealthEvidence,
    /// GeoIP database path selected by the offline resolver, with the first
    /// existing candidate as explicit not-missing evidence when a corrupt file
    /// prevented loading. Metadata is read later on the review worker, never
    /// through a new polling path.
    pub geoip_database_path: Option<PathBuf>,
    /// Active LAN scan evidence used only to suppress the weekly integrity
    /// cadence while scan work is in progress.
    pub scan_in_progress: bool,
    /// Scorecard work is not a scan, but treating it as busy keeps quick_check
    /// out of the only owner-visible busy scoring window.
    pub scorecard_in_progress: bool,
}

#[derive(Clone, Debug)]
pub struct AssistantReviewRequest {
    pub trigger: AssistantReviewTrigger,
    pub firewall_status: Option<FirewallDaemonStatus>,
    pub adblock_status: Option<AdblockStatus>,
    pub daemon_status: Option<DaemonStatus>,
    pub tls_status: Option<TlsInspectionStatus>,
    pub scorecard_items: Option<Vec<ScoredItem>>,
    pub network_inventory: Option<NetworkInventory>,
    /// Runtime port-reuse observations detected by the collector ingestor.
    /// They cannot be persisted in Store B without changing the owner-specified
    /// table shape, so reviews receive the bounded snapshot with the other
    /// already-collected state.
    pub network_history_port_reuse_observations: super::network_history::NetworkHistoryPortReuseMap,
    /// Runtime active-connection observations held by the existing Store B
    /// ingestor. Their timestamps are first-monitor-observation evidence only
    /// and are never used as exact socket creation times.
    pub network_history_active_connections:
        Vec<super::network_history::NetworkHistoryActiveConnection>,
    /// Runtime device IP/port transitions captured before Store B current-state
    /// overwrite. They are process-local, bounded, and not persisted schema.
    pub network_history_device_transitions:
        super::network_history::NetworkHistoryDeviceTransitionMap,
    /// Bounded deterministic copy of current socket-table rows. Exact socket
    /// start time is absent because the existing collector does not expose it.
    pub live_connections: Option<super::facts::LiveConnectionReviewBatch>,
    /// Bounded in-memory rolling connection-window snapshot captured on the
    /// existing collector tick. No daemon IPC or database table is involved.
    pub rolling_windows: Option<super::rolling_windows::RollingWindowsSnapshot>,
    /// Relevant offline catalog port rows copied from the already loaded
    /// UI-owned catalog. `None` means catalog evidence is unavailable; an
    /// empty batch means the catalog is available but no row exists.
    pub catalog_port_metadata: Option<super::facts::CatalogPortMetadataBatch>,
    /// Bounded offline catalog DNS/process metadata and the shared catalog
    /// domain-suffix comparison index. None means catalog evidence is unavailable.
    pub catalog_dns_metadata: Option<super::facts::CatalogDnsMetadataBatch>,
    /// App-owned capture/database/data accounting evidence and busy-state
    /// inputs for the existing worker's bounded weekly integrity cadence.
    /// `None` means the caller could not establish this source; H-cards remain
    /// unavailable and the integrity cadence does not guess idleness.
    pub app_health: Option<AssistantAppHealthRequest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantAdjustView {
    pub label: String,
    pub target: String,
    pub instruction: String,
    /// Escaped glossary-decorated markdown companion of `instruction` with
    /// identical visible text; empty when no styled form was rendered.
    pub instruction_styled: String,
    /// Deterministic fact-derived values selected by the playbook's declared
    /// `prefill_keys`. These are editor inputs only; they are never applied by
    /// the review panel.
    pub prefill: BTreeMap<String, String>,
    pub actions: Vec<String>,
    /// Unknown playbook targets are displayed disabled with this reason rather
    /// than silently invoking stringly typed UI behavior.
    pub unavailable_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantFindingView {
    pub stable_key: String,
    pub finding_keys: Vec<String>,
    /// Canonical app identity used by the click-only Mute-for-this-app path.
    /// None means only exact item dismissal is available for this case.
    pub app_mute_key: Option<String>,
    /// Every exact normalized app-key candidate evidenced anywhere in this
    /// merged case. Keeping the complete deterministic candidate set lets the
    /// click path hide exactly the same currently visible cases that the next
    /// persisted-review filter would hide, rather than only cases sharing the
    /// primary key.
    pub app_mute_keys: BTreeSet<String>,
    pub feedback_vote: Option<store::FeedbackVote>,
    pub feedback_mixed: bool,
    pub severity_rank: i32,
    pub severity_label: String,
    pub confidence_label: String,
    pub title: String,
    pub context: String,
    pub plain_words: String,
    pub what_saw: String,
    pub why: String,
    pub if_allowed_label: String,
    pub if_allowed: String,
    pub if_blocked_label: String,
    pub if_blocked: String,
    pub if_ignored_label: String,
    pub if_ignored: String,
    pub steps_text: String,
    /// Escaped glossary-decorated markdown companions of the approved card
    /// prose fields above. Each renders exactly the same visible text as its
    /// plain counterpart; substituted fact values are escaped rather than
    /// scanned, so they can never inject markup or fake glossary decoration.
    pub plain_words_styled: String,
    pub why_styled: String,
    pub if_allowed_styled: String,
    pub if_blocked_styled: String,
    pub if_ignored_styled: String,
    pub steps_text_styled: String,
    /// Ordered unique glossary term ids linked anywhere in this merged case.
    pub glossary_term_ids: Vec<String>,
    pub adjusts: Vec<AssistantAdjustView>,
    pub suggestions: Vec<super::suggest::AssistantSuggestionView>,
    pub check_details_first: bool,
}

#[derive(Clone, Debug)]
pub struct AssistantReviewResult {
    pub trigger: AssistantReviewTrigger,
    pub started_unix_ms: i64,
    pub finished_unix_ms: i64,
    pub findings: Vec<AssistantFindingView>,
    pub item_findings: BTreeMap<String, super::review::ItemFindingsSummary>,
    pub device_findings: BTreeMap<String, super::review::ItemFindingsSummary>,
    pub active_findings: usize,
    pub total_findings: usize,
    pub dismissed_findings: usize,
    pub retained_findings: usize,
    pub total_cases: usize,
    pub unavailable_sources: Vec<String>,
    pub errors: Vec<String>,
}

impl AssistantReviewResult {
    pub fn badge_text(&self) -> String {
        assistant_badge_text(self.total_findings)
    }
}

pub fn assistant_badge_text(total_findings: usize) -> String {
    if total_findings == 0 {
        String::new()
    } else if total_findings > super::review::MAX_RETAINED_FINDINGS {
        format!("{}+", super::review::MAX_RETAINED_FINDINGS)
    } else {
        total_findings.to_string()
    }
}

pub fn initial_presentation_count(total_cases: usize) -> usize {
    total_cases
        .min(MAX_PRESENTED_FINDINGS)
        .min(INITIAL_PRESENTED_CASES)
}

pub fn presentation_count_after_show_more(current: usize, total_cases: usize) -> usize {
    let maximum = total_cases.min(MAX_PRESENTED_FINDINGS);
    if current == 0 {
        initial_presentation_count(total_cases)
    } else {
        current.saturating_add(SHOW_MORE_STEP).min(maximum)
    }
}

#[derive(Debug, Default)]
pub struct AssistantReviewThrottle {
    last_started: Option<Instant>,
    in_flight: bool,
    pending_trigger: Option<AssistantReviewTrigger>,
}

impl AssistantReviewThrottle {
    pub fn request(&mut self, now: Instant, trigger: AssistantReviewTrigger) -> bool {
        if !self.in_flight
            && self
                .last_started
                .is_none_or(|started| now.duration_since(started) >= REVIEW_THROTTLE)
        {
            self.in_flight = true;
            self.last_started = Some(now);
            self.pending_trigger = None;
            return true;
        }
        self.pending_trigger = Some(
            self.pending_trigger
                .map_or(trigger, |pending| pending.max(trigger)),
        );
        false
    }

    pub fn complete(&mut self) {
        self.in_flight = false;
    }

    pub fn cancel_in_flight(&mut self, trigger: AssistantReviewTrigger) {
        self.in_flight = false;
        self.pending_trigger = Some(
            self.pending_trigger
                .map_or(trigger, |pending| pending.max(trigger)),
        );
    }

    pub fn clear_pending(&mut self) {
        self.pending_trigger = None;
    }

    pub fn pending_trigger_if_due(&mut self, now: Instant) -> Option<AssistantReviewTrigger> {
        if self.in_flight
            || self
                .last_started
                .is_some_and(|started| now.duration_since(started) < REVIEW_THROTTLE)
        {
            return None;
        }
        let trigger = self.pending_trigger?;
        self.pending_trigger = None;
        self.in_flight = true;
        self.last_started = Some(now);
        Some(trigger)
    }

    pub fn in_flight(&self) -> bool {
        self.in_flight
    }
}

fn now_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DismissalFilterResult {
    visible_findings: Vec<Finding>,
    suppressed_findings: usize,
    consumed_once_keys: Vec<super::findings::StableKey>,
}

fn filter_findings_with_dismissals(
    findings: Vec<Finding>,
    dismissals: &[store::AssistantDismissal],
    muted_app_keys: &BTreeSet<String>,
    now_seconds: i64,
) -> DismissalFilterResult {
    let present_keys = findings
        .iter()
        .map(Finding::stable_key)
        .collect::<BTreeSet<_>>();
    let consumed_once_keys = dismissals
        .iter()
        .filter(|dismissal| {
            dismissal.scope == store::DismissalScope::Once
                && !present_keys.contains(&dismissal.finding_key)
        })
        .map(|dismissal| dismissal.finding_key.clone())
        .collect::<Vec<_>>();
    let suppressed_keys = dismissals
        .iter()
        .filter(|dismissal| {
            present_keys.contains(&dismissal.finding_key)
                && match dismissal.scope {
                    store::DismissalScope::Once => true,
                    store::DismissalScope::ThirtyDays => {
                        dismissal.until.is_some_and(|until| now_seconds < until)
                    }
                    store::DismissalScope::AlwaysForItem => true,
                }
        })
        .map(|dismissal| dismissal.finding_key.clone())
        .collect::<BTreeSet<_>>();
    let mut suppressed_findings = 0;
    let visible_findings = findings
        .into_iter()
        .filter(|finding| {
            let suppressed = suppressed_keys.contains(&finding.stable_key())
                || super::mute::finding_matches_muted_app(finding, muted_app_keys);
            suppressed_findings += usize::from(suppressed);
            !suppressed
        })
        .collect();
    DismissalFilterResult {
        visible_findings,
        suppressed_findings,
        consumed_once_keys,
    }
}

pub fn start_review_worker(
    db: Arc<Db>,
) -> (
    Sender<AssistantReviewRequest>,
    Receiver<AssistantReviewResult>,
) {
    let (request_tx, request_rx) = bounded::<AssistantReviewRequest>(1);
    let (result_tx, result_rx) = bounded::<AssistantReviewResult>(2);
    std::thread::Builder::new()
        .name("snm-assistant".into())
        .spawn(move || {
            while let Ok(first_request) = request_rx.recv() {
                let mut request = first_request;
                while let Ok(newer) = request_rx.try_recv() {
                    request = newer;
                }
                let result = run_review(&db, &request);
                if result_tx.send(result).is_err() {
                    break;
                }
            }
        })
        .expect("cannot start Assistant review worker thread");
    (request_tx, result_rx)
}

pub fn run_review(db: &Db, request: &AssistantReviewRequest) -> AssistantReviewResult {
    run_review_with_uptime(db, request, None)
}

fn run_review_with_uptime(
    db: &Db,
    request: &AssistantReviewRequest,
    app_uptime_override_ms: Option<u64>,
) -> AssistantReviewResult {
    run_review_with_uptime_and_platform(
        db,
        request,
        app_uptime_override_ms,
        PlaybookPlatform::current(),
    )
}

fn run_review_with_uptime_and_platform(
    db: &Db,
    request: &AssistantReviewRequest,
    app_uptime_override_ms: Option<u64>,
    platform: PlaybookPlatform,
) -> AssistantReviewResult {
    let started_unix_ms = now_unix_millis();
    let collected_at = UnixMillis(started_unix_ms);
    let mut errors = Vec::new();
    let learning_enabled = super::settings::learn_normal_enabled(db);
    let scorecard_items = request.scorecard_items.as_deref().unwrap_or(&[]);
    let baseline_app_keys = scorecard_items
        .iter()
        .map(|item| item.app_key.clone())
        .filter(|key| !key.is_empty())
        .collect::<BTreeSet<_>>();
    let baseline_apps = if learning_enabled && !baseline_app_keys.is_empty() {
        match super::baseline::baseline_apps_for_keys(db, &baseline_app_keys) {
            Ok(rows) => Some(rows),
            Err(error) => {
                errors.push(format!(
                    "could not load assistant baseline applications: {error}"
                ));
                None
            }
        }
    } else {
        Some(std::collections::HashMap::new())
    };
    let interactive_baseline_app_keys = scorecard_items
        .iter()
        .filter(|item| {
            item.catalog_background_class
                .eq_ignore_ascii_case("interactive")
        })
        .map(|item| item.app_key.clone())
        .filter(|key| !key.is_empty())
        .collect::<BTreeSet<_>>();
    let baseline_hours = if learning_enabled && !interactive_baseline_app_keys.is_empty() {
        match super::baseline::baseline_hours_for_apps(
            db,
            &interactive_baseline_app_keys,
            started_unix_ms / 1000,
        ) {
            Ok(rows) => Some(rows),
            Err(error) => {
                errors.push(format!(
                    "could not load assistant baseline hourly rows: {error}"
                ));
                None
            }
        }
    } else {
        Some(std::collections::HashMap::new())
    };
    if let Err(error) = super::status_history::flush_status_history(db, started_unix_ms) {
        errors.push(format!("could not flush assistant status history: {error}"));
    }
    let mut status_history = match super::status_history::status_history_snapshot(db) {
        Ok(snapshot) => Some(snapshot),
        Err(error) => {
            errors.push(format!("could not load assistant status history: {error}"));
            None
        }
    };
    if let (Some(history), Some(app_health_request)) =
        (status_history.as_ref(), request.app_health.as_ref())
    {
        let app_idle =
            !app_health_request.scan_in_progress && !app_health_request.scorecard_in_progress;
        match super::app_health::perform_due_integrity_check(
            db,
            matches!(request.trigger, AssistantReviewTrigger::Startup),
            app_idle,
            history,
            started_unix_ms,
        ) {
            Ok(true) => match super::status_history::status_history_snapshot(db) {
                Ok(snapshot) => status_history = Some(snapshot),
                Err(error) => {
                    errors.push(format!(
                        "could not reload assistant status history after integrity check: {error}"
                    ));
                }
            },
            Ok(false) => {}
            Err(error) => errors.push(format!(
                "could not record assistant database integrity check: {error}"
            )),
        }
    }
    let network_history =
        match super::network_history::network_history_snapshot_for_apps(db, &baseline_app_keys) {
            Ok(mut snapshot) => {
                snapshot.port_reuse_observations =
                    request.network_history_port_reuse_observations.clone();
                snapshot.active_connections = request.network_history_active_connections.clone();
                snapshot.device_transitions = request.network_history_device_transitions.clone();
                Some(snapshot)
            }
            Err(error) => {
                errors.push(format!("could not load assistant network history: {error}"));
                None
            }
        };
    let dns_cache_ips = match db.with_connection(|conn| -> rusqlite::Result<BTreeSet<String>> {
        let mut statement = conn.prepare("SELECT ip FROM dns_cache ORDER BY ip LIMIT ?1")?;
        let rows = statement.query_map(
            rusqlite::params![super::facts::MAX_COLLECTED_DNS_CACHE_IPS as i64 + 1],
            |row| row.get::<_, String>(0),
        )?;
        let mut ips = BTreeSet::new();
        for row in rows {
            ips.insert(row?);
        }
        Ok(ips)
    }) {
        Ok(ips) => Some(ips),
        Err(error) => {
            errors.push(format!("could not load local DNS cache keys: {error}"));
            None
        }
    };
    let daily_counters = match super::daily_counters::daily_counter_snapshot(db, started_unix_ms) {
        Ok(snapshot) => Some(snapshot),
        Err(error) => {
            errors.push(format!("could not load assistant daily counters: {error}"));
            None
        }
    };
    let scorecard_item_keys = scorecard_items
        .iter()
        .map(|item| item.item_key.clone())
        .filter(|key| !key.is_empty())
        .collect::<BTreeSet<_>>();
    let scorecard_mark_keys = scorecard_items
        .iter()
        .flat_map(|item| [item.app_key.clone(), item.host_key.clone()])
        .filter(|key| !key.is_empty())
        .collect::<BTreeSet<_>>();
    let scorecard_feedback = match crate::scorecard::try_load_feedback_decisions_for_items(
        db,
        scorecard_item_keys.iter().map(String::as_str),
    ) {
        Ok(rows) => Some(rows),
        Err(error) => {
            errors.push(format!(
                "could not load scorecard feedback timestamps: {error}"
            ));
            None
        }
    };
    let scorecard_marks = match crate::scorecard::try_load_marks_for_keys(
        db,
        scorecard_mark_keys.iter().map(String::as_str),
    ) {
        Ok(rows) => Some(rows),
        Err(error) => {
            errors.push(format!("could not load scorecard scoped marks: {error}"));
            None
        }
    };
    let program_path_report = request
        .firewall_status
        .as_ref()
        .map(|status| super::program_files::check_rule_program_paths(&status.rules));
    let app_health_input = request.app_health.as_ref().map(|app_health_request| {
        let assistant_used_bytes = match store::assistant_logical_size_bytes(db) {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                errors.push(format!(
                    "could not calculate assistant logical data size: {error}"
                ));
                None
            }
        };
        super::facts::AppHealthReviewInput {
            capture: app_health_request.capture,
            geoip_database_file: super::app_health::file_timestamp_evidence(
                app_health_request.geoip_database_path.as_deref(),
            ),
            catalog_build: Some(crate::catalog::primary_catalog_build_date_evidence()),
            assistant_used_bytes,
            assistant_limit_bytes: Some(store::ASSISTANT_DATA_SIZE_LIMIT_BYTES),
            data_dir_free_bytes: super::app_health::data_folder_free_bytes(),
        }
    });
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: request.firewall_status.as_ref(),
            adblock_status: request.adblock_status.as_ref(),
            daemon_status: request.daemon_status.as_ref(),
            tls_status: request.tls_status.as_ref(),
            scorecard_items: request.scorecard_items.as_deref(),
            baseline_apps: baseline_apps.as_ref(),
            network_inventory: request.network_inventory.as_ref(),
            status_history: status_history.as_ref(),
            network_history: network_history.as_ref(),
            daily_counters: daily_counters.as_ref(),
            rolling_windows: request.rolling_windows.as_ref(),
            catalog_port_metadata: request.catalog_port_metadata.as_ref(),
            catalog_dns_metadata: request.catalog_dns_metadata.as_ref(),
            scorecard_feedback: scorecard_feedback.as_ref(),
            scorecard_marks: scorecard_marks.as_deref(),
            live_connections: request.live_connections.as_ref(),
            dns_cache_ips: dns_cache_ips.as_ref(),
            app_uptime_ms: Some(
                app_uptime_override_ms.unwrap_or_else(super::status_history::process_uptime_ms),
            ),
            app_health: app_health_input.as_ref(),
        },
        collected_at,
    );
    let mut facts = snapshot.facts;
    let mut unavailable_sources = snapshot.unavailable_sources;
    if let (Some(status), Some(report)) = (
        request.firewall_status.as_ref(),
        program_path_report.as_ref(),
    ) {
        super::program_files::append_program_file_facts(
            &mut facts,
            &status.rules,
            report,
            collected_at,
        );
    } else {
        unavailable_sources.push(FactSource::ProgramFileMetadata);
    }
    let snapshot = FactSnapshot::new(collected_at, facts, unavailable_sources);
    let prior_first_seen = match store::finding_first_seen_map(db) {
        Ok(map) => map,
        Err(error) => {
            errors.push(format!("could not load prior finding state: {error}"));
            BTreeMap::new()
        }
    };
    let dismissals = match store::dismissals(db) {
        Ok(dismissals) => dismissals,
        Err(error) => {
            errors.push(format!("could not load assistant dismissals: {error}"));
            Vec::new()
        }
    };
    let sensitivity = super::settings::sensitivity(db);
    let rules = evaluate_rules_policy(
        &snapshot,
        RulesPolicyContext {
            prior_first_seen: Some(&prior_first_seen),
            dismissals: Some(&dismissals),
            sensitivity,
        },
    );
    let threats = evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            prior_first_seen: Some(&prior_first_seen),
            sensitivity,
        },
    );
    let catalog = evaluate_catalog(
        &snapshot,
        CatalogEvalContext {
            prior_first_seen: Some(&prior_first_seen),
        },
    );
    let baseline_purpose = evaluate_baseline_purpose(
        &snapshot,
        BaselinePurposeEvalContext {
            prior_first_seen: Some(&prior_first_seen),
            learning_enabled,
            baseline_hours: baseline_hours.as_ref(),
        },
    );
    let app_health = evaluate_app_health(
        &snapshot,
        AppHealthEvalContext {
            prior_first_seen: Some(&prior_first_seen),
            sensitivity,
        },
    );
    let mut findings = rules.findings;
    findings.extend(threats.findings);
    findings.extend(catalog.findings);
    findings.extend(baseline_purpose.findings);
    findings.extend(app_health.findings);
    // Finding-group checkboxes and the Low-sensitivity informational rule
    // filter evaluator emission only. Filtered kinds are not emitted at all:
    // they persist no first-seen state and record no coverage, exactly as if
    // the evaluator had not produced them. Facts, severity ordering,
    // enforcement, and card wording are unchanged.
    findings.retain(|finding| {
        super::settings::emission_allows_kind(
            sensitivity,
            |group| super::settings::finding_group_enabled(db, group),
            finding.kind.as_str(),
        )
    });
    let mut suggestion_contexts = request
        .scorecard_items
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|item| super::suggest::SuggestionItemContext {
            item_key: item.item_key.clone(),
            app_key: item.app_key.clone(),
            exe: item.exe.clone(),
            catalog_category: item.catalog_category.clone(),
            catalog_protected_path: item.catalog_protected_path,
            decision: i64::from(item.decision),
        })
        .collect::<Vec<_>>();
    suggestion_contexts.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    for finding in &mut findings {
        super::suggest::enrich_finding_facts_with_suggestion_context(finding, &suggestion_contexts);
    }
    let active_findings = findings.len();
    let states = finding_states_for_persistence(&findings, collected_at);
    let retained_findings = states.len();
    if let Err(error) = store::replace_finding_states(db, &states) {
        errors.push(format!(
            "could not persist assistant finding state: {error}"
        ));
    }
    let mut coverage_observations = BTreeMap::new();
    for finding in &findings {
        *coverage_observations
            .entry(finding.kind.clone())
            .or_insert(0_u64) += 1;
    }
    if let Err(error) =
        store::record_coverage_observations(db, &coverage_observations, started_unix_ms / 1000)
    {
        errors.push(format!("could not persist assistant coverage: {error}"));
    }
    let current_dismissals = match store::dismissals(db) {
        Ok(current) => current,
        Err(error) => {
            errors.push(format!(
                "could not reload assistant dismissals before filtering: {error}"
            ));
            dismissals.clone()
        }
    };
    let muted_app_keys = match store::app_mutes(db) {
        Ok(current) => current
            .into_iter()
            .map(|mute| super::mute::canonical_app_mute_key(&mute.app_key))
            .filter(|key| !key.is_empty())
            .collect::<BTreeSet<_>>(),
        Err(error) => {
            errors.push(format!(
                "could not load assistant app mutes before filtering: {error}"
            ));
            BTreeSet::new()
        }
    };
    let dismissal_filter = filter_findings_with_dismissals(
        findings,
        &current_dismissals,
        &muted_app_keys,
        started_unix_ms / 1000,
    );
    for key in &dismissal_filter.consumed_once_keys {
        if let Err(error) = store::delete_dismissal(db, key) {
            errors.push(format!(
                "could not consume a once dismissal for {key}: {error}"
            ));
        }
    }
    if let Err(error) = store::maintain_local_data(db, started_unix_ms / 1000) {
        errors.push(format!("could not prune assistant local data: {error}"));
    }
    let total_findings = dismissal_filter.visible_findings.len();
    let dismissed_findings = dismissal_filter.suppressed_findings;
    let ordered = ordered_findings(dismissal_filter.visible_findings);

    let cases = match review_cases(ordered) {
        Ok(cases) => cases,
        Err(error) => {
            errors.push(format!(
                "could not merge assistant findings into cases: {error}"
            ));
            Vec::new()
        }
    };
    let total_cases = cases.len();
    let item_findings = super::review::item_findings_index(&cases);
    let device_findings = super::review::device_findings_index(&cases);
    let feedback_by_key = match store::feedback_entries(db) {
        Ok(entries) => entries
            .into_iter()
            .map(|entry| (entry.finding_key, entry.vote))
            .collect::<BTreeMap<_, _>>(),
        Err(error) => {
            errors.push(format!("could not load assistant feedback: {error}"));
            BTreeMap::new()
        }
    };
    let mut findings_out = Vec::new();
    match embedded_playbooks() {
        Ok(playbooks) => {
            for case in presented_cases(&cases) {
                findings_out.push(render_case_view(
                    case,
                    playbooks,
                    &feedback_by_key,
                    &mut errors,
                    platform,
                ));
            }
        }
        Err(error) => {
            errors.push(format!("embedded assistant playbooks are invalid: {error}"));
            for case in presented_cases(&cases) {
                if let Some(primary) = case.findings.first() {
                    findings_out.push(unrendered_finding_view(primary));
                }
            }
        }
    }
    let unavailable_sources = snapshot
        .unavailable_sources
        .iter()
        .filter_map(|source| user_visible_source_label(*source).map(str::to_string))
        .collect();
    AssistantReviewResult {
        trigger: request.trigger,
        started_unix_ms,
        finished_unix_ms: now_unix_millis(),
        findings: findings_out,
        item_findings,
        device_findings,
        active_findings,
        total_findings,
        dismissed_findings,
        retained_findings,
        total_cases,
        unavailable_sources,
        errors,
    }
}

fn user_visible_source_label(source: FactSource) -> Option<&'static str> {
    match source {
        FactSource::FirewallRules => Some("firewall rules"),
        FactSource::FirewallStatus => Some("firewall status"),
        FactSource::AdblockStatus => Some("adblock status"),
        FactSource::AdblockRecentQueries => Some("adblock query log"),
        FactSource::DnsBypassConfig => Some("DNS bypass configuration"),
        FactSource::ForwardedDeviceRules => Some("forwarded-device rules"),
        FactSource::Scorecard => Some("scorecard"),
        FactSource::ThreatIndicatorHits => Some("threat indicator hits"),
        FactSource::NetworkInventory => Some("network inventory"),
        FactSource::Baseline => Some("local baseline"),
        FactSource::CatalogPurpose => Some("domain-purpose catalog"),
        FactSource::CatalogPortMetadata => Some("catalog port metadata"),
        FactSource::CatalogDnsMetadata => Some("catalog DNS metadata"),
        FactSource::AppHealth => Some("app health status"),
        FactSource::TlsInspectionStatus
        | FactSource::DaemonStatus
        | FactSource::DaemonAudit
        | FactSource::StatusHistory
        | FactSource::NetworkHistory
        | FactSource::DailyCounters
        | FactSource::RollingWindows
        | FactSource::ProgramFileMetadata
        | FactSource::ScorecardFeedback
        | FactSource::LiveConnections
        | FactSource::DnsCache => None,
    }
}

fn unrendered_finding_view(finding: &Finding) -> AssistantFindingView {
    AssistantFindingView {
        stable_key: finding.stable_key().to_string(),
        finding_keys: vec![finding.stable_key().to_string()],
        app_mute_key: super::mute::primary_app_mute_key(finding),
        app_mute_keys: super::mute::finding_app_key_candidates(finding),
        feedback_vote: None,
        feedback_mixed: false,
        severity_rank: severity_rank(finding.severity),
        severity_label: severity_label(finding.severity).to_string(),
        confidence_label: String::new(),
        title: finding.kind.as_str().to_string(),
        context: finding_context(finding),
        plain_words: "The deterministic explanation for this finding could not be rendered. The finding is still shown rather than hidden.".to_string(),
        what_saw: String::new(),
        why: "The playbook text is unavailable, so review the affected item manually before changing it.".to_string(),
        if_allowed_label: "If allowed".to_string(),
        if_allowed: String::new(),
        if_blocked_label: "If blocked".to_string(),
        if_blocked: String::new(),
        if_ignored_label: "If ignored".to_string(),
        if_ignored: String::new(),
        steps_text: "1. Open the related settings or editor and inspect this item.".to_string(),
        plain_words_styled: markdown_escape_plain("The deterministic explanation for this finding could not be rendered. The finding is still shown rather than hidden."),
        why_styled: markdown_escape_plain("The playbook text is unavailable, so review the affected item manually before changing it."),
        if_allowed_styled: String::new(),
        if_blocked_styled: String::new(),
        if_ignored_styled: String::new(),
        steps_text_styled: markdown_escape_plain("1. Open the related settings or editor and inspect this item."),
        glossary_term_ids: Vec::new(),
        adjusts: Vec::new(),
        suggestions: Vec::new(),
        check_details_first: false,
    }
}

fn fact_value_prefill_text(value: &FactValue) -> String {
    match value {
        FactValue::Text(text) => text.clone(),
        FactValue::Integer(number) => number.to_string(),
        FactValue::Boolean(flag) => flag.to_string(),
        FactValue::TimestampUnixMs(timestamp) => timestamp.to_string(),
        FactValue::DurationMs(duration) => duration.to_string(),
        FactValue::TextList(items) => items.join(", "),
        FactValue::IntegerList(items) => items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn deterministic_prefill_values(
    facts: &super::facts::FactMap,
    prefill_keys: &[String],
) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for key in prefill_keys {
        let Ok(fact_key) = super::facts::FactKey::new(key.clone()) else {
            continue;
        };
        let Some(value) = facts.get(&fact_key) else {
            continue;
        };
        let value = fact_value_prefill_text(value);
        if !value.trim().is_empty() {
            values.insert(key.clone(), value);
        }
    }
    values
}

fn render_case_view(
    case: &super::review::FindingCase,
    playbooks: &PlaybookSet,
    feedback_by_key: &BTreeMap<super::findings::StableKey, store::FeedbackVote>,
    errors: &mut Vec<String>,
    platform: PlaybookPlatform,
) -> AssistantFindingView {
    let Some(primary) = case.findings.first() else {
        return AssistantFindingView {
            stable_key: String::new(),
            finding_keys: Vec::new(),
            app_mute_key: None,
            app_mute_keys: BTreeSet::new(),
            feedback_vote: None,
            feedback_mixed: false,
            severity_rank: 0,
            severity_label: "Low".to_string(),
            confidence_label: String::new(),
            title: "Empty finding".to_string(),
            context: String::new(),
            plain_words: String::new(),
            what_saw: String::new(),
            why: String::new(),
            if_allowed_label: "If allowed".to_string(),
            if_allowed: String::new(),
            if_blocked_label: "If blocked".to_string(),
            if_blocked: String::new(),
            if_ignored_label: "If ignored".to_string(),
            if_ignored: String::new(),
            steps_text: String::new(),
            plain_words_styled: String::new(),
            why_styled: String::new(),
            if_allowed_styled: String::new(),
            if_blocked_styled: String::new(),
            if_ignored_styled: String::new(),
            steps_text_styled: String::new(),
            glossary_term_ids: Vec::new(),
            adjusts: Vec::new(),
            suggestions: Vec::new(),
            check_details_first: false,
        };
    };
    let mut rendered_pairs: Vec<(
        &Finding,
        &super::playbooks::PlaybookCard,
        RenderedPlaybookCard,
    )> = Vec::new();
    for finding in &case.findings {
        let Some(card) = playbooks.get(finding.playbook_id.as_str()) else {
            errors.push(format!(
                "finding {} references missing playbook {}",
                finding.stable_key(),
                finding.playbook_id
            ));
            continue;
        };
        match render_playbook_card(card, &finding.facts, platform) {
            Ok(rendered_card) => rendered_pairs.push((finding, card, rendered_card)),
            Err(error) => errors.push(format!(
                "could not render playbook {} for {}: {error}",
                finding.playbook_id,
                finding.stable_key()
            )),
        }
    }
    if rendered_pairs.is_empty() {
        return unrendered_finding_view(primary);
    }
    let rendered = rendered_pairs
        .iter()
        .map(|(_, _, card)| card.clone())
        .collect::<Vec<_>>();
    let first = &rendered[0];
    let mut adjusts = Vec::<AssistantAdjustView>::new();
    let mut suggestion_adjusts = Vec::<super::suggest::SuggestionAdjustInput>::new();
    'adjusts: for (card_index, (finding, playbook_card, card)) in rendered_pairs.iter().enumerate()
    {
        for (adjust_position, adjust) in card.adjust.iter().enumerate() {
            if adjusts.len() >= MAX_PRESENTED_ADJUSTMENTS {
                break 'adjusts;
            }
            let adjust_index = adjusts.len();
            let mut prefill = deterministic_prefill_values(&finding.facts, &adjust.prefill_keys);
            if adjust.target == "assistant_settings" {
                if adjust.prefill_keys.iter().any(|key| key == "finding_group")
                    && !prefill.contains_key("finding_group")
                    && playbook_card.id.starts_with("PB-Y")
                {
                    prefill.insert("finding_group".into(), "DNS".into());
                }
                if adjust
                    .actions
                    .iter()
                    .any(|action| action == "edit_assistant_group")
                    && !prefill.contains_key("group")
                {
                    let group = if playbook_card.id.starts_with("PB-H") {
                        Some("Hygiene")
                    } else if playbook_card.id.starts_with("PB-K")
                        || matches!(playbook_card.id.as_str(), "PB-N26" | "PB-N28")
                    {
                        Some("Network")
                    } else if playbook_card.id.starts_with("PB-Y") {
                        Some("DNS")
                    } else {
                        None
                    };
                    if let Some(group) = group {
                        prefill.insert("group".into(), group.into());
                    }
                }
            }
            suggestion_adjusts.push(super::suggest::SuggestionAdjustInput {
                card_index,
                adjust_index,
                actions: adjust.actions.clone(),
                program_rule_scoped: adjust.target == "firewall_rule_editor"
                    && adjust.prefill_keys.iter().any(|key| key == "app"),
            });
            adjusts.push(AssistantAdjustView {
                label: adjust_label(&adjust.target).to_string(),
                target: adjust.target.clone(),
                instruction: adjust.instruction.clone(),
                instruction_styled: card
                    .styled
                    .adjust_instructions
                    .get(adjust_position)
                    .cloned()
                    .unwrap_or_default(),
                prefill,
                actions: adjust.actions.clone(),
                unavailable_reason: (!super::playbooks::is_known_adjust_target(&adjust.target))
                    .then(|| format!("adjust target {:?} is not registered", adjust.target)),
            });
        }
    }
    let fact_maps = rendered_pairs
        .iter()
        .map(|(finding, _, _)| &finding.facts)
        .collect::<Vec<_>>();
    let suggestions = super::suggest::suggested_next_steps(
        &rendered,
        &suggestion_adjusts,
        primary.subject.kind,
        &fact_maps,
    );
    let mut context = finding_context(primary);
    if case.findings.len() > 1 {
        context = format!("{context} · {} related findings", case.findings.len());
    }
    let evidence = present_evidence(
        rendered_pairs
            .iter()
            .flat_map(|(finding, playbook_card, _)| {
                evidence_lines_for_card(playbook_card, &finding.facts)
            })
            .collect(),
    );
    let finding_keys = case
        .findings
        .iter()
        .map(|finding| finding.stable_key().to_string())
        .collect::<Vec<_>>();
    let votes = case
        .findings
        .iter()
        .filter_map(|finding| feedback_by_key.get(&finding.stable_key()).copied())
        .collect::<Vec<_>>();
    let unanimous_vote = votes.first().copied().filter(|first_vote| {
        votes.len() == case.findings.len() && votes.iter().all(|vote| vote == first_vote)
    });
    let feedback_mixed = !votes.is_empty() && unanimous_vote.is_none();
    let mut what_saw = evidence.text;
    if let Some(line) = suggestions.prior_decision_line.as_ref() {
        if !what_saw.is_empty() {
            what_saw.push('\n');
        }
        what_saw.push_str("• ");
        what_saw.push_str(line);
    }
    let app_mute_keys = case
        .findings
        .iter()
        .flat_map(super::mute::finding_app_key_candidates)
        .collect::<BTreeSet<_>>();
    AssistantFindingView {
        stable_key: primary.stable_key().to_string(),
        finding_keys,
        app_mute_key: super::mute::primary_app_mute_key_for_findings(&case.findings),
        app_mute_keys,
        feedback_vote: unanimous_vote,
        feedback_mixed,
        severity_rank: severity_rank(case.severity),
        severity_label: severity_label(case.severity).to_string(),
        confidence_label: evidence
            .confidence
            .map(|confidence| confidence.label().to_string())
            .unwrap_or_default(),
        title: first.title.clone(),
        context,
        plain_words: join_card_fields(&rendered, |card| card.meaning.as_str()),
        what_saw,
        why: join_card_fields(&rendered, |card| card.why.as_str()),
        if_allowed_label: first.consequence_labels.if_allowed.to_string(),
        if_allowed: join_card_fields(&rendered, |card| card.if_allowed.as_str()),
        if_blocked_label: first.consequence_labels.if_blocked.to_string(),
        if_blocked: join_card_fields(&rendered, |card| card.if_blocked.as_str()),
        if_ignored_label: first.consequence_labels.if_ignored.to_string(),
        if_ignored: join_card_fields(&rendered, |card| card.if_ignored.as_str()),
        steps_text: numbered_steps(&rendered),
        plain_words_styled: join_card_fields_styled(&rendered, |card| card.styled.meaning.as_str()),
        why_styled: join_card_fields_styled(&rendered, |card| card.styled.why.as_str()),
        if_allowed_styled: join_card_fields_styled(&rendered, |card| {
            card.styled.if_allowed.as_str()
        }),
        if_blocked_styled: join_card_fields_styled(&rendered, |card| {
            card.styled.if_blocked.as_str()
        }),
        if_ignored_styled: join_card_fields_styled(&rendered, |card| {
            card.styled.if_ignored.as_str()
        }),
        steps_text_styled: numbered_steps_styled(&rendered),
        glossary_term_ids: {
            let mut ids = Vec::new();
            for card in &rendered {
                merge_glossary_term_ids(&mut ids, &card.styled.term_ids);
            }
            ids
        },
        adjusts,
        suggestions: suggestions.options,
        check_details_first: suggestions.check_details_first,
    }
}

fn join_card_fields(
    rendered: &[RenderedPlaybookCard],
    field: impl Fn(&RenderedPlaybookCard) -> &str,
) -> String {
    if rendered.len() == 1 {
        return field(&rendered[0]).to_string();
    }
    rendered
        .iter()
        .enumerate()
        .map(|(index, card)| format!("{}. {}", index + 1, field(card)))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Merges one styled card field exactly like [`join_card_fields`] merges its
/// plain counterpart. The added enumeration prefixes are escaped plain text,
/// never glossary source text, and card bodies already carry escaped markdown.
/// Markdown cannot express the blank line the plain join uses between cards;
/// the paragraph break still separates them visually.
fn join_card_fields_styled(
    rendered: &[RenderedPlaybookCard],
    field: impl Fn(&RenderedPlaybookCard) -> &str,
) -> String {
    if rendered.len() == 1 {
        return field(&rendered[0]).to_string();
    }
    rendered
        .iter()
        .enumerate()
        .map(|(index, card)| {
            let mut merged = markdown_escape_plain(&format!("{}. ", index + 1));
            merged.push_str(field(card));
            merged
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn numbered_steps_styled(rendered: &[RenderedPlaybookCard]) -> String {
    let mut number = 1;
    let mut lines = Vec::new();
    for card in rendered {
        for step in &card.styled.steps {
            let mut line = markdown_escape_plain(&format!("{number}. "));
            line.push_str(step);
            lines.push(line);
            number += 1;
        }
    }
    lines.join("\n")
}

fn numbered_steps(rendered: &[RenderedPlaybookCard]) -> String {
    let mut number = 1;
    let mut lines = Vec::new();
    for card in rendered {
        for step in &card.steps {
            lines.push(format!("{number}. {step}"));
            number += 1;
        }
    }
    lines.join("\n")
}

fn severity_rank(severity: Severity) -> i32 {
    match severity {
        Severity::Low => 0,
        Severity::Medium => 1,
        Severity::High => 2,
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
    }
}

fn fact_text<'a>(finding: &'a Finding, key: &str) -> Option<&'a str> {
    finding.facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() != key {
            return None;
        }
        match value {
            FactValue::Text(value) if !value.trim().is_empty() => Some(value.as_str()),
            _ => None,
        }
    })
}

fn finding_context(finding: &Finding) -> String {
    for key in [
        "item",
        "rule_name",
        "device_name",
        "list_name",
        "pattern",
        "app",
        "domain",
        "service",
        "address",
        "ip",
    ] {
        if let Some(value) = fact_text(finding, key) {
            return format!("{}: {}", finding.subject.kind.as_str(), value);
        }
    }
    format!(
        "{}: {}",
        finding.subject.kind.as_str(),
        sanitize_fact_text(&finding.subject.id)
    )
}

fn adjust_label(target: &str) -> &'static str {
    match target {
        "firewall_rule_editor" => "Adjust rule",
        "firewall_rule_group_assignment" => "Adjust group",
        "firewall_rule_list_expired" => "Review rules",
        "firewall_control_settings" => "Firewall settings",
        "firewall_default_policy_settings" => "Policy settings",
        "firewall_service_status_settings" => "Service settings",
        "forwarded_device_rule_editor" => "Device rule",
        "adblock_allow_list" => "Allow list",
        "adblock_custom_block_list" => "Block list",
        "adblock_list_settings" => "List settings",
        "dns_bypass_settings" => "DNS bypass",
        "encrypted_dns_settings" => "Encrypted DNS",
        "resolver_settings" => "Resolver settings",
        "tls_inspection_exclusions" => "TLS exclusions",
        "tls_inspection_settings" => "TLS settings",
        "network_device_details" => "Device details",
        "network_graph_highlight_devices" => "Show devices",
        "scorecard_details" => "Scorecard details",
        "app_details" => "App details",
        "assistant_settings" => "Assistant settings",
        _ => "Adjust",
    }
}

fn signature_update_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn signature_update_text(hasher: &mut Sha256, value: &str) {
    signature_update_bytes(hasher, value.as_bytes());
}

fn signature_update_json<T: Serialize + ?Sized>(hasher: &mut Sha256, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    signature_update_bytes(hasher, &bytes);
}

fn signature_finish(hasher: Sha256) -> u64 {
    let digest = hasher.finalize();
    u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

pub fn firewall_review_signature(status: &FirewallDaemonStatus) -> u64 {
    let mut hasher = Sha256::new();
    signature_update_json(&mut hasher, &status.enabled);
    signature_update_json(&mut hasher, &status.active);
    signature_update_text(&mut hasher, &status.backend);
    signature_update_text(&mut hasher, &status.input_policy);
    signature_update_text(&mut hasher, &status.mode);
    signature_update_json(&mut hasher, &status.prompt_fail_open);
    signature_update_json(&mut hasher, &status.prompt_timeout_seconds);
    signature_update_json(&mut hasher, &status.prompt_overflow_count);
    signature_update_json(&mut hasher, &status.rule_count);
    signature_update_json(&mut hasher, &status.inbound_service_count);
    signature_update_json(&mut hasher, &status.inbound_services);
    signature_update_json(&mut hasher, &status.rules);
    signature_update_json(&mut hasher, &status.rule_groups);
    signature_update_json(&mut hasher, &status.blocked);
    signature_update_json(&mut hasher, &status.forwarding_detected);
    signature_update_json(&mut hasher, &status.forwarding);
    signature_update_json(&mut hasher, &status.forwarding_traffic);
    signature_update_json(&mut hasher, &status.threat_firewall_enabled);
    signature_update_json(&mut hasher, &status.threat_firewall_active);
    signature_update_json(&mut hasher, &status.threat_firewall_indicators);
    signature_update_json(&mut hasher, &status.threat_firewall_domain_indicators);
    signature_update_json(&mut hasher, &status.threat_firewall_domains);
    signature_update_json(&mut hasher, &status.threat_firewall_forward_exceptions);
    signature_update_json(&mut hasher, &status.threat_indicator_hits);
    signature_update_json(&mut hasher, &status.dns_bypass_enabled);
    signature_update_json(&mut hasher, &status.dns_bypass_active);
    signature_update_json(&mut hasher, &status.dns_bypass_exceptions);
    signature_update_json(&mut hasher, &status.dns_bypass);
    signature_update_json(&mut hasher, &status.essential_dns_upstreams);
    signature_update_json(&mut hasher, &status.new_forwarded_devices);
    signature_update_text(&mut hasher, &status.last_error);
    signature_update_json(&mut hasher, &status.warnings);
    signature_finish(hasher)
}

pub fn adblock_review_signature(status: &AdblockStatus) -> u64 {
    let mut hasher = Sha256::new();
    signature_update_json(&mut hasher, &status.enabled);
    signature_update_json(&mut hasher, &status.resolver_running);
    signature_update_json(&mut hasher, &status.paused_until_unix_ms);
    signature_update_json(&mut hasher, &status.listen_port);
    signature_update_json(&mut hasher, &status.bound_addresses);
    signature_update_json(&mut hasher, &status.upstreams);
    signature_update_text(&mut hasher, &status.blocked_answer);
    signature_update_text(&mut hasher, &status.query_log_mode);
    signature_update_json(&mut hasher, &status.encrypted_dns);
    signature_update_json(&mut hasher, &status.encrypted_dns_status);
    signature_update_json(&mut hasher, &status.lan_dns);
    signature_update_json(&mut hasher, &status.domain_rule_count);
    signature_update_json(&mut hasher, &status.network_rule_count);
    signature_update_json(&mut hasher, &status.unsupported_lines);
    signature_update_json(&mut hasher, &status.lists);
    signature_update_json(&mut hasher, &status.stats);
    signature_update_json(&mut hasher, &status.recent_queries);
    signature_update_text(&mut hasher, &status.personal_allow_content);
    signature_update_text(&mut hasher, &status.personal_block_content);
    signature_update_json(&mut hasher, &status.last_error);
    signature_finish(hasher)
}

pub fn scorecard_review_signature(items: &[ScoredItem]) -> u64 {
    let mut rows = items.iter().collect::<Vec<_>>();
    rows.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    let mut hasher = Sha256::new();
    signature_update_json(&mut hasher, &rows.len());
    for item in rows {
        signature_update_text(&mut hasher, &item.item_key);
        signature_update_text(&mut hasher, &item.app_key);
        signature_update_text(&mut hasher, &item.host_key);
        signature_update_text(&mut hasher, &item.app_name);
        signature_update_text(&mut hasher, &item.exe);
        signature_update_text(&mut hasher, &item.destination);
        signature_update_text(&mut hasher, &item.remote_ip);
        signature_update_text(&mut hasher, &item.proto);
        signature_update_json(&mut hasher, &item.ports);
        signature_update_text(&mut hasher, &item.country);
        signature_update_text(&mut hasher, &item.asn);
        signature_update_text(&mut hasher, &item.service);
        signature_update_text(&mut hasher, &item.catalog_category);
        signature_update_text(&mut hasher, &item.catalog_entry_name);
        signature_update_json(&mut hasher, &item.catalog_expected_domain_suffixes);
        signature_update_json(&mut hasher, &*item.catalog_linked_service_domain_suffixes);
        signature_update_json(&mut hasher, &item.catalog_protected_path);
        signature_update_json(&mut hasher, &item.catalog_file_name_match);
        signature_update_json(&mut hasher, &item.catalog_dual_use);
        signature_update_json(&mut hasher, &item.catalog_install_folders);
        signature_update_json(&mut hasher, &item.catalog_location_hint_count);
        signature_update_json(&mut hasher, &item.catalog_unresolved_location_hint_count);
        signature_update_text(&mut hasher, &item.catalog_background_class);
        signature_update_json(&mut hasher, &item.catalog_domain_purpose_tags.len());
        for tag in &item.catalog_domain_purpose_tags {
            signature_update_text(&mut hasher, &tag.domain_suffix);
            signature_update_text(&mut hasher, &tag.purpose);
            signature_update_text(&mut hasher, &tag.source_type);
            signature_update_text(&mut hasher, &tag.source_ref);
        }
        signature_update_json(&mut hasher, &item.active_now);
        signature_update_json(&mut hasher, &item.active_leaves_computer);
        signature_update_json(&mut hasher, &item.active_outbound_initiation_observed);
        signature_update_json(&mut hasher, &item.is_local);
        signature_update_json(&mut hasher, &item.first_seen);
        signature_update_json(&mut hasher, &item.last_seen);
        signature_update_json(&mut hasher, &item.result.rule_score);
        signature_update_json(&mut hasher, &item.result.attention_score);
        signature_update_json(&mut hasher, &item.band_index());
        for hit in item
            .result
            .hits
            .iter()
            .chain(item.result.not_checked.iter())
        {
            signature_update_text(&mut hasher, hit.id);
            signature_update_json(&mut hasher, &hit.points);
            signature_update_text(&mut hasher, &hit.text);
            signature_update_json(&mut hasher, &hit.inactive);
        }
        signature_update_json(&mut hasher, &item.decision);
        signature_update_text(&mut hasher, &item.learning_status);
        signature_update_text(&mut hasher, &item.suggestion);
    }
    signature_finish(hasher)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn main_and_split_module_source() -> String {
        [
            include_str!("../main.rs"),
            include_str!("../feed_config.rs"),
            include_str!("../tray_status.rs"),
            include_str!("../adblock_ui.rs"),
            include_str!("../background_workers.rs"),
            include_str!("../assistant_panel.rs"),
            include_str!("../startup_workers.rs"),
            include_str!("../notifications_reports.rs"),
            include_str!("../scorecard_panel.rs"),
            include_str!("../connections_view.rs"),
            include_str!("../security_feeds.rs"),
            include_str!("../network_graph_view.rs"),
            include_str!("../firewall_catalog.rs"),
            include_str!("../tray_popover.rs"),
            include_str!("../rendering.rs"),
            include_str!("../help_format.rs"),
            include_str!("../details_panel.rs"),
        ]
        .concat()
    }

    fn finding_for_test(subject: &str) -> Finding {
        Finding::new(
            super::super::findings::FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            super::super::findings::Subject::new(
                super::super::findings::SubjectKind::Rule,
                subject,
            )
            .expect("valid subject"),
            super::super::facts::FactMap::new(),
            UnixMillis(1_000),
            super::super::playbooks::PlaybookReference::new("PB-R01")
                .expect("valid playbook reference"),
        )
    }

    fn rendered_batch3_case(kind: &str, entries: &[(&str, FactValue)]) -> AssistantFindingView {
        let mut facts = super::super::facts::FactMap::new();
        for (key, value) in entries {
            facts.insert(
                super::super::facts::FactKey::new(*key).expect("valid fact key"),
                value.clone(),
            );
        }
        let finding = Finding::new(
            super::super::findings::FindingKind::new(kind).expect("valid kind"),
            Severity::Low,
            super::super::findings::Subject::new(
                super::super::findings::SubjectKind::App,
                "sample-app",
            )
            .expect("valid subject"),
            facts,
            UnixMillis(1_000),
            super::super::playbooks::PlaybookReference::new(kind)
                .expect("valid playbook reference"),
        );
        let case = super::super::review::FindingCase::from_finding(finding);
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert!(errors.is_empty(), "unexpected render errors: {errors:?}");
        view
    }

    fn broad_allow_rule() -> snm_core::FirewallRule {
        let now_ms = now_unix_millis().max(0) as u64;
        snm_core::FirewallRule {
            id: "broad-allow".into(),
            enabled: true,
            action: snm_core::RuleAction::Allow,
            direction: snm_core::RuleDirection::Outbound,
            remote_host: None,
            remote_port: None,
            remote_ports: Vec::new(),
            protocol: None,
            user: None,
            interface: None,
            lifetime: snm_core::RuleLifetime::Permanent,
            priority: snm_core::RulePriority::Normal,
            group: String::new(),
            note: "test rule".into(),
            created_unix_ms: now_ms,
            hit_count: 1,
            lifetime_hit_baseline: 0,
            last_hit_unix_ms: now_ms,
            ..snm_core::FirewallRule::default()
        }
    }

    fn present_risky_program(test_name: &str) -> (String, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "snm-dt23-ui-{test_name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let directory = root.join("opt").join("risky");
        std::fs::create_dir_all(&directory).expect("create temporary rule-program directory");
        let file = directory.join("risky.app");
        std::fs::write(&file, b"fixture").expect("create temporary rule-program fixture");
        (file.to_string_lossy().into_owned(), root)
    }

    fn quiet_firewall_status(rules: Vec<snm_core::FirewallRule>) -> snm_core::FirewallDaemonStatus {
        snm_core::FirewallDaemonStatus {
            enabled: true,
            active: true,
            backend: "test".into(),
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            rule_count: rules.len(),
            rules,
            ..snm_core::FirewallDaemonStatus::default()
        }
    }

    fn manual_firewall_review_request(
        status: snm_core::FirewallDaemonStatus,
    ) -> AssistantReviewRequest {
        AssistantReviewRequest {
            trigger: AssistantReviewTrigger::Manual,
            firewall_status: Some(status),
            adblock_status: None,
            daemon_status: None,
            tls_status: None,
            scorecard_items: None,
            network_inventory: None,
            network_history_port_reuse_observations: Default::default(),
            network_history_active_connections: Vec::new(),
            network_history_device_transitions: Default::default(),
            live_connections: None,
            rolling_windows: None,
            catalog_port_metadata: None,
            catalog_dns_metadata: None,
            app_health: None,
        }
    }

    fn insert_status_history_row(
        db: &Db,
        ts_ms: i64,
        source: &str,
        subject: &str,
        state: &str,
        reason: &str,
        detail: Option<i64>,
    ) {
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                rusqlite::params![ts_ms, source, subject, state, reason, detail],
            )
        })
        .expect("status-history fixture inserts");
    }

    fn adblock_status_with_list(list_id: u32, enabled: bool) -> AdblockStatus {
        AdblockStatus {
            enabled: true,
            resolver_running: true,
            paused_until_unix_ms: 0,
            listen_port: 53,
            bound_addresses: vec!["127.0.0.1".into()],
            upstreams: vec!["192.0.2.53".into()],
            blocked_answer: "refused".into(),
            query_log_mode: "Full".into(),
            encrypted_dns: snm_core::EncryptedDnsConfig::default(),
            encrypted_dns_status: snm_core::EncryptedDnsRuntimeStatus::default(),
            lan_dns: snm_core::LanDnsRuntimeStatus::default(),
            domain_rule_count: 1,
            network_rule_count: 0,
            unsupported_lines: 0,
            lists: vec![snm_core::AdblockListInfo {
                list_id,
                name: format!("List {list_id}"),
                license: "CC0".into(),
                category: "Custom".into(),
                enabled,
                url: Some("https://example.com/list.txt".into()),
                domain_rules: 10,
                network_rules: 0,
                unsupported_lines: 0,
                updated_unix_ms: now_unix_millis().max(0) as u64,
            }],
            stats: snm_core::AdblockStats::default(),
            recent_queries: Vec::new(),
            personal_allow_content: String::new(),
            personal_block_content: String::new(),
            last_error: None,
        }
    }

    fn informational_catalog_item() -> ScoredItem {
        ScoredItem {
            item_key: "example|cdn.example.com".into(),
            app_key: "example".into(),
            host_key: "cdn.example.com".into(),
            app_name: "Example App".into(),
            exe: "/opt/example/bin/example".into(),
            destination: "cdn.example.com".into(),
            remote_ip: "198.51.100.20".into(),
            proto: "tcp".into(),
            ports: vec![443],
            country: String::new(),
            asn: String::new(),
            service: "https".into(),
            catalog_category: "remote-access".into(),
            catalog_entry_name: "example-entry".into(),
            catalog_expected_domain_suffixes: vec!["example.com".into()],
            catalog_linked_service_domain_suffixes: Default::default(),
            catalog_protected_path: false,
            catalog_file_name_match: true,
            catalog_dual_use: true,
            catalog_install_folders: vec!["/opt/example".into()],
            catalog_location_hint_count: 1,
            catalog_unresolved_location_hint_count: 0,
            catalog_background_class: String::new(),
            catalog_domain_purpose_tags: Vec::new(),
            active_now: true,
            active_leaves_computer: true,
            active_outbound_initiation_observed: true,
            is_local: false,
            first_seen: 90,
            last_seen: 100,
            conn: crate::models::Connection::default(),
            result: crate::scorecard::ScoreResult {
                rule_score: 0,
                attention_score: 0,
                band: crate::scorecard::ScoreBand::Low,
                hits: Vec::new(),
                not_checked: Vec::new(),
                unusualness: None,
            },
            learning_status: "ready".into(),
            decision: -1,
            decision_source: None,
            mark_not_applied_text: String::new(),
            suggestion: String::new(),
            features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
            context_facts: crate::scorecard::ContextFacts::default(),
            history: Vec::new(),
        }
    }

    fn manual_catalog_review_request(item: ScoredItem) -> AssistantReviewRequest {
        AssistantReviewRequest {
            trigger: AssistantReviewTrigger::Manual,
            firewall_status: None,
            adblock_status: None,
            daemon_status: None,
            tls_status: None,
            scorecard_items: Some(vec![item]),
            network_inventory: None,
            network_history_port_reuse_observations: Default::default(),
            network_history_active_connections: Vec::new(),
            network_history_device_transitions: Default::default(),
            live_connections: None,
            rolling_windows: None,
            catalog_port_metadata: None,
            catalog_dns_metadata: None,
            app_health: None,
        }
    }

    fn dt20_network_item(port: u16) -> ScoredItem {
        let mut item = informational_catalog_item();
        item.item_key = "example|endpoint.example.test".into();
        item.host_key = "endpoint.example.test".into();
        item.destination = "endpoint.example.test".into();
        item.ports = vec![port];
        item.service = String::new();
        item.catalog_category = String::new();
        item.catalog_entry_name = String::new();
        item.catalog_expected_domain_suffixes = Vec::new();
        item.catalog_linked_service_domain_suffixes = Default::default();
        item.catalog_file_name_match = false;
        item.catalog_dual_use = false;
        item.catalog_install_folders = Vec::new();
        item.catalog_location_hint_count = 0;
        item.catalog_unresolved_location_hint_count = 0;
        item
    }

    fn seed_dt20_network_history(
        db: &Db,
        now_ms: i64,
        app_first_seen_ms: i64,
        port: u16,
        port_first_seen_ms: i64,
        port_count: i64,
    ) {
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_app_seen (app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms)
                 VALUES ('example',?1,?2,1,NULL)",
                rusqlite::params![app_first_seen_ms, now_ms],
            )?;
            conn.execute(
                "INSERT INTO assistant_app_port (app_key,proto,port,first_seen_ms,last_seen_ms,count)
                 VALUES ('example','tcp',?1,?2,?3,?4)",
                rusqlite::params![port, port_first_seen_ms, now_ms, port_count],
            )?;
            conn.execute(
                "INSERT OR REPLACE INTO settings (key,value) VALUES (?1,?2)",
                rusqlite::params![
                    super::super::network_history::NETWORK_HISTORY_SETTING_SINCE_MS,
                    (now_ms - 80 * 24 * 60 * 60 * 1000).to_string()
                ],
            )?;
            Ok::<(), rusqlite::Error>(())
        })
        .expect("network-history fixture inserts");
    }

    fn dt20_review_request(item: ScoredItem) -> AssistantReviewRequest {
        let mut request = manual_catalog_review_request(item);
        request.firewall_status = Some(quiet_firewall_status(Vec::new()));
        request
    }

    #[test]
    fn dismissal_scopes_filter_active_findings_and_once_is_consumed_only_after_absence() {
        let present = finding_for_test("present-rule");
        let other = finding_for_test("other-rule");
        let present_key = present.stable_key();
        let other_key = other.stable_key();
        let absent_key = finding_for_test("absent-rule").stable_key();
        let dismissals = vec![
            store::AssistantDismissal {
                finding_key: present_key.clone(),
                scope: store::DismissalScope::Once,
                until: None,
            },
            store::AssistantDismissal {
                finding_key: absent_key.clone(),
                scope: store::DismissalScope::Once,
                until: None,
            },
        ];
        let filtered = filter_findings_with_dismissals(
            vec![present.clone(), other.clone()],
            &dismissals,
            &BTreeSet::new(),
            10_000,
        );
        assert_eq!(filtered.visible_findings, vec![other.clone()]);
        assert_eq!(filtered.suppressed_findings, 1);
        assert_eq!(filtered.consumed_once_keys, vec![absent_key]);

        let active_thirty_days = store::AssistantDismissal {
            finding_key: present_key.clone(),
            scope: store::DismissalScope::ThirtyDays,
            until: Some(11_000),
        };
        let expired_thirty_days = store::AssistantDismissal {
            finding_key: other_key.clone(),
            scope: store::DismissalScope::ThirtyDays,
            until: Some(10_000),
        };
        let filtered = filter_findings_with_dismissals(
            vec![present.clone(), other.clone()],
            &[active_thirty_days, expired_thirty_days],
            &BTreeSet::new(),
            10_000,
        );
        assert_eq!(filtered.visible_findings, vec![other.clone()]);
        assert_eq!(filtered.suppressed_findings, 1);
        assert!(filtered.consumed_once_keys.is_empty());

        let always = store::AssistantDismissal {
            finding_key: other_key,
            scope: store::DismissalScope::AlwaysForItem,
            until: None,
        };
        let filtered = filter_findings_with_dismissals(
            vec![present.clone(), other],
            std::slice::from_ref(&always),
            &BTreeSet::new(),
            10_000,
        );
        assert_eq!(filtered.visible_findings, vec![present]);
        assert_eq!(filtered.suppressed_findings, 1);
    }

    #[test]
    fn app_mute_filters_same_app_across_destinations_and_correlated_rule_facts() {
        let mut first = finding_for_test("unused");
        first.subject = super::super::findings::Subject::new(
            super::super::findings::SubjectKind::App,
            "risky.app|bad.example",
        )
        .expect("valid app subject");
        let mut second = first.clone();
        second.subject = super::super::findings::Subject::new(
            super::super::findings::SubjectKind::App,
            "risky.app|other.example",
        )
        .expect("valid app subject");
        let mut related_rule = finding_for_test("rule-1");
        related_rule.facts.insert(
            super::super::facts::FactKey::new("program").expect("valid fact key"),
            FactValue::Text("/opt/risky/risky.app".into()),
        );
        let unrelated = finding_for_test("rule-2");
        let muted = BTreeSet::from(["risky.app".to_string()]);
        let filtered = filter_findings_with_dismissals(
            vec![
                first.clone(),
                second.clone(),
                related_rule.clone(),
                unrelated.clone(),
            ],
            &[],
            &muted,
            10_000,
        );
        assert_eq!(filtered.visible_findings, vec![unrelated]);
        assert_eq!(filtered.suppressed_findings, 3);
        assert!(filtered.consumed_once_keys.is_empty());

        let narrow = BTreeSet::from(["risky".to_string()]);
        let filtered = filter_findings_with_dismissals(
            vec![first, second, related_rule],
            &[],
            &narrow,
            10_000,
        );
        assert_eq!(filtered.suppressed_findings, 0);
        assert_eq!(filtered.visible_findings.len(), 3);
    }

    #[test]
    fn persisted_app_mute_suppresses_related_rule_findings_in_review() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let (program_path, fixture_root) = present_risky_program("mute-review");
        let mut rule = broad_allow_rule();
        rule.program = Some(program_path);
        rule.program_sha256 = Some("a".repeat(64));
        let status = quiet_firewall_status(vec![rule]);
        let baseline = run_review(&db, &manual_firewall_review_request(status.clone()));
        assert_eq!(baseline.active_findings, 1);
        assert_eq!(baseline.total_findings, 1);
        assert_eq!(
            baseline.findings[0].stable_key, "PB-R37|rule|broad-allow",
            "the program-scoped outbound rule fixture must exercise a correlated rule finding"
        );

        store::save_app_mute(
            &db,
            &store::AssistantAppMute {
                app_key: "risky.app".to_string(),
                display: "Risky App".to_string(),
                created: baseline.started_unix_ms / 1000,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&db, &manual_firewall_review_request(status));
        assert_eq!(muted.active_findings, 1);
        assert_eq!(muted.total_findings, 0);
        assert_eq!(muted.dismissed_findings, 1);
        assert!(muted.findings.is_empty());
        let _ = std::fs::remove_dir_all(fixture_root);
    }

    #[test]
    fn hidden_findings_keep_first_seen_state_and_count_toward_kind_coverage() {
        let status = quiet_firewall_status(vec![broad_allow_rule()]);
        let db = Db::open_in_memory().expect("in-memory database opens");
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_cache (cache_key,text,created) VALUES (?1,?2,?3)",
                rusqlite::params![
                    "dt02-legacy",
                    "masked historical rewrite",
                    now_unix_millis() / 1000
                ],
            )
        })
        .expect("legacy cache row inserts");
        let key = super::super::findings::StableKey::from_canonical("PB-R04|rule|broad-allow")
            .expect("valid stable key");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");

        let result = run_review(&db, &manual_firewall_review_request(status));
        assert_eq!(result.active_findings, 2);
        assert_eq!(result.total_findings, 1);
        assert_eq!(result.dismissed_findings, 1);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(
            result.findings[0].finding_keys,
            vec!["PB-R37|rule|broad-allow".to_string()]
        );
        assert!(
            store::finding_first_seen_map(&db)
                .expect("finding states load")
                .contains_key(&key),
            "dismissal hides presentation without erasing first-seen state"
        );
        assert_eq!(
            store::assistant_local_data_summary(&db)
                .expect("assistant data summary loads")
                .cache_entries,
            1,
            "deterministic review must neither write cache rows nor invoke startup migration"
        );
        assert_eq!(
            store::coverage_entries(&db).expect("coverage loads"),
            vec![
                store::AssistantCoverage {
                    finding_kind: super::super::findings::FindingKind::new("PB-R04")
                        .expect("valid kind"),
                    count: 1,
                    last_seen: result.started_unix_ms / 1000,
                },
                store::AssistantCoverage {
                    finding_kind: super::super::findings::FindingKind::new("PB-R37")
                        .expect("valid kind"),
                    count: 1,
                    last_seen: result.started_unix_ms / 1000,
                },
            ]
        );
    }

    #[test]
    fn once_dismissal_survives_while_present_and_is_deleted_after_a_completed_absent_review() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let key = super::super::findings::StableKey::from_canonical("PB-R04|rule|broad-allow")
            .expect("valid stable key");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::Once,
                until: None,
            },
        )
        .expect("dismissal saves");

        let present_result = run_review(
            &db,
            &manual_firewall_review_request(quiet_firewall_status(vec![broad_allow_rule()])),
        );
        assert_eq!(present_result.active_findings, 2);
        assert_eq!(present_result.total_findings, 1);
        assert_eq!(present_result.dismissed_findings, 1);
        assert_eq!(
            store::dismissals(&db).expect("dismissals load").len(),
            1,
            "a present occurrence must not consume its once dismissal"
        );

        let absent_result = run_review(
            &db,
            &manual_firewall_review_request(quiet_firewall_status(Vec::new())),
        );
        assert_eq!(absent_result.active_findings, 0);
        assert!(
            store::dismissals(&db)
                .expect("dismissals load after absence")
                .is_empty(),
            "the first completed review without that stable key consumes the once dismissal"
        );
    }

    #[test]
    fn rendered_case_carries_evidence_and_confidence_without_changing_case_summary() {
        let mut finding = finding_for_test("evidence-rule");
        finding.facts.insert(
            super::super::facts::FactKey::new("rule_name").expect("valid key"),
            FactValue::Text("Example rule".into()),
        );
        finding.facts.insert(
            super::super::facts::FactKey::new("days").expect("valid key"),
            FactValue::Integer(31),
        );
        let case = super::super::review::FindingCase::from_finding(finding);
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert!(
            errors.is_empty(),
            "fixture facts must render the embedded card: {errors:?}"
        );
        assert_eq!(view.severity_label, "Low");
        assert_eq!(view.confidence_label, "High");
        assert_eq!(view.what_saw, "• Rule name: Example rule\n• Days: 31 days");
        assert!(!view.plain_words.contains("Confidence:"));
        assert!(!view.why.contains("Confidence:"));
    }

    #[test]
    fn rendered_case_carries_click_only_suggestions_prior_decision_and_safety_state() {
        let mut finding = finding_for_test("risky.app|bad.example");
        finding.kind = super::super::findings::FindingKind::new("PB-T01").expect("valid kind");
        finding.subject = super::super::findings::Subject::new(
            super::super::findings::SubjectKind::App,
            "risky.app|bad.example",
        )
        .expect("valid app subject");
        finding.playbook_id = super::super::playbooks::PlaybookReference::new("PB-T01")
            .expect("valid playbook reference");
        for (key, value) in [
            ("app", FactValue::Text("risky.app".into())),
            ("ip", FactValue::Text("192.0.2.99".into())),
            ("list_name", FactValue::Text("test list".into())),
            ("count", FactValue::Integer(3)),
            ("decision", FactValue::Integer(0)),
        ] {
            finding.facts.insert(
                super::super::facts::FactKey::new(key).expect("valid key"),
                value,
            );
        }
        let case = super::super::review::FindingCase::from_finding(finding);
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert!(
            errors.is_empty(),
            "fixture facts must render PB-T01: {errors:?}"
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("risky.app"));
        assert!(view.app_mute_keys.contains("risky.app"));
        assert!(view.suggestions.len() <= crate::assistant::MAX_SUGGESTED_NEXT_STEPS);
        assert_eq!(view.suggestions[0].id, "keep_watching");
        assert_eq!(
            view.suggestions[0].action,
            crate::assistant::suggest::AssistantSuggestionAction::KeepWatching
        );
        let mute = view
            .suggestions
            .iter()
            .find(|option| option.id == "mute_app")
            .expect("PB-T01 fallback includes the app mute within three options");
        assert_eq!(mute.label, "Mute for this app");
        assert!(mute.app_wide);
        assert!(
            view.what_saw
                .contains("Previous decision for this app and destination: Looks fine."),
            "prior decision is stated under What we saw: {}",
            view.what_saw
        );
        assert!(
            view.suggestions
                .iter()
                .all(|option| !option.consequence.is_empty()),
            "every suggested option carries a consequence line"
        );

        let mut protected = case.findings[0].clone();
        protected.facts.insert(
            super::super::facts::FactKey::new("decision").expect("valid key"),
            FactValue::Integer(1),
        );
        protected.facts.insert(
            super::super::facts::FactKey::new("exe").expect("valid key"),
            FactValue::Text("/usr/bin/risky.app".into()),
        );
        let protected_case = super::super::review::FindingCase::from_finding(protected);
        let protected_view = render_case_view(
            &protected_case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert!(protected_view.check_details_first);
        assert_ne!(protected_view.suggestions[0].id, "create_block_rule");
    }

    #[test]
    fn macos_rendered_case_shows_note_and_destination_scoped_adjustment() {
        let mut finding = finding_for_test("risky.app|bad.example");
        finding.kind = super::super::findings::FindingKind::new("PB-T01").expect("valid kind");
        finding.subject = super::super::findings::Subject::new(
            super::super::findings::SubjectKind::App,
            "risky.app|bad.example",
        )
        .expect("valid app subject");
        finding.playbook_id = super::super::playbooks::PlaybookReference::new("PB-T01")
            .expect("valid playbook reference");
        for (key, value) in [
            ("app", FactValue::Text("risky.app".into())),
            ("ip", FactValue::Text("192.0.2.99".into())),
            ("list_name", FactValue::Text("test list".into())),
            ("count", FactValue::Integer(3)),
        ] {
            finding.facts.insert(
                super::super::facts::FactKey::new(key).expect("valid key"),
                value,
            );
        }
        let case = super::super::review::FindingCase::from_finding(finding);
        let render = |platform| {
            let mut errors = Vec::new();
            let view = render_case_view(
                &case,
                embedded_playbooks().expect("embedded playbooks"),
                &BTreeMap::new(),
                &mut errors,
                platform,
            );
            assert!(errors.is_empty(), "PB-T01 must render: {errors:?}");
            view
        };
        let linux = render(PlaybookPlatform::Linux);
        assert_eq!(
            linux.adjusts[0].prefill.get("app").map(String::as_str),
            Some("risky.app")
        );
        assert_eq!(
            linux
                .suggestions
                .iter()
                .find(|option| option.id == "create_block_rule")
                .map(|option| option.label.as_str()),
            Some("Block application")
        );

        let macos = render(PlaybookPlatform::Macos);
        assert!(macos.if_blocked.contains(
            "
On this computer, rules cannot target a single program, so blocking applies to the destination instead."
        ));
        assert!(!macos.adjusts[0].prefill.contains_key("app"));
        assert_eq!(
            macos.adjusts[0].prefill.get("ip").map(String::as_str),
            Some("192.0.2.99")
        );
        assert_eq!(macos.adjusts[0].actions, vec!["create_block_rule"]);
        assert_eq!(
            macos
                .suggestions
                .iter()
                .find(|option| option.id == "create_block_rule")
                .map(|option| option.label.as_str()),
            Some("Create block rule")
        );
    }

    #[test]
    fn merged_case_feedback_is_shown_only_when_all_keys_agree() {
        let mut first = finding_for_test("same-rule");
        let mut second = finding_for_test("same-rule");
        second.kind = super::super::findings::FindingKind::new("PB-R02").expect("valid kind");
        second.playbook_id = super::super::playbooks::PlaybookReference::new("PB-R02")
            .expect("valid playbook reference");
        first.facts.insert(
            super::super::facts::FactKey::new("rule_name").expect("valid key"),
            FactValue::Text("Example rule".into()),
        );
        first.facts.insert(
            super::super::facts::FactKey::new("days").expect("valid key"),
            FactValue::Integer(31),
        );
        let mut case = super::super::review::FindingCase::from_finding(first.clone());
        case.add(second.clone()).expect("same subject merges");
        assert_eq!(case.findings.len(), 2);
        let first_key = first.stable_key();
        let second_key = second.stable_key();
        assert_ne!(first_key, second_key);

        let no_feedback = BTreeMap::new();
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &no_feedback,
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert_eq!(
            view.finding_keys,
            vec![first_key.to_string(), second_key.to_string()]
        );
        assert_eq!(view.feedback_vote, None);
        assert!(!view.feedback_mixed);

        let unanimous = BTreeMap::from([
            (first_key.clone(), store::FeedbackVote::Up),
            (second_key.clone(), store::FeedbackVote::Up),
        ]);
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &unanimous,
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert_eq!(view.feedback_vote, Some(store::FeedbackVote::Up));
        assert!(!view.feedback_mixed);

        let mixed = BTreeMap::from([
            (first_key, store::FeedbackVote::Up),
            (second_key, store::FeedbackVote::Down),
        ]);
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &mixed,
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert_eq!(view.feedback_vote, None);
        assert!(view.feedback_mixed);
    }

    #[test]
    fn badge_is_hidden_at_zero_and_capped_with_plus() {
        assert_eq!(assistant_badge_text(0), "");
        assert_eq!(assistant_badge_text(1), "1");
        assert_eq!(assistant_badge_text(200), "200");
        assert_eq!(assistant_badge_text(201), "200+");
    }

    #[test]
    fn presentation_caps_at_initial_step_and_fifty() {
        assert_eq!(initial_presentation_count(0), 0);
        assert_eq!(initial_presentation_count(7), 7);
        assert_eq!(initial_presentation_count(80), 10);
        assert_eq!(presentation_count_after_show_more(0, 80), 10);
        assert_eq!(presentation_count_after_show_more(10, 80), 30);
        assert_eq!(presentation_count_after_show_more(30, 80), 50);
        assert_eq!(presentation_count_after_show_more(49, 80), 50);
        assert_eq!(presentation_count_after_show_more(10, 12), 12);
    }

    #[test]
    fn throttle_starts_immediately_then_defers_for_one_minute() {
        let start = Instant::now();
        let mut throttle = AssistantReviewThrottle::default();
        assert!(throttle.request(start, AssistantReviewTrigger::Startup));
        assert!(!throttle.request(start, AssistantReviewTrigger::FirewallState));
        assert!(throttle.in_flight());
        throttle.complete();
        assert_eq!(
            throttle.pending_trigger_if_due(start + Duration::from_secs(59)),
            None
        );
        assert_eq!(
            throttle.pending_trigger_if_due(start + Duration::from_secs(60)),
            Some(AssistantReviewTrigger::FirewallState)
        );
        assert!(!throttle.request(
            start + Duration::from_secs(60),
            AssistantReviewTrigger::AdblockState
        ));
        assert!(!throttle.request(
            start + Duration::from_secs(61),
            AssistantReviewTrigger::Manual
        ));
        throttle.complete();
        assert_eq!(
            throttle.pending_trigger_if_due(start + Duration::from_secs(120)),
            Some(AssistantReviewTrigger::Manual)
        );
    }

    #[test]
    fn repeated_identical_scorecard_input_has_identical_signature() {
        let signature_a = scorecard_review_signature(&[]);
        let signature_b = scorecard_review_signature(&[]);
        assert_eq!(signature_a, signature_b);
    }

    #[test]
    fn linked_service_domain_suffixes_change_scorecard_review_signature() {
        let item = informational_catalog_item();
        let mut linked = item.clone();
        linked.catalog_linked_service_domain_suffixes = vec!["service.example".into()].into();
        assert_ne!(
            scorecard_review_signature(&[item]),
            scorecard_review_signature(&[linked])
        );
    }

    #[test]
    fn user_visible_unavailable_sources_are_specific() {
        assert_eq!(
            user_visible_source_label(FactSource::FirewallRules),
            Some("firewall rules")
        );
        assert_eq!(
            user_visible_source_label(FactSource::NetworkInventory),
            Some("network inventory")
        );
        assert_eq!(
            user_visible_source_label(FactSource::CatalogPortMetadata),
            Some("catalog port metadata")
        );
        assert_eq!(
            user_visible_source_label(FactSource::CatalogDnsMetadata),
            Some("catalog DNS metadata")
        );
        assert_eq!(
            user_visible_source_label(FactSource::ProgramFileMetadata),
            None
        );
        assert_eq!(
            user_visible_source_label(FactSource::ScorecardFeedback),
            None
        );
        assert_eq!(user_visible_source_label(FactSource::LiveConnections), None);
        assert_eq!(user_visible_source_label(FactSource::DnsCache), None);
        assert_eq!(user_visible_source_label(FactSource::DaemonAudit), None);
        assert_eq!(user_visible_source_label(FactSource::DaemonStatus), None);
        assert_eq!(
            user_visible_source_label(FactSource::TlsInspectionStatus),
            None
        );
        assert_eq!(
            user_visible_source_label(FactSource::AppHealth),
            Some("app health status")
        );
    }

    #[test]
    fn case_view_renders_card_text_labels_steps_and_adjustment() {
        let mut facts = super::super::facts::FactMap::new();
        facts.insert(
            super::super::facts::FactKey::new("rule_name").expect("valid key"),
            FactValue::Text("Example rule".into()),
        );
        facts.insert(
            super::super::facts::FactKey::new("rule_id").expect("valid key"),
            FactValue::Text("rule-1".into()),
        );
        facts.insert(
            super::super::facts::FactKey::new("days").expect("valid key"),
            FactValue::Integer(31),
        );
        let finding = Finding::new(
            super::super::findings::FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            super::super::findings::Subject::new(
                super::super::findings::SubjectKind::Rule,
                "rule-1",
            )
            .expect("valid subject"),
            facts,
            UnixMillis(1_000),
            super::super::playbooks::PlaybookReference::new("PB-R01")
                .expect("valid playbook reference"),
        );
        let case = super::super::review::FindingCase::from_finding(finding);
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert!(errors.is_empty(), "unexpected render errors: {errors:?}");
        assert_eq!(view.title, "Unused rule");
        assert!(view.plain_words.contains("Example rule"));
        assert!(view.plain_words.contains("31 days"));
        assert_eq!(view.if_allowed_label, "If you keep it as it is");
        assert_eq!(view.if_blocked_label, "If you change or remove it");
        assert_eq!(view.if_ignored_label, "If you ignore this");
        assert!(view.steps_text.starts_with("1. "));
        assert_eq!(view.adjusts.len(), 1);
        assert_eq!(view.adjusts[0].target, "firewall_rule_editor");
        assert_eq!(
            view.adjusts[0].prefill.get("rule_id").map(String::as_str),
            Some("rule-1")
        );
        assert_eq!(
            view.adjusts[0].prefill.get("rule_name").map(String::as_str),
            Some("Example rule")
        );
        assert!(!view.adjusts[0].prefill.contains_key("days"));
        assert_eq!(
            view.adjusts[0].actions,
            vec!["disable".to_string(), "delete".to_string()]
        );
        assert!(view.adjusts[0].unavailable_reason.is_none());
        assert!(!view.plain_words.contains("AI-generated summary"));
    }

    #[test]
    fn batch3_assistant_settings_actions_render_with_deterministic_prefill() {
        let y01 = rendered_batch3_case(
            "PB-Y01",
            &[
                ("app", FactValue::Text("sample-app".into())),
                ("count", FactValue::Integer(7)),
                ("minutes", FactValue::Integer(10)),
            ],
        );
        assert_eq!(y01.adjusts.len(), 1);
        assert_eq!(y01.adjusts[0].target, "assistant_settings");
        assert_eq!(y01.adjusts[0].label, "Assistant settings");
        assert_eq!(
            y01.adjusts[0].actions,
            vec![
                "mute_application".to_string(),
                "edit_sensitivity".to_string()
            ]
        );
        assert_eq!(
            y01.adjusts[0]
                .prefill
                .get("finding_group")
                .map(String::as_str),
            Some("DNS")
        );
        assert!(y01.adjusts[0].unavailable_reason.is_none());
        let suggestion_ids = y01
            .suggestions
            .iter()
            .map(|suggestion| suggestion.id.as_str())
            .collect::<Vec<_>>();
        assert!(suggestion_ids.contains(&"mute_application"));
        assert!(suggestion_ids.contains(&"edit_sensitivity"));

        let k03 = rendered_batch3_case(
            "PB-K03",
            &[
                ("app", FactValue::Text("sample-app".into())),
                ("country", FactValue::Text("Exampleland".into())),
            ],
        );
        assert_eq!(
            k03.adjusts[0].actions,
            vec!["edit_assistant_group".to_string()]
        );
        assert_eq!(
            k03.adjusts[0].prefill.get("group").map(String::as_str),
            Some("Network")
        );

        let h02 = rendered_batch3_case(
            "PB-H02",
            &[("state", FactValue::Text("sample-state".into()))],
        );
        assert_eq!(
            h02.adjusts[0].prefill.get("group").map(String::as_str),
            Some("Hygiene")
        );
    }

    #[test]
    fn batch3_app_mute_key_filters_findings_in_review_filter() {
        let finding = Finding::new(
            super::super::findings::FindingKind::new("PB-Y01").expect("valid kind"),
            Severity::Medium,
            super::super::findings::Subject::new(
                super::super::findings::SubjectKind::App,
                "sample-app|destination.example.test",
            )
            .expect("valid subject"),
            super::super::facts::FactMap::new(),
            UnixMillis(1_000),
            super::super::playbooks::PlaybookReference::new("PB-Y01")
                .expect("valid playbook reference"),
        );
        let filtered = filter_findings_with_dismissals(
            vec![finding],
            &[],
            &BTreeSet::from(["sample-app".to_string()]),
            10_000,
        );
        assert!(filtered.visible_findings.is_empty());
        assert_eq!(filtered.suppressed_findings, 1);
    }

    #[test]
    fn assistant_settings_mute_adjust_requires_pending_confirmation_in_ui_wiring() {
        let ui_source = include_str!("../ui.rs");
        let panel_source = include_str!("../assistant_panel.rs");
        let main_source = include_str!("../main.rs");
        assert!(ui_source.contains("assistant_pending_mute_visible"));
        assert!(ui_source.contains("assistant_confirm_pending_mute();"));
        assert!(ui_source.contains("assistant_cancel_pending_mute();"));
        assert!(
            panel_source.contains("state.assistant_pending_mute_key = Some(stored_key.clone());")
        );
        assert!(panel_source.contains("handle_assistant_pending_mute_confirm"));
        assert!(
            panel_source
                .contains("confirm_assistant_app_mute(app, state, db, tx, stored_key, display);")
        );
        assert!(panel_source.contains("handle_assistant_adjust_request_with_action("));
        assert!(panel_source.contains("assistant_settings_click_actions"));
        assert!(panel_source.contains("Some(suggestion_id.as_str())"));
        assert!(panel_source.contains("assistant::store::save_app_mute(db, &mute)"));
        assert!(panel_source.contains("result.findings.retain"));
        assert!(panel_source.contains("canonical_app_mute_key(key) == stored_key"));
        assert!(main_source.contains("app.on_assistant_confirm_pending_mute({"));
        assert!(main_source.contains("app.on_assistant_cancel_pending_mute({"));
    }

    #[test]
    fn case_view_styled_fields_preserve_plain_bytes_and_link_approved_terms() {
        let mut facts = super::super::facts::FactMap::new();
        facts.insert(
            super::super::facts::FactKey::new("rule_name").expect("valid key"),
            FactValue::Text("Example [rule](https://evil.example) *injected*".into()),
        );
        facts.insert(
            super::super::facts::FactKey::new("rule_id").expect("valid key"),
            FactValue::Text("rule-1".into()),
        );
        facts.insert(
            super::super::facts::FactKey::new("days").expect("valid key"),
            FactValue::Integer(31),
        );
        let finding = Finding::new(
            super::super::findings::FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            super::super::findings::Subject::new(
                super::super::findings::SubjectKind::Rule,
                "rule-1",
            )
            .expect("valid subject"),
            facts,
            UnixMillis(1_000),
            super::super::playbooks::PlaybookReference::new("PB-R01")
                .expect("valid playbook reference"),
        );
        let case = super::super::review::FindingCase::from_finding(finding);
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert!(errors.is_empty(), "unexpected render errors: {errors:?}");
        let pairs = [
            (&view.plain_words, &view.plain_words_styled),
            (&view.why, &view.why_styled),
            (&view.if_allowed, &view.if_allowed_styled),
            (&view.if_blocked, &view.if_blocked_styled),
            (&view.if_ignored, &view.if_ignored_styled),
            (&view.steps_text, &view.steps_text_styled),
        ];
        for (plain, styled) in pairs {
            assert!(
                slint::StyledText::from_markdown(styled).is_ok(),
                "styled markdown must parse: {styled}"
            );
            assert_eq!(
                super::super::glossary::strip_glossary_markup(styled),
                *plain,
                "styled visible text must equal plain bytes: {styled}"
            );
        }
        // The substituted fact value must stay escaped plain text: every real
        // markdown link in a styled field targets the glossary scheme, never
        // the injected destination.
        for styled in [
            &view.plain_words_styled,
            &view.why_styled,
            &view.steps_text_styled,
        ] {
            assert!(!styled.contains("](https://evil.example)"));
            let mut rest = styled.as_str();
            while let Some(position) = rest.find("](") {
                rest = &rest[position + 2..];
                assert!(
                    rest.starts_with("glossary:"),
                    "non-glossary link target in {styled}"
                );
            }
        }
        for adjust in &view.adjusts {
            assert!(
                slint::StyledText::from_markdown(&adjust.instruction_styled).is_ok(),
                "adjust instruction markdown must parse: {}",
                adjust.instruction_styled
            );
            assert_eq!(
                super::super::glossary::strip_glossary_markup(&adjust.instruction_styled),
                adjust.instruction
            );
        }
        let glossary = super::super::glossary::embedded_glossary().expect("embedded glossary");
        for id in &view.glossary_term_ids {
            assert!(glossary.get(id).is_some(), "unknown glossary id {id}");
        }
    }

    #[test]
    fn toolbar_badge_source_uses_bounded_nonoverlapping_layout() {
        let ui_source = include_str!("../ui.rs");
        let button_start = ui_source
            .find("assistant_review_button := ToolbarButton")
            .expect("assistant toolbar button");
        let fragment_start = ui_source[..button_start]
            .rfind("HorizontalLayout {")
            .expect("assistant badge toolbar layout");
        let fragment_end = button_start
            + ui_source[button_start..]
                .find("toolbar_interface_button := Rectangle")
                .expect("following interface selector");
        let badge_source = &ui_source[fragment_start..fragment_end];
        assert!(badge_source.contains("spacing: 4px;"));
        assert!(
            badge_source
                .contains("if root.assistant_badge_text != \"\": badge_slot := Rectangle {")
        );
        assert!(badge_source.contains("width: badge_pill.width;"));
        assert!(badge_source.contains("x: 0px;"));
        assert!(badge_source.contains("y: 7px;"));
        assert!(badge_source.contains("root.assistant_badge_text.character-count <= 1 ? 24px"));
        assert!(badge_source.contains("assistant_badge.preferred-width + 18px"));
        assert!(
            !badge_source.contains("root.assistant_badge_text != \"\" ? badge_pill.width : 0px")
        );
        assert!(!badge_source.contains("x: assistant_review_button.width - 5px;"));
        assert!(!badge_source.contains("y: -3px;"));
    }

    #[test]
    fn review_panel_source_keeps_required_boundaries_visible() {
        let ui_source = include_str!("../ui.rs");
        let panel_source = include_str!("../assistant_review_panel.slint");
        let main_source = include_str!("../main.rs");
        let assistant_panel_source = include_str!("../assistant_panel.rs");
        let help_source = include_str!("../help_format.rs");
        let application_source = main_and_split_module_source();
        assert!(ui_source.contains("text: \"Assistant\";"));
        assert!(!ui_source.contains("text: \"AI\";"));
        assert!(
            ui_source.contains("if root.assistant_badge_text != \"\": badge_slot := Rectangle {")
        );
        assert!(ui_source.contains("text: root.assistant_badge_text;"));
        assert!(ui_source.contains("root.assistant_close();"));
        assert!(ui_source.contains("AssistantReviewPanel"));
        assert!(ui_source.contains("event.text == Key.Escape && root.assistant_review_visible"));
        assert!(ui_source.contains("\"Assistant\""));
        assert!(!panel_source.contains("LineEdit"));
        assert!(!panel_source.contains("TextEdit"));
        assert!(!panel_source.contains("AI-generated summary"));
        assert!(!panel_source.contains("plain_words_ai_generated"));
        assert!(panel_source.contains("In plain words"));
        assert!(panel_source.contains("Why it matters"));
        assert!(panel_source.contains("What you can do"));
        assert!(!panel_source.contains("Enable AI summaries"));
        assert!(panel_source.contains("Review text is deterministic, local-only"));
        assert!(panel_source.contains("the Assistant never applies a change by itself"));
        assert!(panel_source.contains("Dismiss once"));
        assert!(panel_source.contains("For 30 days"));
        assert!(panel_source.contains("Always for item"));
        assert!(panel_source.contains("👍 Helpful"));
        assert!(panel_source.contains("👎 Not helpful"));
        assert!(panel_source.contains("Feedback is local-only"));
        assert!(panel_source.contains("Suggested next step"));
        assert!(panel_source.contains(super::super::suggest::CHECK_DETAILS_FIRST_TEXT));
        assert!(panel_source.contains("suggestion_requested(index, 0)"));
        assert!(panel_source.contains("help_requested();"));
        assert!(ui_source.contains("assistant_suggestion_requested(row, option)"));
        assert!(ui_source.contains("assistant_dismiss_requested(row, scope)"));
        assert!(ui_source.contains("assistant_feedback_requested(row, vote)"));
        assert!(ui_source.contains("assistant_help_requested();"));
        assert!(main_source.contains("app.on_assistant_suggestion_requested({"));
        assert!(main_source.contains("handle_assistant_suggestion_request"));
        assert!(main_source.contains("app.on_assistant_dismiss_requested({"));
        assert!(main_source.contains("app.on_assistant_feedback_requested({"));
        assert!(main_source.contains("app.on_assistant_help_requested({"));
        assert!(panel_source.contains("AssistantGlossaryText"));
        assert!(panel_source.contains("styled-text"));
        assert!(panel_source.contains("glossary_link_activated(index, link)"));
        assert!(panel_source.contains("glossary_row_requested(index)"));
        assert!(panel_source.contains("glossary_callout_visible"));
        assert!(panel_source.contains("has_glossary"));
        assert!(ui_source.contains("assistant_glossary_link_activated(row, link)"));
        assert!(ui_source.contains("assistant_glossary_row_requested(row)"));
        assert!(main_source.contains("app.on_assistant_glossary_link_activated({"));
        assert!(main_source.contains("app.on_assistant_glossary_row_requested({"));
        assert!(main_source.contains("assistant::glossary::embedded_glossary()"));
        assert!(help_source.contains("\"Assistant help\""));
        assert!(main_source.contains("show_help_details(&app, 100, icon)"));
        assert!(main_source.contains("let tab = if app.get_assistant_review_visible()"));
        assert!(assistant_panel_source.contains("app.set_current_tab(9);"));
        assert!(
            assistant_panel_source
                .contains("app.set_assistant_empty_title_text(\"No issues found\".into());")
        );
        assert!(!ui_source.contains("assistant_enable_summaries"));
        assert!(!application_source.contains("app.on_assistant_enable_summaries({"));
    }

    #[test]
    fn font_role_parity_sources_use_validated_surface_sizes() {
        let ui_source = include_str!("../ui.rs");
        let panel_source = include_str!("../assistant_review_panel.slint");
        let firewall_source = include_str!("../firewall_tab.slint");
        let controls_source = include_str!("../controls.slint");

        let row_start = ui_source
            .find("component RowText inherits Text")
            .expect("RowText component");
        let row_fragment = &ui_source[row_start..row_start + 260];
        assert!(row_fragment.contains("font-size: 14px;"));
        let header_start = ui_source
            .find("component HeaderText inherits Text")
            .expect("HeaderText component");
        let header_fragment = &ui_source[header_start..header_start + 280];
        assert!(header_fragment.contains("font-size: 13px;"));
        assert!(ui_source.contains("text: row.label;\n                                width: 130px;\n                                color: ItSpaceTheme.foreground.transparentize(0.36);\n                                font-size: 14px;"));
        assert!(ui_source.contains("text: row.value;\n                                    horizontal-stretch: 1;\n                                    vertical-stretch: 1;\n                                    enabled: true;\n                                    font-size: 15.5px;"));
        assert!(ui_source.contains("component DetailActionButton inherits Rectangle"));
        assert!(ui_source.contains("component TableActionButton inherits Rectangle"));

        let settings_start = ui_source
            .find("component SettingsTab inherits HorizontalLayout")
            .expect("SettingsTab component");
        let settings_end = ui_source
            .find("export component AppWindow inherits Window")
            .expect("AppWindow component");
        let settings_source = &ui_source[settings_start..settings_end];
        for reduced in [
            "font-size: 9.8px",
            "font-size: 10.8px",
            "font-size: 11px",
            "font-size: 11.5px",
            "font-size: 12.5px",
        ] {
            assert!(
                !settings_source.contains(reduced),
                "Settings retains reduced size {reduced}"
            );
        }
        assert!(settings_source.contains(
            "Text { text: \"Automatic scan\"; color: ItSpaceTheme.foreground; font-size: 14px;"
        ));
        assert!(
            settings_source.contains(
                "RowText { text: row.kind; width: 76px; color: #f2555a; font-size: 14px; }"
            )
        );
        assert!(settings_source.contains("RowText { text: row.last_used; width: 124px; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 14px; }"));
        assert!(settings_source.contains(
            "HeaderText { text: \"Indicator\"; horizontal-stretch: 1; font-size: 13px; }"
        ));
        assert!(settings_source.contains("AppButton { text: \"Update\"; compact: true;"));
        assert!(settings_source.contains("AppButton { text: \"Remove\"; compact: true;"));

        assert!(panel_source.contains("component AssistantBodyText inherits Text {\n    color: ItSpaceTheme.foreground.transparentize(0.14);\n    font-size: 14px;"));
        assert!(panel_source.contains("component AssistantGlossaryText inherits StyledText {\n    default-color: ItSpaceTheme.foreground.transparentize(0.14);\n    default-font-size: 14px;"));
        assert!(panel_source.contains("text: row.title;\n                                    color: ItSpaceTheme.foreground;\n                                    font-size: 14px;"));
        assert!(panel_source.contains("text: row.context;\n                                    color: ItSpaceTheme.foreground.transparentize(0.38);\n                                    font-size: 14px;"));
        assert!(panel_source.contains(
            "font-size: 12px;\n        font-weight: 700;\n        horizontal-alignment: center;"
        ));
        assert!(!panel_source.contains("font-size: 12.5px"));

        assert!(
            firewall_source
                .contains("font-size: 14px;\n        font-weight: root.selected ? 700 : 500;")
        );
        assert!(firewall_source.contains("color: !root.enabled ? ItSpaceTheme.foreground.transparentize(0.48) : ItSpaceTheme.foreground;\n        font-size: 12px;"));
        for reduced in ["font-size: 9.8px", "font-size: 10.8px", "font-size: 12.5px"] {
            assert!(
                !firewall_source.contains(reduced),
                "Firewall retains reduced size {reduced}"
            );
        }
        for row_fragment in [
            "width: 170px; text: row.program",
            "width: 100px; text: row.user",
            "width: 86px; text: row.last_hit",
            "width: 150px; text: row.interface_zone",
            "width: 100px; text: row.expiry",
        ] {
            assert!(
                firewall_source.contains(row_fragment),
                "missing widened firewall row fragment {row_fragment}"
            );
        }
        assert!(firewall_source.contains("width: 110px; text: \"Inbound policy\""));
        assert!(firewall_source.contains("width: 112px; text: \"Prompt timeout\""));
        assert!(firewall_source.contains("width: 170px; text: \"Allowed client subnets\""));

        assert!(controls_source.contains("font-size: root.compact ? 12px : 11px;"));
    }

    #[test]
    fn ux03_spacing_alignment_sources_use_validated_rhythm() {
        let ui_source = include_str!("../ui.rs");
        let panel_source = include_str!("../assistant_review_panel.slint");

        assert!(ui_source.contains("component SettingsParagraph inherits Text {\n        color: ItSpaceTheme.foreground.transparentize(0.24);\n        font-size: 14px;\n        wrap: word-wrap;\n        line-height-factor: 1.15;"));
        let switch_start = ui_source
            .find("component NotificationSwitch inherits Rectangle")
            .expect("NotificationSwitch component");
        let switch_end = ui_source[switch_start..]
            .find("component IconTabButton")
            .map(|offset| switch_start + offset)
            .expect("NotificationSwitch end");
        let switch_source = &ui_source[switch_start..switch_end];
        assert!(switch_source.contains("width: max(320px, switch_text.preferred-width + 58px);"));
        assert!(switch_source.contains("font-size: 14px;"));
        assert!(!switch_source.contains("width: 320px;"));
        assert!(!switch_source.contains("overflow: elide;"));

        let settings_start = ui_source
            .find("component SettingsTab inherits HorizontalLayout")
            .expect("SettingsTab component");
        let settings_end = ui_source
            .find("export component AppWindow inherits Window")
            .expect("AppWindow component");
        let settings_source = &ui_source[settings_start..settings_end];
        let adblock_start = settings_source
            .find("if root.settings_category_safe == 3: VerticalLayout")
            .expect("Adblock settings category");
        let adblock_end = settings_source[adblock_start..]
            .find("if root.settings_category_safe == 4: VerticalLayout")
            .map(|offset| adblock_start + offset)
            .expect("Adblock settings category end");
        let adblock_source = &settings_source[adblock_start..adblock_end];
        let scorecard_start = settings_source
            .find("if root.settings_category_safe == 5: VerticalLayout")
            .expect("Scorecard settings category");
        let scorecard_end = settings_source[scorecard_start..]
            .find("if root.settings_category_safe == 8: VerticalLayout")
            .map(|offset| scorecard_start + offset)
            .expect("Scorecard settings category end");
        let scorecard_source = &settings_source[scorecard_start..scorecard_end];
        assert!(adblock_source.starts_with(
            "if root.settings_category_safe == 3: VerticalLayout {\n                            alignment: start;"
        ));
        assert!(scorecard_source.starts_with(
            "if root.settings_category_safe == 5: VerticalLayout {\n                            alignment: start;"
        ));
        let auto_height_panel = "Panel {\n                                VerticalLayout {\n                                    alignment: start;\n                                    padding-left: 11px;";
        assert_eq!(adblock_source.matches(auto_height_panel).count(), 4);
        assert_eq!(scorecard_source.matches(auto_height_panel).count(), 3);
        assert_eq!(
            settings_source
                .matches("VerticalLayout {\n                                        alignment: start;\n                                        spacing: 5px;")
                .count(),
            3
        );
        assert!(adblock_source.contains("height: 216px;"));
        assert!(adblock_source.contains("height: 152px;"));
        assert!(!adblock_source.contains("height: 382px;"));
        assert!(!adblock_source.contains("height: 236px;"));
        assert!(!scorecard_source.contains("height: 340px;"));
        assert!(!scorecard_source.contains("height: 470px;"));
        assert!(settings_source.contains("text: root.scorecard_learning_disclosure;"));
        assert!(settings_source.contains("text: \"Learning is off by default. When enough local history exists, baseline factors and unusualness also score destinations; until then those checks are explicitly listed as unavailable.\";"));
        assert!(
            !settings_source
                .contains("root.scorecard_learning_disclosure + \" Learning is off by default.")
        );
        assert!(settings_source.contains("text: \"Clear learned data asks for confirmation and removes learned rows, feedback decisions, scoped marks, and daily score history.\";"));
        assert!(settings_source.contains("text: \"Reset suggestions removes the local suggestion model, scoped marks, and daily score history; item decisions stay and can train the model again only if they change. Suggestions never change score or band; only explicit Looks fine/Suspicious decisions affect R02/R03.\";"));
        assert!(settings_source.contains("text: \"Tray count and notification preferences take effect immediately; notifications are advice only and repeat for the same item at most once every 24 hours.\";"));

        for fragment in [
            "padding-left: 11px;\n                                    padding-right: 14px;",
            "padding-left: 10px; padding-right: 10px; spacing: 8px;",
            "HeaderText { text: \"License\"; width: 164px; }",
            "RowText { text: row.license; width: 164px; font-size: 14px;",
            "height: row.is-header ? 32px : 36px;",
            "Text { text: \"Installed subscriptions\"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }",
            "text: \"The selected encrypted-DNS provider can see lookups.\";",
            "text: \"Certificates are verified, DoH uses HTTP/2, and plaintext fallback is off unless explicitly enabled. The optional DNS-bypass protection above is a Linux firewall rule set that refuses external DNS while this resolver owns system DNS.\";",
            "text: \"Query logs remain local.\";",
        ] {
            assert!(
                settings_source.contains(fragment),
                "missing UX03 settings fragment {fragment}"
            );
        }
        assert!(!settings_source.contains("text: \"Curated community presets. These are opt-in downloads; only StevenBlack and Phishing.Database are bundled/enabled by default. Only domain rules affect DNS in this phase; cosmetic and scriptlet rules are counted as unsupported.\";\n                                        color: ItSpaceTheme.foreground.transparentize(0.26);\n                                        font-size: 14px;\n                                        overflow: elide;"));

        assert!(panel_source.contains("component AssistantMetaText inherits Text {\n    color: ItSpaceTheme.foreground.transparentize(0.45);\n    font-size: 13px;"));
        assert!(panel_source.contains("text: root.last_review_text;\n                    color: ItSpaceTheme.foreground.transparentize(0.34);\n                    font-size: 13px;"));
        assert!(panel_source.contains("text: root.status_text;\n            color: ItSpaceTheme.foreground.transparentize(0.32);\n            font-size: 13px;"));
        assert!(panel_source.contains("text: row.context;\n                                    color: ItSpaceTheme.foreground.transparentize(0.38);\n                                    font-size: 14px;"));
        for fragment in [
            "AssistantMetaText {\n                                        text: \"Underlined terms in this finding open definitions below.\";",
            "AssistantMetaText {\n                                        text: \"Confidence describes the breadth of displayed deterministic evidence. It does not change severity, ordering, dismissal, or the approved explanation.\";",
            "AssistantMetaText {\n                                    text: \"Dismissal is stored only on this device",
            "AssistantMetaText {\n                                    text: \"Feedback is local-only. It is never uploaded and does not change rules, blocking, or future review ordering.\";",
            "AssistantMetaText {\n                                        text: \"Buttons open the existing editor only. Review the normal preview or Save/Apply control there; the Assistant never applies a change by itself.\";",
        ] {
            assert!(
                panel_source.contains(fragment),
                "missing UX03 assistant fragment {fragment}"
            );
        }
    }

    #[test]
    fn settings_category_seven_is_assistant_without_moving_existing_indexes() {
        let ui_source = include_str!("../ui.rs");
        let main_source = include_str!("../main.rs");
        let assistant_panel_source = include_str!("../assistant_panel.rs");
        let connections_source = include_str!("../connections_view.rs");
        let application_source = main_and_split_module_source();
        assert!(ui_source.contains(
            "settings_titles: [\"General\", \"Network\", \"Threat intelligence\", \"Adblock lists\", \"Data & storage\", \"Scorecard\", \"Network graph\", \"Assistant\", \"About\"]"
        ));
        assert!(ui_source.contains(
            "settings_category_safe: settings_category >= 0 && settings_category < settings_titles.length ? settings_category : 0"
        ));
        assert!(ui_source.contains("Deterministic local review"));
        assert!(ui_source.contains("if root.settings_category_safe == 7: VerticalLayout"));
        assert!(ui_source.contains("root.assistant_review_changed(value)"));
        assert!(ui_source.contains("text: \"Learn normal behaviour\";"));
        assert!(ui_source.contains("root.assistant_learn_changed(value)"));
        assert!(ui_source.contains("root.assistant_clear_learned()"));
        assert!(ui_source.contains("\"Clear learned data\""));
        assert!(ui_source.contains("root.assistant_restore_dismissed()"));
        assert!(ui_source.contains("root.assistant_reset_data()"));
        assert!(!ui_source.contains("text: \"Download model\";"));
        assert!(!ui_source.contains("text: \"Remove model\";"));
        assert!(!ui_source.contains("assistant_model_"));
        assert!(!ui_source.contains("assistant_threads_changed"));
        assert!(!ui_source.contains("assistant_idle_unload_changed"));
        assert!(main_source.contains("app.on_assistant_review_changed({"));
        assert!(!application_source.contains("app.on_assistant_model_changed({"));
        assert!(!application_source.contains("app.on_assistant_download_model({"));
        assert!(!application_source.contains("app.on_assistant_remove_model({"));
        assert!(!application_source.contains("app.on_assistant_cancel_model_download({"));
        assert!(!application_source.contains("model_package::"));
        assert!(!application_source.contains("model_helper::"));
        assert!(!application_source.contains("app.on_assistant_threads_changed({"));
        assert!(!application_source.contains("app.on_assistant_idle_unload_changed({"));
        assert!(main_source.contains("app.on_assistant_restore_dismissed({"));
        assert!(main_source.contains("app.on_assistant_reset_data({"));
        assert!(main_source.contains("app.on_assistant_learn_changed({"));
        assert!(main_source.contains("app.on_assistant_clear_learned({"));
        assert!(main_source.contains("assistant::settings::set_review_enabled(&db, enabled)"));
        assert!(
            main_source.contains("assistant::settings::set_learn_normal_enabled(&db, enabled)")
        );
        assert!(connections_source.contains("assistant::baseline::ingest("));
        assert!(
            connections_source.contains("assistant::baseline::flush_if_due(baseline_ingestor, db)")
        );
        assert!(main_source.contains("assistant::baseline::flush_on_exit("));
        assert!(main_source.contains("assistant::baseline::clear_learned_data(&db)"));
        assert!(!application_source.contains("assistant::settings::set_model_enabled"));
        assert!(ui_source.contains("root.assistant_sensitivity_selected(self.current-index)"));
        assert!(ui_source.contains("model: [\"Low\", \"Normal\", \"High\"];"));
        assert!(ui_source.contains("root.assistant_group_toggled(index, value)"));
        assert!(ui_source.contains("root.assistant_group_toggled(index + 5, value)"));
        for label in [
            "\"Rules\", \"Threats\", \"DNS\", \"Network\", \"TLS\"",
            "\"Catalog\", \"Protocol\", \"Baseline\", \"Purpose\", \"Hygiene\"",
        ] {
            assert!(ui_source.contains(label), "missing group label row {label}");
        }
        assert!(ui_source.contains("root.assistant_unmute_requested(row.app_key)"));
        assert!(ui_source.contains("text: \"Unmute\";"));
        assert!(ui_source.contains("Muted applications"));
        assert!(ui_source.contains("assistant_muted_rows.length == 0"));
        assert!(main_source.contains("app.on_assistant_sensitivity_selected({"));
        assert!(main_source.contains("app.on_assistant_group_toggled({"));
        assert!(main_source.contains("app.on_assistant_unmute_requested({"));
        assert!(main_source.contains("assistant::settings::set_sensitivity(&db, value)"));
        assert!(
            main_source
                .contains("assistant::settings::set_finding_group_enabled(&db, group, enabled)")
        );
        assert!(main_source.contains("assistant::store::delete_app_mute(&db, key)"));
        assert!(main_source.contains("refresh_assistant_muted_list(&app, &db)"));
        assert!(main_source.contains("assistant::settings::sensitivity(&db).index()"));
        assert!(main_source.contains("assistant_group_enabled_model(&db)"));
        assert!(main_source.contains("assistant::store::restore_dismissed_findings(&db)"));
        assert!(main_source.contains("assistant::store::reset_assistant_data(&db)"));
        assert!(main_source.contains("assistant::store::maintain_local_data(&db, now_unix())"));
        assert!(main_source.contains("assistant::cleanup::run_startup_cleanup(&db, &data_dir)"));
        assert!(main_source.contains("if !state.assistant_review_enabled {"));
        assert!(main_source.contains("state.assistant_throttle.clear_pending();"));
        assert!(
            assistant_panel_source
                .contains("app.set_assistant_last_review_text(\"Review is off\".into());")
        );
    }

    fn unused_rule_fixture(age_days: u64) -> snm_core::FirewallRule {
        let now_ms = now_unix_millis().max(0) as u64;
        snm_core::FirewallRule {
            id: format!("unused-{age_days}"),
            enabled: true,
            action: snm_core::RuleAction::Allow,
            direction: snm_core::RuleDirection::Outbound,
            remote_host: Some("198.51.100.10".into()),
            remote_port: Some(443),
            remote_ports: Vec::new(),
            protocol: None,
            user: Some("testuser".into()),
            interface: None,
            lifetime: snm_core::RuleLifetime::Permanent,
            priority: snm_core::RulePriority::Normal,
            group: "test-group".into(),
            note: "documented test rule".into(),
            created_unix_ms: now_ms - age_days * 24 * 60 * 60 * 1000,
            hit_count: 0,
            lifetime_hit_baseline: 0,
            last_hit_unix_ms: 0,
            ..snm_core::FirewallRule::default()
        }
    }

    fn unused_rule_review(db: &Db, age_days: u64) -> AssistantReviewResult {
        let status = quiet_firewall_status(vec![unused_rule_fixture(age_days)]);
        run_review(db, &manual_firewall_review_request(status))
    }

    #[test]
    fn sensitivity_scales_evaluator_thresholds_without_changing_facts_or_ordering() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let normal = unused_rule_review(&db, 40);
        assert!(
            normal
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R01|")),
            "a 40-day unused rule fires at the default Normal sensitivity"
        );

        let low_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_sensitivity(
            &low_db,
            super::super::settings::AssistantSensitivity::Low,
        );
        let low = unused_rule_review(&low_db, 40);
        assert!(
            !low.findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R01|")),
            "Low sensitivity doubles the no-hit threshold to 60 days, so 40 days must not fire"
        );
        assert_eq!(low.active_findings, 0);
        assert_eq!(low.total_findings, 0);

        let high_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_sensitivity(
            &high_db,
            super::super::settings::AssistantSensitivity::High,
        );
        let normal_twenty = unused_rule_review(&db, 20);
        assert!(
            !normal_twenty
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R01|")),
            "20 days without hits is below the Normal 30-day threshold"
        );
        let high_twenty = unused_rule_review(&high_db, 20);
        assert!(
            high_twenty
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R01|")),
            "High sensitivity halves the no-hit threshold to 15 days, so 20 days must fire"
        );
    }

    #[test]
    fn dt19_status_history_evaluators_emit_and_respect_group_settings_in_review() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let now = now_unix_millis();
        insert_status_history_row(
            &db,
            now - 11 * 60 * 1000,
            "firewall_enabled",
            "",
            "off",
            "observed",
            None,
        );
        insert_status_history_row(
            &db,
            now - 6 * 60 * 1000,
            "daemon_reachable",
            "",
            "fail",
            "ipc_error",
            None,
        );
        insert_status_history_row(
            &db,
            now - 60_000,
            "rule_expiry",
            "temporary-browser",
            "expired",
            "lifetime_expired",
            None,
        );
        for attempt in 1..=3 {
            insert_status_history_row(
                &db,
                now - 50_000 + attempt * 1_000,
                "list_update",
                "7",
                "fail",
                "http_status",
                Some(attempt),
            );
        }
        let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        request.adblock_status = Some(adblock_status_with_list(7, true));
        // The integration path uses an explicit uptime override so startup-grace
        // behaviour remains deterministic rather than depending on test-runner
        // wall-clock scheduling.
        let result = run_review_with_uptime(&db, &request, Some(120_000));
        let keys = store::finding_first_seen_map(&db).expect("finding state loads");
        for kind in ["PB-R09", "PB-D02"] {
            assert!(
                keys.keys()
                    .any(|key| key.as_str().starts_with(format!("{kind}|").as_str())),
                "{kind} emitted through the complete review pipeline"
            );
        }
        for kind in ["PB-R07", "PB-R08"] {
            assert!(
                keys.keys()
                    .any(|key| key.as_str().starts_with(format!("{kind}|").as_str())),
                "{kind} emitted through the complete review pipeline"
            );
        }
        assert!(
            result.errors.is_empty(),
            "review errors: {:?}",
            result.errors
        );

        let rules_off = Db::open_in_memory().expect("in-memory database opens");
        for (ts, source, state, reason) in [
            (now - 11 * 60 * 1000, "firewall_enabled", "off", "observed"),
            (now - 6 * 60 * 1000, "daemon_reachable", "fail", "ipc_error"),
            (now - 60_000, "rule_expiry", "expired", "lifetime_expired"),
        ] {
            insert_status_history_row(
                &rules_off,
                ts,
                source,
                if source == "rule_expiry" {
                    "temporary-browser"
                } else {
                    ""
                },
                state,
                reason,
                None,
            );
        }
        super::super::settings::set_finding_group_enabled(
            &rules_off,
            super::super::settings::AssistantFindingGroup::Rules,
            false,
        );
        let filtered = run_review_with_uptime(
            &rules_off,
            &manual_firewall_review_request(quiet_firewall_status(Vec::new())),
            Some(120_000),
        );
        assert_eq!(filtered.active_findings, 0);
        assert!(
            store::coverage_entries(&rules_off)
                .expect("coverage loads")
                .is_empty(),
            "disabled Rules group suppresses R07/R08/R09 before persistence"
        );

        let dns_off = Db::open_in_memory().expect("in-memory database opens");
        for attempt in 1..=3 {
            insert_status_history_row(
                &dns_off,
                now - 50_000 + attempt * 1_000,
                "list_update",
                "7",
                "fail",
                "timeout",
                Some(attempt),
            );
        }
        super::super::settings::set_finding_group_enabled(
            &dns_off,
            super::super::settings::AssistantFindingGroup::Dns,
            false,
        );
        let mut dns_request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        dns_request.adblock_status = Some(adblock_status_with_list(7, true));
        let filtered = run_review(&dns_off, &dns_request);
        assert_eq!(filtered.active_findings, 0);
        assert!(
            store::coverage_entries(&dns_off)
                .expect("coverage loads")
                .is_empty(),
            "disabled DNS group suppresses D02 before persistence"
        );
    }

    #[test]
    fn r09_dismissal_for_exact_expiry_set_is_honoured() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let now = now_unix_millis();
        for (offset, id) in [(2_000, "temporary-browser"), (1_000, "temporary-update")] {
            insert_status_history_row(
                &db,
                now - offset,
                "rule_expiry",
                id,
                "expired",
                "lifetime_expired",
                None,
            );
        }
        let first = run_review(
            &db,
            &manual_firewall_review_request(quiet_firewall_status(Vec::new())),
        );
        let key = store::finding_first_seen_map(&db)
            .expect("finding state loads")
            .keys()
            .find(|key| key.as_str().starts_with("PB-R09|"))
            .cloned()
            .expect("R09 finding key persists");
        assert!(
            first
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "the exact expiry set is initially visible"
        );
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key,
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(
            &db,
            &manual_firewall_review_request(quiet_firewall_status(Vec::new())),
        );
        assert_eq!(second.active_findings, 1);
        assert_eq!(second.total_findings, 0);
        assert_eq!(second.dismissed_findings, 1);
        assert!(second.findings.is_empty());
    }

    #[test]
    fn dt19_evaluator_dismissals_are_honoured_without_inventing_app_mutes() {
        let now = now_unix_millis();
        for kind in ["PB-R07", "PB-R08", "PB-D02"] {
            let db = Db::open_in_memory().expect("in-memory database opens");
            match kind {
                "PB-R07" => insert_status_history_row(
                    &db,
                    now - 11 * 60 * 1000,
                    "firewall_enabled",
                    "",
                    "off",
                    "observed",
                    None,
                ),
                "PB-R08" => insert_status_history_row(
                    &db,
                    now - 6 * 60 * 1000,
                    "daemon_reachable",
                    "",
                    "fail",
                    "ipc_error",
                    None,
                ),
                "PB-D02" => {
                    for attempt in 1..=3 {
                        insert_status_history_row(
                            &db,
                            now - 50_000 + attempt * 1_000,
                            "list_update",
                            "7",
                            "fail",
                            "parse",
                            Some(attempt),
                        );
                    }
                }
                _ => unreachable!("fixed DT19 kind list"),
            }
            let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
            if kind == "PB-D02" {
                request.adblock_status = Some(adblock_status_with_list(7, true));
            }
            let first = run_review_with_uptime(&db, &request, Some(120_000));
            let view = first
                .findings
                .iter()
                .find(|view| view.stable_key.starts_with(format!("{kind}|").as_str()))
                .unwrap_or_else(|| panic!("{kind} is initially visible"));
            assert!(
                view.app_mute_key.is_none() && view.app_mute_keys.is_empty(),
                "{kind} is a system/list finding and must not invent an application mute identity"
            );
            let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
                .expect("visible finding key is canonical");
            store::save_dismissal(
                &db,
                &store::AssistantDismissal {
                    finding_key: key.clone(),
                    scope: store::DismissalScope::AlwaysForItem,
                    until: None,
                },
            )
            .expect("dismissal saves");
            let second = run_review_with_uptime(&db, &request, Some(120_000));
            assert!(
                !second
                    .findings
                    .iter()
                    .any(|view| view.stable_key == key.as_str()),
                "{kind} dismissal is honoured"
            );
            assert!(
                second.dismissed_findings >= 1,
                "{kind} is counted as dismissed"
            );
        }
    }

    fn dt21_rolling_snapshot(
        count: usize,
        coverage_ms: i64,
    ) -> super::super::rolling_windows::RollingWindowsSnapshot {
        let now = now_unix_millis();
        let mut apps = BTreeMap::new();
        apps.insert(
            "example".to_string(),
            super::super::rolling_windows::RollingAppDestinationSummary {
                app_key: "example".into(),
                app_display: "Example App".into(),
                distinct_destinations: count,
                ring_entries: count,
                oldest_event_ms: Some(now - 9 * 60 * 1000),
                newest_event_ms: Some(now - 1_000),
            },
        );
        super::super::rolling_windows::RollingWindowsSnapshot {
            started_ms: Some(now - coverage_ms),
            collected_at_ms: now,
            window_covered_ms: coverage_ms.max(0) as u64,
            active_connection_overflow_recent: false,
            evicted_apps: 0,
            apps,
        }
    }

    fn dt22_query_row(name: &str, list_id: Option<u32>) -> snm_core::AdblockQueryLogEntry {
        snm_core::AdblockQueryLogEntry {
            time_unix_ms: now_unix_millis().max(0) as u64,
            name: name.into(),
            query_type: "A".into(),
            result: "blocked".into(),
            matched_pattern: Some(name.into()),
            list_id,
            client_addr: Some("127.0.0.1".into()),
            client_pid: Some(4242),
            client_process_name: Some("dns-client".into()),
            client_exe: Some("/usr/bin/dns-client".into()),
        }
    }

    fn dt26b_dns_catalog_metadata() -> super::super::facts::CatalogDnsMetadataBatch {
        super::super::facts::CatalogDnsMetadataBatch {
            apps: BTreeMap::from([(
                "sample".to_string(),
                super::super::facts::CatalogDnsAppMetadata {
                    app_key: "sample".into(),
                    process_name: "sample".into(),
                    exe: "/usr/bin/sample".into(),
                    display_name: "sample".into(),
                    catalog_matched: false,
                    catalog_entry_name: String::new(),
                    catalog_category: String::new(),
                    catalog_background_class: String::new(),
                    expected_domain_suffixes: Vec::new(),
                    expected_domain_suffixes_truncated: false,
                },
            )]),
            omitted_app_count: 0,
            lookalike_services: std::sync::Arc::new(
                super::super::dns_detectors::DnsLookAlikeServiceIndex::new(Vec::new()),
            ),
        }
    }

    fn dt26b_y01_review_request() -> AssistantReviewRequest {
        let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        let mut adblock = adblock_status_with_list(1, true);
        adblock.recent_queries = (0..20)
            .map(|index| {
                let mut row = dt22_query_row(&format!("{}{}.example", "a".repeat(58), index), None);
                row.result = "forwarded".into();
                row.client_process_name = Some("sample".into());
                row.client_exe = Some("/usr/bin/sample".into());
                row
            })
            .collect();
        request.adblock_status = Some(adblock);
        request.catalog_dns_metadata = Some(dt26b_dns_catalog_metadata());
        request
    }

    #[test]
    fn dt26b_y01_review_render_dismissal_mute_and_group_are_honoured() {
        let request = dt26b_y01_review_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-Y01|"))
            .expect("Y01 is initially visible");
        assert_eq!(
            view.plain_words,
            "sample looked up 20 different very long DNS names in the last 10 minutes."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("sample"));
        assert_eq!(view.adjusts.len(), 1);
        assert_eq!(view.adjusts[0].target, "assistant_settings");
        assert_eq!(
            view.adjusts[0].actions,
            vec![
                "mute_application".to_string(),
                "edit_sensitivity".to_string()
            ]
        );
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "Y01 exact dismissal is honoured"
        );

        let muted_db = Db::open_in_memory().expect("in-memory database opens");
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "sample".into(),
                display: "sample".into(),
                created: 1,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-Y01|")),
            "Y01 app mute is honoured"
        );

        let dns_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &dns_db,
            super::super::settings::AssistantFindingGroup::Dns,
            false,
        );
        let dns_off = run_review(&dns_db, &request);
        assert!(
            !dns_off
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-Y01|")),
            "disabled DNS group suppresses Y01 before persistence"
        );
    }

    fn dt27b_k02_review_request() -> AssistantReviewRequest {
        let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        request.live_connections = Some(super::super::facts::LiveConnectionReviewBatch {
            connections: (0..100)
                .map(|index| super::super::facts::LiveConnectionReviewRow {
                    connection_key: format!("sample-conn-{index}"),
                    app_key: "sample".into(),
                    app: "sample".into(),
                    exe: "/usr/bin/sample".into(),
                    proto: "tcp".into(),
                    destination: "192.0.2.10".into(),
                    port: 443,
                    exact_start_time_unix_ms: None,
                })
                .collect(),
            omitted_connection_count: 0,
        });
        request
    }

    #[test]
    fn dt27b_k02_review_render_dismissal_mute_and_group_are_honoured() {
        let request = dt27b_k02_review_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-K02|"))
            .expect("K02 is initially visible");
        assert_eq!(
            view.plain_words,
            "sample has 100 connections open to 192.0.2.10 at the same time."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("sample"));
        assert_eq!(view.adjusts.len(), 1);
        assert_eq!(view.adjusts[0].target, "assistant_settings");
        assert_eq!(
            view.adjusts[0].actions,
            vec!["mute_application".to_string()]
        );
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "K02 exact dismissal is honoured"
        );

        let muted_db = Db::open_in_memory().expect("in-memory database opens");
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "sample".into(),
                display: "sample".into(),
                created: 1,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-K02|")),
            "K02 app mute is honoured"
        );

        let network_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &network_db,
            super::super::settings::AssistantFindingGroup::Network,
            false,
        );
        let network_off = run_review(&network_db, &request);
        assert!(
            !network_off
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-K02|")),
            "disabled Network group suppresses K02 before persistence"
        );
    }

    fn seed_dt22_daily_counters(db: &Db, now: i64) {
        let day = super::super::daily_counters::utc_day_key(now);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_domain_daily (day,domain,total,blocked,listed) VALUES (?1,'heavy.example',600,600,600)",
                rusqlite::params![day],
            )?;
            conn.execute(
                "INSERT INTO assistant_domain_daily (day,domain,total,blocked,listed) VALUES (?1,'listed.example',4,1,4)",
                rusqlite::params![day],
            )?;
            conn.execute(
                "INSERT INTO assistant_threat_daily (day,direction,kind,list_name,subject,target,count) VALUES (?1,'out','ip','Threat List','browser','192.0.2.8',1)",
                rusqlite::params![day],
            )?;
            conn.execute(
                "INSERT INTO assistant_threat_daily (day,direction,kind,list_name,subject,target,count) VALUES (?1,'in','ip','Threat List','','198.51.100.8',3)",
                rusqlite::params![day],
            )?;
            conn.execute(
                "INSERT OR REPLACE INTO settings (key,value) VALUES (?1,?2)",
                rusqlite::params![
                    super::super::daily_counters::DAILY_COUNTER_SETTING_SINCE_MS,
                    (now - 8 * 24 * 60 * 60 * 1000).to_string()
                ],
            )?;
            Ok::<(), rusqlite::Error>(())
        })
        .expect("DT22 counter fixture inserts");
    }

    fn dt22_review_request() -> AssistantReviewRequest {
        let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        let mut adblock = adblock_status_with_list(1, true);
        adblock.recent_queries = vec![dt22_query_row("listed.example", Some(1))];
        request.adblock_status = Some(adblock);
        request
    }

    #[test]
    fn dt22_review_render_dismissal_mute_and_groups_are_honoured() {
        let now = now_unix_millis();
        let request = dt22_review_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt22_daily_counters(&db, now);
        let first = run_review(&db, &request);
        let by_kind = |kind: &str| {
            first
                .findings
                .iter()
                .find(|view| view.stable_key.starts_with(&format!("{kind}|")))
                .unwrap_or_else(|| panic!("{kind} is initially visible"))
        };
        assert_eq!(
            by_kind("PB-D03").plain_words,
            "heavy.example was blocked 600 times in 24 hours."
        );
        assert_eq!(
            by_kind("PB-T02").plain_words,
            "Your computer looked up listed.example, which is on the list List 1. This happened 4 times."
        );
        let outbound = by_kind("PB-T01");
        assert_eq!(
            outbound.plain_words,
            "browser connected to 192.0.2.8, which is on the list Threat List. This happened 1 times."
        );
        assert_eq!(outbound.app_mute_key.as_deref(), Some("browser"));
        assert_eq!(
            by_kind("PB-T10").plain_words,
            "198.51.100.8, which is on the list Threat List, tried 3 times to connect to this computer."
        );

        let key = super::super::findings::StableKey::from_canonical(outbound.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "T01 exact dismissal is honoured"
        );

        let muted_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt22_daily_counters(&muted_db, now);
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "browser".into(),
                display: "browser".into(),
                created: now / 1000,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T01|")),
            "T01 app mute is honoured"
        );

        let threats_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt22_daily_counters(&threats_db, now);
        super::super::settings::set_finding_group_enabled(
            &threats_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        let threats_off = run_review(&threats_db, &request);
        assert!(
            !threats_off
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T01|")
                    || view.stable_key.starts_with("PB-T02|")
                    || view.stable_key.starts_with("PB-T10|")),
            "disabled Threats group suppresses DT22 threat findings before persistence"
        );
        assert!(
            threats_off
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-D03|")),
            "the independent DNS group remains visible"
        );

        let dns_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt22_daily_counters(&dns_db, now);
        super::super::settings::set_finding_group_enabled(
            &dns_db,
            super::super::settings::AssistantFindingGroup::Dns,
            false,
        );
        let dns_off = run_review(&dns_db, &request);
        assert!(
            !dns_off
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-D03|")),
            "disabled DNS group suppresses D03 before persistence"
        );
    }

    fn dt23_catalog_batch() -> super::super::facts::CatalogPortMetadataBatch {
        let mut rows = BTreeMap::new();
        rows.insert(
            80,
            crate::catalog::CatalogPortMetadata {
                port: 80,
                protocols: "tcp".into(),
                purpose: "web".into(),
                cleartext: true,
                usually_internal: false,
                note: "fixture".into(),
                source_type: "fixture".into(),
                source_ref: "fixture".into(),
            },
        );
        super::super::facts::CatalogPortMetadataBatch {
            rows,
            omitted_port_count: 0,
        }
    }

    fn dt23_t09_review_request() -> AssistantReviewRequest {
        let mut item = informational_catalog_item();
        item.ports = vec![80];
        item.service = "http".into();
        item.catalog_category = String::new();
        item.catalog_entry_name = String::new();
        item.catalog_expected_domain_suffixes = Vec::new();
        item.catalog_linked_service_domain_suffixes = Default::default();
        item.catalog_protected_path = false;
        item.catalog_file_name_match = false;
        item.catalog_dual_use = false;
        item.catalog_install_folders = Vec::new();
        item.catalog_location_hint_count = 0;
        item.catalog_unresolved_location_hint_count = 0;
        let mut request = manual_catalog_review_request(item);
        request.catalog_port_metadata = Some(dt23_catalog_batch());
        request
    }

    #[test]
    fn dt23_t09_review_render_dismissal_mute_and_group_are_honoured() {
        let request = dt23_t09_review_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-T09|"))
            .expect("T09 is initially visible");
        assert_eq!(
            view.plain_words,
            "Example App is talking to cdn.example.com without encryption on port 80."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("example"));
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key,
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let dismissed = run_review(&db, &request);
        assert!(
            !dismissed
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T09|")),
            "an exact persistent dismissal hides the finding"
        );

        let muted_db = Db::open_in_memory().expect("second in-memory database opens");
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "example".into(),
                display: "Example App".into(),
                created: 1,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T09|")),
            "the exact normalized application mute hides T09"
        );

        let grouped_db = Db::open_in_memory().expect("third in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &grouped_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        let grouped = run_review(&grouped_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T09|")),
            "disabled Threats group suppresses T09 before persistence"
        );
    }

    fn dt23_missing_program_request() -> (AssistantReviewRequest, String) {
        let program_path = std::env::temp_dir()
            .join(format!(
                "snm-dt23-ui-missing-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ))
            .join("missing.app")
            .to_string_lossy()
            .into_owned();
        let mut rule = broad_allow_rule();
        rule.program = Some(program_path.clone());
        rule.remote_host = Some("example.com".into());
        rule.remote_port = Some(443);
        rule.protocol = Some("tcp".into());
        rule.user = Some("test-user".into());
        rule.program_sha256 = Some("a".repeat(64));
        rule.group = "User rules".into();
        (
            manual_firewall_review_request(quiet_firewall_status(vec![rule])),
            program_path,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn dt23_r14_review_render_dismissal_mute_and_group_are_honoured() {
        let (request, program_path) = dt23_missing_program_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-R14|"))
            .expect("R14 is initially visible");
        assert_eq!(
            view.plain_words,
            format!(
                "The rule broad-allow is for a program that cannot be found at {program_path}."
            )
        );
        let mute_key = view.app_mute_key.clone().expect("rule program identity");
        assert_eq!(
            mute_key,
            super::super::mute::canonical_app_mute_key(&program_path)
        );
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key,
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let dismissed = run_review(&db, &request);
        assert!(
            !dismissed
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R14|")),
            "an exact persistent dismissal hides R14"
        );

        let muted_db = Db::open_in_memory().expect("second in-memory database opens");
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: mute_key,
                display: "missing.app".into(),
                created: 1,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R14|")),
            "the exact normalized program mute hides R14"
        );

        let grouped_db = Db::open_in_memory().expect("third in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &grouped_db,
            super::super::settings::AssistantFindingGroup::Rules,
            false,
        );
        let grouped = run_review(&grouped_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R14|")),
            "disabled Rules group suppresses R14 before persistence"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    #[test]
    fn dt23_r14_is_unavailable_on_unsupported_platforms() {
        let (request, _) = dt23_missing_program_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        let result = run_review(&db, &request);
        assert!(
            !result
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-R14|")),
            "unsupported platforms must not guess fixed-local filesystem evidence"
        );
    }

    fn dt23_t12_review_request() -> AssistantReviewRequest {
        let mut item = informational_catalog_item();
        item.catalog_category = String::new();
        item.catalog_entry_name = String::new();
        item.catalog_expected_domain_suffixes = Vec::new();
        item.catalog_linked_service_domain_suffixes = Default::default();
        item.catalog_protected_path = false;
        item.catalog_file_name_match = false;
        item.catalog_dual_use = false;
        item.catalog_install_folders = Vec::new();
        item.catalog_location_hint_count = 0;
        item.catalog_unresolved_location_hint_count = 0;
        item.result.attention_score = 70;
        item.result.band = crate::scorecard::ScoreBand::Review;
        let current_day = now_unix_millis().div_euclid(24 * 60 * 60 * 1000);
        item.history = vec![crate::scorecard::ScoreHistoryPoint {
            day: current_day - 3,
            score: 20,
            band: crate::scorecard::ScoreBand::Low,
        }];
        manual_catalog_review_request(item)
    }

    #[test]
    fn dt23_t12_review_render_dismissal_mute_and_group_are_honoured() {
        let request = dt23_t12_review_request();
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-T12|"))
            .expect("T12 is initially visible");
        assert_eq!(
            view.plain_words,
            "The score of Example App to cdn.example.com went from 20 to 70."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("example"));
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key,
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let dismissed = run_review(&db, &request);
        assert!(
            !dismissed
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T12|")),
            "an exact persistent dismissal hides T12"
        );

        let muted_db = Db::open_in_memory().expect("second in-memory database opens");
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "example".into(),
                display: "Example App".into(),
                created: 1,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T12|")),
            "the exact normalized application mute hides T12"
        );

        let grouped_db = Db::open_in_memory().expect("third in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &grouped_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        let grouped = run_review(&grouped_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T12|")),
            "disabled Threats group suppresses T12 before persistence"
        );
    }

    fn dt21_review_request(count: usize) -> AssistantReviewRequest {
        let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        request.rolling_windows = Some(dt21_rolling_snapshot(count, 10 * 60 * 1000));
        request
    }

    #[test]
    fn dt20_t05_review_render_dismissal_mute_and_group_are_honoured() {
        let now = now_unix_millis();
        let first_seen = now - 60 * 60 * 1000;
        let request = dt20_review_request(dt20_network_item(5900));
        let db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt20_network_history(&db, now, first_seen, 5900, first_seen, 1);
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-T05|"))
            .expect("T05 is initially visible");
        assert_eq!(
            view.plain_words,
            "Example App connected to endpoint.example.test for the first time."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("example"));
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "T05 exact dismissal is honoured"
        );

        let muted_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt20_network_history(&muted_db, now, first_seen, 5900, first_seen, 1);
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "example".into(),
                display: "Example App".into(),
                created: now / 1000,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T05|")),
            "T05 app mute is honoured"
        );

        let grouped_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt20_network_history(&grouped_db, now, first_seen, 5900, first_seen, 1);
        super::super::settings::set_finding_group_enabled(
            &grouped_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        let grouped = run_review(&grouped_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T05|")),
            "disabled Threats group suppresses T05 before persistence"
        );
        assert!(
            store::coverage_entries(&grouped_db)
                .expect("coverage loads")
                .is_empty(),
            "disabled T05 records no coverage observation"
        );
    }

    #[test]
    fn dt21_t07_review_render_dismissal_mute_and_group_are_honoured() {
        let request = dt21_review_request(40);
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-T07|"))
            .expect("T07 is initially visible");
        assert_eq!(
            view.plain_words,
            "Example App contacted 40 different hosts in 10 minutes."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("example"));
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "T07 exact dismissal is honoured"
        );

        let muted_db = Db::open_in_memory().expect("in-memory database opens");
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "example".into(),
                display: "Example App".into(),
                created: now_unix_millis() / 1000,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T07|")),
            "T07 app mute is honoured"
        );

        let grouped_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &grouped_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        let grouped = run_review(&grouped_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T07|")),
            "disabled Threats group suppresses T07 before persistence"
        );
        assert!(
            store::coverage_entries(&grouped_db)
                .expect("coverage loads")
                .is_empty(),
            "disabled T07 records no coverage observation"
        );
    }

    #[test]
    fn dt20_t06_review_render_dismissal_mute_and_group_are_honoured() {
        let now = now_unix_millis();
        let app_first_seen = now - 80 * 24 * 60 * 60 * 1000;
        let port_first_seen = now - 70 * 24 * 60 * 60 * 1000;
        let mut request = dt20_review_request(dt20_network_item(5900));
        let db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt20_network_history(&db, now, app_first_seen, 5900, port_first_seen, 2);
        let without_runtime_reuse = run_review(&db, &request);
        assert!(
            !without_runtime_reuse
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T06|")),
            "the old port alone does not fire without runtime reuse evidence"
        );
        request.network_history_port_reuse_observations.insert(
            ("example".into(), "tcp".into(), 5900),
            super::super::network_history::NetworkHistoryPortReuse {
                prior_last_seen_ms: now - 31 * 24 * 60 * 60 * 1000,
                reused_first_seen_ms: now - 1000,
            },
        );
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-T06|"))
            .expect("T06 is initially visible");
        assert_eq!(
            view.plain_words,
            "Example App connected to endpoint.example.test on port 5900, which is not a common port."
        );
        assert_eq!(view.app_mute_key.as_deref(), Some("example"));
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible finding key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "T06 exact dismissal is honoured"
        );

        let muted_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt20_network_history(&muted_db, now, app_first_seen, 5900, port_first_seen, 2);
        store::save_app_mute(
            &muted_db,
            &store::AssistantAppMute {
                app_key: "example".into(),
                display: "Example App".into(),
                created: now / 1000,
            },
        )
        .expect("app mute saves");
        let muted = run_review(&muted_db, &request);
        assert!(
            !muted
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T06|")),
            "T06 app mute is honoured"
        );

        let grouped_db = Db::open_in_memory().expect("in-memory database opens");
        seed_dt20_network_history(&grouped_db, now, app_first_seen, 5900, port_first_seen, 2);
        super::super::settings::set_finding_group_enabled(
            &grouped_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        let grouped = run_review(&grouped_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-T06|")),
            "disabled Threats group suppresses T06 before persistence"
        );
        assert!(
            store::coverage_entries(&grouped_db)
                .expect("coverage loads")
                .is_empty(),
            "disabled T06 records no coverage observation"
        );
    }

    #[test]
    fn finding_group_checkbox_filters_evaluator_emission_before_persistence() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let (program_path, fixture_root) = present_risky_program("group-filter");
        let mut rule = broad_allow_rule();
        rule.program = Some(program_path);
        rule.program_sha256 = Some("a".repeat(64));
        let status = quiet_firewall_status(vec![rule]);
        let baseline = run_review(&db, &manual_firewall_review_request(status.clone()));
        assert_eq!(baseline.active_findings, 1);
        assert!(
            store::finding_first_seen_map(&db)
                .expect("first-seen state loads")
                .keys()
                .any(|key| key.as_str().starts_with("PB-R37|")),
            "the enabled group persists first-seen state normally"
        );

        let filtered_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &filtered_db,
            super::super::settings::AssistantFindingGroup::Rules,
            false,
        );
        let filtered = run_review(
            &filtered_db,
            &manual_firewall_review_request(status.clone()),
        );
        assert_eq!(
            filtered.active_findings, 0,
            "a disabled group is not emitted at all, even before dismissal filtering"
        );
        assert_eq!(filtered.total_findings, 0);
        assert_eq!(filtered.dismissed_findings, 0);
        assert!(
            store::finding_first_seen_map(&filtered_db)
                .expect("first-seen state loads")
                .is_empty(),
            "emission-filtered kinds persist no first-seen state"
        );
        assert!(
            store::coverage_entries(&filtered_db)
                .expect("coverage loads")
                .is_empty(),
            "emission-filtered kinds record no coverage observations"
        );

        super::super::settings::set_finding_group_enabled(
            &filtered_db,
            super::super::settings::AssistantFindingGroup::Threats,
            false,
        );
        super::super::settings::set_finding_group_enabled(
            &filtered_db,
            super::super::settings::AssistantFindingGroup::Rules,
            true,
        );
        let unrelated_group = run_review(&filtered_db, &manual_firewall_review_request(status));
        assert_eq!(
            unrelated_group.active_findings, 1,
            "disabling an unrelated group leaves Rules findings untouched"
        );
        let _ = std::fs::remove_dir_all(fixture_root);
    }

    #[test]
    fn catalog_informational_cards_obey_sensitivity_and_group_before_persistence() {
        let normal_db = Db::open_in_memory().expect("in-memory database opens");
        let normal = run_review(
            &normal_db,
            &manual_catalog_review_request(informational_catalog_item()),
        );
        for kind in ["PB-C04", "PB-C05"] {
            assert!(
                store::finding_first_seen_map(&normal_db)
                    .expect("first-seen state loads")
                    .keys()
                    .any(|key| key.as_str().starts_with(format!("{kind}|").as_str())),
                "{kind} is emitted at Normal sensitivity"
            );
        }
        assert_eq!(normal.active_findings, 2);

        let low_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_sensitivity(
            &low_db,
            super::super::settings::AssistantSensitivity::Low,
        );
        let low = run_review(
            &low_db,
            &manual_catalog_review_request(informational_catalog_item()),
        );
        assert_eq!(
            low.active_findings, 0,
            "PB-C04/PB-C05 are fixed informational cards hidden at Low sensitivity"
        );
        assert!(
            store::coverage_entries(&low_db)
                .expect("coverage loads")
                .is_empty()
        );
        assert!(
            store::finding_first_seen_map(&low_db)
                .expect("first-seen state loads")
                .is_empty()
        );

        let disabled_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &disabled_db,
            super::super::settings::AssistantFindingGroup::Catalog,
            false,
        );
        let disabled = run_review(
            &disabled_db,
            &manual_catalog_review_request(informational_catalog_item()),
        );
        assert_eq!(disabled.active_findings, 0);
        assert!(
            store::coverage_entries(&disabled_db)
                .expect("coverage loads")
                .is_empty()
        );
        assert!(
            store::finding_first_seen_map(&disabled_db)
                .expect("first-seen state loads")
                .is_empty()
        );
    }

    #[test]
    fn completed_review_item_index_counts_case_findings_and_targets_the_presented_case() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let item = informational_catalog_item();
        let item_key = item.item_key.clone();
        let result = run_review(&db, &manual_catalog_review_request(item));
        let summary = result
            .item_findings
            .get(&item_key)
            .expect("latest completed review indexes the scorecard item");
        assert_eq!(summary.count, 2);
        assert_eq!(
            summary.max_severity,
            crate::assistant::findings::Severity::Low
        );

        let target = result
            .findings
            .iter()
            .find(|finding| finding.stable_key == summary.first_case_id)
            .expect("the details button target is the presented merged case");
        assert_eq!(target.finding_keys.len(), summary.count);
        assert_eq!(target.severity_label, "Low");
    }

    #[test]
    fn baseline_file_change_card_uses_persisted_ready_baseline_and_group_before_persistence() {
        fn purposeless_item() -> ScoredItem {
            let mut item = informational_catalog_item();
            item.item_key = "example|update.example.com".into();
            item.host_key = "update.example.com".into();
            item.destination = "update.example.com".into();
            item.catalog_category = "productivity".into();
            item.catalog_entry_name = String::new();
            item.catalog_expected_domain_suffixes = Vec::new();
            item.catalog_linked_service_domain_suffixes = Default::default();
            item.catalog_dual_use = false;
            item.catalog_install_folders = Vec::new();
            item.catalog_location_hint_count = 0;
            item.active_now = false;
            item.active_leaves_computer = false;
            item.active_outbound_initiation_observed = false;
            item
        }

        fn seed_file_change_baseline(db: &Db) {
            let now = now_unix_millis() / 1000;
            db.with_connection(|conn| {
                conn.execute(
                    "INSERT INTO assistant_baseline_apps
                     (app_key,first_seen,last_seen,total_connections,exe_path,file_size,file_modified_ns,file_observed,file_change_conn_key,file_change_item_key,file_change_previous_size,file_change_previous_modified_ns,file_change_detected)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                    rusqlite::params![
                        "example",
                        now - 8 * 24 * 3600,
                        now,
                        200_i64,
                        "/opt/example/bin/example",
                        101_i64,
                        2_000_i64,
                        now,
                        "proving-connection",
                        "example|update.example.com",
                        100_i64,
                        1_000_i64,
                        now - 10,
                    ],
                )
            })
            .expect("baseline row inserts");
        }

        let normal_db = Db::open_in_memory().expect("in-memory database opens");
        seed_file_change_baseline(&normal_db);
        let normal = run_review(
            &normal_db,
            &manual_catalog_review_request(purposeless_item()),
        );
        assert_eq!(normal.active_findings, 1);
        assert!(
            store::finding_first_seen_map(&normal_db)
                .expect("first-seen state loads")
                .keys()
                .any(|key| key.as_str().starts_with("PB-B04|")),
            "PB-B04 is emitted for the exact proving scorecard item"
        );

        for (learning_enabled, baseline_group_enabled, label) in [
            (false, true, "learning off"),
            (true, false, "baseline group disabled"),
        ] {
            let db = Db::open_in_memory().expect("in-memory database opens");
            seed_file_change_baseline(&db);
            if !learning_enabled {
                super::super::settings::set_learn_normal_enabled(&db, false);
            }
            if !baseline_group_enabled {
                super::super::settings::set_finding_group_enabled(
                    &db,
                    super::super::settings::AssistantFindingGroup::Baseline,
                    false,
                );
            }
            let review = run_review(&db, &manual_catalog_review_request(purposeless_item()));
            assert_eq!(review.active_findings, 0, "PB-B04 suppressed when {label}");
            assert!(
                store::coverage_entries(&db)
                    .expect("coverage loads")
                    .is_empty(),
                "suppressed PB-B04 records no coverage when {label}"
            );
            assert!(
                store::finding_first_seen_map(&db)
                    .expect("first-seen state loads")
                    .is_empty(),
                "suppressed PB-B04 persists no first-seen state when {label}"
            );
        }
    }

    #[test]
    fn purpose_informational_cards_obey_sensitivity_and_group_before_persistence() {
        let mut item = informational_catalog_item();
        item.item_key = "example|update.example.com".into();
        item.host_key = "update.example.com".into();
        item.destination = "update.example.com".into();
        item.catalog_category = "productivity".into();
        item.catalog_entry_name = String::new();
        item.catalog_expected_domain_suffixes = Vec::new();
        item.catalog_linked_service_domain_suffixes = Default::default();
        item.catalog_dual_use = false;
        item.catalog_install_folders = Vec::new();
        item.catalog_location_hint_count = 0;
        item.active_now = false;
        item.active_leaves_computer = false;
        item.active_outbound_initiation_observed = false;
        item.catalog_domain_purpose_tags = vec![crate::catalog::CatalogDomainPurposeTag {
            domain_suffix: "example.com".into(),
            purpose: "update".into(),
            source_type: "test".into(),
            source_ref: "fixture".into(),
        }];

        let normal_db = Db::open_in_memory().expect("in-memory database opens");
        let normal = run_review(&normal_db, &manual_catalog_review_request(item.clone()));
        assert_eq!(normal.active_findings, 1);
        assert!(
            store::finding_first_seen_map(&normal_db)
                .expect("first-seen state loads")
                .keys()
                .any(|key| key.as_str().starts_with("PB-U01|")),
            "PB-U01 is emitted at Normal sensitivity"
        );

        let low_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_sensitivity(
            &low_db,
            super::super::settings::AssistantSensitivity::Low,
        );
        let low = run_review(&low_db, &manual_catalog_review_request(item.clone()));
        assert_eq!(
            low.active_findings, 0,
            "PB-U cards are fixed informational cards hidden at Low sensitivity"
        );
        assert!(
            store::coverage_entries(&low_db)
                .expect("coverage loads")
                .is_empty()
        );
        assert!(
            store::finding_first_seen_map(&low_db)
                .expect("first-seen state loads")
                .is_empty()
        );

        let disabled_db = Db::open_in_memory().expect("in-memory database opens");
        super::super::settings::set_finding_group_enabled(
            &disabled_db,
            super::super::settings::AssistantFindingGroup::Purpose,
            false,
        );
        let disabled = run_review(&disabled_db, &manual_catalog_review_request(item));
        assert_eq!(disabled.active_findings, 0);
        assert!(
            store::coverage_entries(&disabled_db)
                .expect("coverage loads")
                .is_empty()
        );
        assert!(
            store::finding_first_seen_map(&disabled_db)
                .expect("first-seen state loads")
                .is_empty()
        );
    }

    fn dt28b_app_health_request(trigger: AssistantReviewTrigger) -> AssistantReviewRequest {
        let mut request = manual_firewall_review_request(quiet_firewall_status(Vec::new()));
        request.trigger = trigger;
        request.app_health = Some(AssistantAppHealthRequest {
            capture: super::super::facts::CaptureHealthEvidence {
                capture_available: Some(true),
                kernel_dropped_packets: Some(0),
                interface_dropped_packets: Some(0),
            },
            geoip_database_path: None,
            scan_in_progress: false,
            scorecard_in_progress: false,
        });
        request
    }

    fn integrity_check_row_count(db: &Db) -> i64 {
        db.with_connection(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM assistant_status_history
                 WHERE source='integrity_check' AND subject='app'",
                [],
                |row| row.get(0),
            )
        })
        .expect("integrity row count loads")
    }

    #[test]
    fn dt28b_h01_h02_render_dismissal_and_hygiene_exceptions_are_honoured() {
        let request = dt28b_app_health_request(AssistantReviewTrigger::Manual);
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first = run_review(&db, &request);
        let view = first
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-H02|"))
            .expect("H02 missing-GeoIP finding renders");
        assert_eq!(view.title, "Location data is missing or old");
        assert_eq!(view.plain_words, "The location database is missing.");
        assert_eq!(view.app_mute_key, None);
        assert_eq!(view.adjusts.len(), 1);
        assert_eq!(
            view.adjusts[0].prefill.get("group").map(String::as_str),
            Some("Hygiene")
        );
        let key = super::super::findings::StableKey::from_canonical(view.stable_key.clone())
            .expect("visible H02 key is canonical");
        store::save_dismissal(
            &db,
            &store::AssistantDismissal {
                finding_key: key.clone(),
                scope: store::DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("H02 dismissal saves");
        let second = run_review(&db, &request);
        assert!(
            !second
                .findings
                .iter()
                .any(|view| view.stable_key == key.as_str()),
            "H02 exact dismissal is honoured"
        );

        let hygiene_db = Db::open_in_memory().expect("hygiene database opens");
        super::super::settings::set_finding_group_enabled(
            &hygiene_db,
            super::super::settings::AssistantFindingGroup::Hygiene,
            false,
        );
        let grouped = run_review(&hygiene_db, &request);
        assert!(
            !grouped
                .findings
                .iter()
                .any(|view| view.stable_key.starts_with("PB-H02|")),
            "H02 remains controlled by the Hygiene group"
        );

        let mut capture_request = dt28b_app_health_request(AssistantReviewTrigger::Manual);
        if let Some(app_health) = capture_request.app_health.as_mut() {
            app_health.capture.capture_available = Some(false);
        }
        let always_db = Db::open_in_memory().expect("always-shown database opens");
        super::super::settings::set_finding_group_enabled(
            &always_db,
            super::super::settings::AssistantFindingGroup::Hygiene,
            false,
        );
        let always = run_review(&always_db, &capture_request);
        let h01 = always
            .findings
            .iter()
            .find(|view| view.stable_key.starts_with("PB-H01|"))
            .expect("H01 is always shown even with Hygiene off");
        assert_eq!(
            h01.plain_words,
            "The app cannot see all network traffic. Packet capture is not available."
        );
    }

    #[test]
    fn dt28b_review_worker_integrity_check_is_event_idle_and_weekly() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut request = dt28b_app_health_request(AssistantReviewTrigger::Startup);
        let startup = run_review(&db, &request);
        assert!(
            startup.errors.is_empty(),
            "startup review errors: {:?}",
            startup.errors
        );
        assert_eq!(integrity_check_row_count(&db), 0, "startup never checks");

        request.trigger = AssistantReviewTrigger::Manual;
        let first = run_review(&db, &request);
        assert!(
            first.errors.is_empty(),
            "manual review errors: {:?}",
            first.errors
        );
        assert_eq!(integrity_check_row_count(&db), 1, "idle event checks once");
        let second = run_review(&db, &request);
        assert_eq!(
            integrity_check_row_count(&db),
            1,
            "the fresh pass row suppresses another check"
        );
        assert!(
            second.errors.is_empty(),
            "second review errors: {:?}",
            second.errors
        );

        let busy_db = Db::open_in_memory().expect("busy database opens");
        let mut busy_request = dt28b_app_health_request(AssistantReviewTrigger::Manual);
        if let Some(app_health) = busy_request.app_health.as_mut() {
            app_health.scan_in_progress = true;
        }
        let busy = run_review(&busy_db, &busy_request);
        assert_eq!(
            integrity_check_row_count(&busy_db),
            0,
            "an active scan suppresses the check"
        );
        assert!(
            busy.errors.is_empty(),
            "busy review errors: {:?}",
            busy.errors
        );
    }

    #[test]
    fn missing_card_variables_are_reported_without_hiding_the_finding() {
        let finding = Finding::new(
            super::super::findings::FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            super::super::findings::Subject::new(
                super::super::findings::SubjectKind::Rule,
                "rule-1",
            )
            .expect("valid subject"),
            super::super::facts::FactMap::new(),
            UnixMillis(1_000),
            super::super::playbooks::PlaybookReference::new("PB-R01")
                .expect("valid playbook reference"),
        );
        let case = super::super::review::FindingCase::from_finding(finding);
        let mut errors = Vec::new();
        let view = render_case_view(
            &case,
            embedded_playbooks().expect("embedded playbooks"),
            &BTreeMap::new(),
            &mut errors,
            PlaybookPlatform::Linux,
        );
        assert_eq!(view.title, "PB-R01");
        assert!(view.plain_words.contains("could not be rendered"));
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("missing fact values"));
    }
}
