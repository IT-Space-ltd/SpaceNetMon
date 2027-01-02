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
#[path = "../../../../tests/unit/snm-app/assistant/ui_glue.rs"]
mod tests;
