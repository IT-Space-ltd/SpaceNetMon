use crate::capture::SharedCaptureState;
use crate::catalog::Catalog;
use crate::catalog_install::{current_catalog_os, prepare_install_folder_hints};
use crate::db::Db;
use crate::geo::GeoResolver;
use crate::models::Connection;
use crate::security::BlacklistMatcher;
use crossbeam_channel::{Receiver, Sender, bounded};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use super::assistant_links::{ASSISTANT_LINK_HELP, ASSISTANT_LINK_HELP_LABEL};
use super::context::{
    CatalogConfidence, ConnectionObservation, ItemContext, Prefetch, build_item_contexts,
};
use super::context_lines::{
    CONTEXT_HELP_LABEL_KEY, CONTEXT_HELP_TEXT_KEY, CONTEXT_LINES_NOTE, CONTEXT_SECTION_TITLE,
    ContextFacts, MAX_CONTEXT_LINES, context_lines, expected_destination_fact, install_folder_fact,
    program_file_changed_fact, scorecard_context_text,
};
use super::factors::{factor_title, malware_port_description};
use super::history::{ScoreHistoryPoint, history_day_label, load_histories, trend_summary};
use super::model::{
    PreferenceFeatures, insufficient_suggestion, preference_features, suggestion_text,
};
use super::rollup::{
    APP_SUMMARY_LABEL_KEY, APP_SUMMARY_VALUE_KEY, AppRollup, AppRollupInput, ROLLUP_HELP_TEXT,
    ROLLUP_HELP_TITLE, app_rollups, is_new_within_days, scorecard_rollup_text,
};
use super::score::{ScoreBand, ScoreResult, score_item};
use super::score_changes::{
    SCORE_CHANGES_SECTION_TITLE_KEY, score_change_lines, score_change_text,
};
use super::store::{self, PreferenceModelState};
use super::{Baseline, LEARNING_MIN_CONNECTIONS, LEARNING_MIN_DAYS, text};

pub const MAX_SCORECARD_ROWS: usize = 1000;
pub const SCORECARD_TAB_ID: i32 = 10;

#[derive(Clone, Debug)]
pub struct ScoredItem {
    pub item_key: String,
    pub app_key: String,
    pub host_key: String,
    pub app_name: String,
    pub exe: String,
    pub destination: String,
    pub remote_ip: String,
    pub proto: String,
    pub ports: Vec<u16>,
    pub country: String,
    pub asn: String,
    pub service: String,
    /// Offline catalog category copied as Assistant suggestion-ordering
    /// metadata only. It is not used by scoring or enforcement.
    pub catalog_category: String,
    /// Canonical catalog entry key copied as Assistant review metadata only.
    /// Empty means the lightweight catalog identity path found no entry.
    pub catalog_entry_name: String,
    /// Schema-3/4/5 expected-domain suffixes copied solely so deterministic
    /// Assistant evaluators can apply their documented suppression condition.
    /// They are copied after scoring, are not represented in ItemContext, and
    /// must never become score, firewall, automatic-rule, or default-decision input.
    pub catalog_expected_domain_suffixes: Vec<String>,
    /// CAT01 process-to-cloud-service relation suffixes copied solely so the
    /// deterministic PB-C01/PB-C06 evaluators can apply their suppress-only
    /// linked-domain condition. They are copied after scoring, shared per
    /// catalog entry because some offline service entries have many suffixes,
    /// are not represented in ItemContext, and must never become
    /// score, firewall, automatic-rule, or default-decision input.
    pub catalog_linked_service_domain_suffixes: Arc<Vec<String>>,
    pub catalog_protected_path: bool,
    /// Strict executable-file-name identifier evidence for PB-C03. This is
    /// copied after scoring and deliberately excludes aliases, bundle IDs,
    /// service identifiers, and protected-path matches.
    pub catalog_file_name_match: bool,
    /// Additional schema-3/4/5 explanatory facts copied after scoring for the
    /// deterministic Assistant catalog cards. They are display/review metadata
    /// only and must never enter ItemContext, preference features, score
    /// weights, firewall decisions, automatic rules, or default decisions.
    pub catalog_dual_use: bool,
    pub catalog_install_folders: Vec<String>,
    pub catalog_location_hint_count: usize,
    pub catalog_unresolved_location_hint_count: usize,
    /// Schema-controlled background/interaction class copied after scoring as
    /// Assistant/display metadata only. Empty means no sourced fact exists.
    pub catalog_background_class: String,
    /// Domain-purpose tags copied after scoring from the read-only offline
    /// catalog for this item's destination. They are Assistant/display metadata
    /// only and must never enter ItemContext, preference features, weights,
    /// firewall decisions, automatic rules, or default decisions.
    pub catalog_domain_purpose_tags: Vec<crate::catalog::CatalogDomainPurposeTag>,
    /// Whether at least one row for this scorecard item was present in the
    /// live socket-table snapshot submitted to the worker. This is copied
    /// after scoring as Assistant review metadata only.
    pub active_now: bool,
    /// Whether at least one live row has a remote endpoint outside this
    /// computer. Loopback, endpoint-less listener rows, and exact local
    /// interface addresses do not count; private LAN addresses do count
    /// because they do not stay on this computer. This shape does not prove
    /// connection direction or initiation. Copied only after scoring.
    pub active_leaves_computer: bool,
    /// Positive-only outbound-initiation evidence for at least one live
    /// off-computer row. The GUI marks a connection only after observing its
    /// TCP SYN_SENT state and keeps that mark only while the row remains
    /// active; already-established rows at application startup and rows whose
    /// transient SYN_SENT state was missed remain false rather than guessed.
    /// Copied only after scoring as Assistant review metadata.
    pub active_outbound_initiation_observed: bool,
    /// Whether every aggregated row for this item is local. This mirrors the
    /// already-existing scorecard evidence as review metadata; it is not a new
    /// score or enforcement input.
    pub is_local: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    pub conn: Connection,
    pub result: ScoreResult,
    pub learning_status: String,
    pub decision: i32,
    pub decision_source: Option<store::ScorecardFeedbackSource>,
    /// Exact detail-panel explanation when a scoped looks-fine mark exists but
    /// is deliberately not applied because S01/S02 evidence is active.
    pub mark_not_applied_text: String,
    pub suggestion: String,
    pub features: PreferenceFeatures,
    /// Compact display-only context derived strictly after scoring. It is not
    /// part of the score result and is never fed back into scoring,
    /// preference features, firewall decisions, automatic rules, or defaults.
    pub context_facts: ContextFacts,
    pub history: Vec<ScoreHistoryPoint>,
}

impl ScoredItem {
    pub fn band_index(&self) -> i32 {
        band_index(self.result.band)
    }

    pub fn main_reason(&self) -> String {
        self.result
            .hits
            .first()
            .map(|hit| hit.text.clone())
            .unwrap_or_else(|| "No elevated rule reasons; worth only routine awareness".into())
    }
}

#[derive(Clone, Debug)]
pub struct LiveScorecardConnection {
    pub conn: Connection,
    pub first_seen: i64,
    pub last_seen: i64,
    /// True only when the current live row was positively observed in TCP
    /// SYN_SENT during this continuous row lifetime. This is deliberately not
    /// a direction inference for established sockets.
    pub outbound_initiation_observed: bool,
}

#[derive(Clone)]
pub struct ScorecardRunRequest {
    pub run_id: u64,
    pub cutoff_unix: i64,
    pub now_unix: i64,
    pub live_connections: Vec<LiveScorecardConnection>,
    pub blacklist: SharedBlacklistMatcher,
    pub geo: Arc<GeoResolver>,
    pub resort: bool,
    /// One-shot bounded cache/resource warm-up control message. It loads the
    /// worker-local catalog and read-only scoring inputs but deliberately does
    /// not produce a result, score an item, or mark a run in flight.
    pub warmup_only: bool,
}

#[derive(Clone, Debug)]
pub struct ScorecardRunResult {
    pub run_id: u64,
    pub items: Vec<ScoredItem>,
    pub low_count: usize,
    pub review_count: usize,
    pub high_count: usize,
    pub learning_enabled: bool,
    pub learning_status: String,
    pub generated_at: i64,
    pub resort: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreSort {
    Score,
    Name,
    LastSeen,
    Newest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresentationMode {
    Applications,
    Destinations,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreRowData {
    pub item_key: String,
    pub source_item_index: usize,
    pub score: i32,
    pub band: i32,
    pub app: String,
    pub destination: String,
    pub reason: String,
    pub unusual: String,
    pub suggestion: String,
    pub decided: i32,
    pub review_text: String,
    pub is_new: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreDetailRow {
    pub is_section: bool,
    pub label: String,
    pub value: String,
    pub history: Vec<ScoreHistoryPoint>,
}

pub fn band_index(band: ScoreBand) -> i32 {
    match band {
        ScoreBand::Low => 0,
        ScoreBand::Review => 1,
        ScoreBand::HighAttention => 2,
    }
}

pub fn item_key_for_connection(conn: &Connection) -> Option<String> {
    if conn.remote_port == 0 || conn.state.eq_ignore_ascii_case("LISTEN") {
        return None;
    }
    let app_key = store::app_key(conn);
    let host_key = store::destination_key(conn)?;
    (!app_key.is_empty()).then(|| format!("{app_key}|{host_key}"))
}

fn sorted_items(mut items: Vec<ScoredItem>, sort: ScoreSort) -> Vec<ScoredItem> {
    match sort {
        ScoreSort::Score => items.sort_by(|a, b| {
            b.result
                .attention_score
                .cmp(&a.result.attention_score)
                .then_with(|| a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()))
                .then_with(|| {
                    a.destination
                        .to_lowercase()
                        .cmp(&b.destination.to_lowercase())
                })
                .then_with(|| a.item_key.cmp(&b.item_key))
        }),
        ScoreSort::Name => items.sort_by(|a, b| {
            a.app_name
                .to_lowercase()
                .cmp(&b.app_name.to_lowercase())
                .then_with(|| {
                    a.destination
                        .to_lowercase()
                        .cmp(&b.destination.to_lowercase())
                })
                .then_with(|| a.item_key.cmp(&b.item_key))
        }),
        ScoreSort::LastSeen => items.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| b.result.attention_score.cmp(&a.result.attention_score))
                .then_with(|| a.item_key.cmp(&b.item_key))
        }),
        ScoreSort::Newest => items.sort_by(|a, b| {
            b.first_seen
                .cmp(&a.first_seen)
                .then_with(|| a.item_key.cmp(&b.item_key))
        }),
    }
    items
}

/// Merge a fresh worker result into the order already on screen. Automatic
/// refreshes keep existing rows fixed and append genuinely new items in sorted
/// order; only a manual refresh/sort/history change passes `resort=true`.
pub fn merge_stable_order(
    existing: &[ScoredItem],
    fresh: Vec<ScoredItem>,
    resort: bool,
    sort: ScoreSort,
) -> Vec<ScoredItem> {
    if resort || existing.is_empty() {
        return sorted_items(fresh, sort);
    }
    let mut remaining = fresh
        .into_iter()
        .map(|item| (item.item_key.clone(), item))
        .collect::<HashMap<_, _>>();
    let mut output = Vec::with_capacity(remaining.len());
    for old in existing {
        if let Some(item) = remaining.remove(&old.item_key) {
            output.push(item);
        }
    }
    let mut new_items = remaining.into_values().collect::<Vec<_>>();
    new_items = sorted_items(new_items, sort);
    output.extend(new_items);
    output
}

pub fn item_matches_filter(item: &ScoredItem, query: &str) -> bool {
    item_matches_filter_destination(item, &item.destination, query)
}

fn item_matches_filter_destination(item: &ScoredItem, destination: &str, query: &str) -> bool {
    let query = query.trim();
    if query.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {} {}",
        item.app_name, destination, item.remote_ip, item.proto, item.service, item.asn
    )
    .to_lowercase();
    for token in query.split_whitespace() {
        let lower = token.to_lowercase();
        let matched = if let Some(value) = lower.strip_prefix("app:") {
            item.app_name.to_lowercase().contains(value)
                || item.app_key.to_lowercase().contains(value)
        } else if let Some(value) = lower.strip_prefix("host:") {
            destination.to_lowercase().contains(value)
                || item.host_key.to_lowercase().contains(value)
                || item.remote_ip.to_lowercase().contains(value)
        } else if let Some(value) = lower.strip_prefix("port:") {
            value
                .parse::<u16>()
                .ok()
                .is_some_and(|port| item.ports.contains(&port))
        } else if let Some(value) = lower.strip_prefix("proto:") {
            item.proto.eq_ignore_ascii_case(value)
        } else if let Some(value) = lower.strip_prefix("band:") {
            match value {
                "high" | "high-attention" | "attention" => item.band_index() == 2,
                "review" => item.band_index() == 1,
                "low" => item.band_index() == 0,
                _ => false,
            }
        } else if let Some(value) = lower.strip_prefix("score:") {
            parse_score_token(value, item.result.attention_score)
        } else {
            haystack.contains(&lower) || item.main_reason().to_lowercase().contains(&lower)
        };
        if !matched {
            return false;
        }
    }
    true
}

type ScoreComparison = fn(i32, i32) -> bool;

fn parse_score_token(token: &str, score: i32) -> bool {
    let comparisons: [(&str, ScoreComparison); 5] = [
        (">=", |score, value| score >= value),
        ("<=", |score, value| score <= value),
        (">", |score, value| score > value),
        ("<", |score, value| score < value),
        ("=", |score, value| score == value),
    ];
    for (prefix, compare) in comparisons {
        if let Some(number) = token.strip_prefix(prefix) {
            return number
                .parse::<i32>()
                .ok()
                .is_some_and(|value| compare(score, value));
        }
    }
    token
        .parse::<i32>()
        .ok()
        .is_some_and(|value| score == value)
}

fn band_matches_filter(item_band: i32, band_filter: i32) -> bool {
    match band_filter {
        1 => item_band == 1,
        2 => item_band == 2,
        3 => item_band == 0,
        _ => true,
    }
}

fn presentation_control_filter(
    item: &ScoredItem,
    rollup: Option<&AppRollup>,
    band_filter: i32,
    needs_review_only: bool,
    new_this_week_only: bool,
    now_unix: i64,
) -> bool {
    let item_band = rollup
        .map(|rollup| band_index(rollup.highest_band()))
        .unwrap_or_else(|| item.band_index());
    let needs_review = rollup
        .map(|rollup| rollup.attention_count() > 0)
        .unwrap_or(item.result.attention_score >= 25);
    let is_new = rollup
        .map(|rollup| rollup.is_new(now_unix))
        .unwrap_or(is_new_within_days(item.first_seen, now_unix));
    band_matches_filter(item_band, band_filter)
        && (!needs_review_only || needs_review)
        && (!new_this_week_only || is_new)
}

struct PresentedScoreItem<'a> {
    item: &'a ScoredItem,
    item_index: usize,
    rollup: Option<AppRollup>,
    destination_override: Option<String>,
}

impl PresentedScoreItem<'_> {
    fn destination(&self) -> &str {
        self.destination_override
            .as_deref()
            .unwrap_or(&self.item.destination)
    }
}

/// Group application rows without cloning the underlying scored items. Only
/// the small fields required by the final row model are copied after filtering;
/// connection details, context facts, history, and catalog metadata stay in
/// the canonical ScoredItem vector.
fn application_presentations(items: &[ScoredItem]) -> Vec<PresentedScoreItem<'_>> {
    let rollup_inputs = items
        .iter()
        .map(|item| AppRollupInput {
            app_key: &item.app_key,
            app_name: &item.app_name,
            attention_score: item.result.attention_score,
            first_seen: item.first_seen,
            last_seen: item.last_seen,
        })
        .collect::<Vec<_>>();
    let rollups = app_rollups(rollup_inputs);
    let mut best = HashMap::<&str, usize>::new();
    for (index, item) in items.iter().enumerate() {
        let replace = best
            .get(item.app_key.as_str())
            .is_some_and(|current_index| {
                let current = &items[*current_index];
                item.result.attention_score > current.result.attention_score
                    || (item.result.attention_score == current.result.attention_score
                        && item.destination < current.destination)
            });
        if replace {
            best.insert(item.app_key.as_str(), index);
        } else {
            best.entry(item.app_key.as_str()).or_insert(index);
        }
    }
    rollups
        .into_iter()
        .filter_map(|rollup| {
            let index = best.get(rollup.app_key.as_str()).copied()?;
            let destination_override =
                (rollup.items > 1).then(|| format!("{} scored destinations", rollup.items));
            Some(PresentedScoreItem {
                item: &items[index],
                item_index: index,
                rollup: Some(rollup),
                destination_override,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct TableRowPlanEntry {
    item_index: usize,
    score: i32,
    band: i32,
    destination_override: Option<String>,
    review_text: String,
    is_new: bool,
}

/// Stable capped row plan for one unchanged table input. Entries are exact
/// contiguous positions in the same complete filter/order/cap pipeline used
/// by the non-chunked callers; scored items remain the authoritative source.
#[derive(Clone, Debug)]
pub struct ScorecardTablePlan {
    entries: Vec<TableRowPlanEntry>,
    total_rows: usize,
}

impl ScorecardTablePlan {
    pub fn total_rows(&self) -> usize {
        self.total_rows
    }

    pub fn publication_rows(&self) -> usize {
        self.entries.len()
    }
}

/// Plan the complete filtered, ordered, and capped table once. The plan is
/// intentionally small scalar/index metadata rather than decoded UI rows.
#[allow(clippy::too_many_arguments)]
pub fn plan_table_rows(
    items: &[ScoredItem],
    query: &str,
    band_filter: i32,
    needs_review_only: bool,
    new_this_week_only: bool,
    now_unix: i64,
    mode: PresentationMode,
) -> ScorecardTablePlan {
    let presented: Vec<PresentedScoreItem<'_>> = if mode == PresentationMode::Destinations {
        items
            .iter()
            .enumerate()
            .map(|(item_index, item)| PresentedScoreItem {
                item,
                item_index,
                rollup: None,
                destination_override: None,
            })
            .collect()
    } else {
        application_presentations(items)
    };
    let matching = presented
        .into_iter()
        .filter(|presentation| {
            presentation_control_filter(
                presentation.item,
                presentation.rollup.as_ref(),
                band_filter,
                needs_review_only,
                new_this_week_only,
                now_unix,
            )
        })
        .filter(|presentation| {
            item_matches_filter_destination(presentation.item, presentation.destination(), query)
        })
        .collect::<Vec<_>>();
    let total_rows = matching.len();
    let entries = matching
        .into_iter()
        .take(MAX_SCORECARD_ROWS)
        .map(|presentation| {
            let PresentedScoreItem {
                item,
                item_index,
                rollup,
                destination_override,
            } = presentation;
            let (score, band) = rollup
                .as_ref()
                .map(|rollup| (rollup.max_score, band_index(rollup.highest_band())))
                .unwrap_or((item.result.attention_score, item.band_index()));
            TableRowPlanEntry {
                item_index,
                score,
                band,
                destination_override,
                review_text: rollup
                    .as_ref()
                    .map(AppRollup::review_text)
                    .unwrap_or_default(),
                is_new: rollup
                    .as_ref()
                    .is_some_and(|rollup| rollup.is_new(now_unix)),
            }
        })
        .collect();
    ScorecardTablePlan {
        entries,
        total_rows,
    }
}

/// Materialize a half-open logical row slice from an existing stable plan.
/// The caller is responsible for discarding the plan when any table input
/// changes; indexes refer to the scored-item slice used to create the plan.
pub fn build_table_rows_from_plan(
    items: &[ScoredItem],
    plan: &ScorecardTablePlan,
    row_start: usize,
    row_end: usize,
) -> Vec<ScoreRowData> {
    plan.entries
        .iter()
        .skip(row_start.min(MAX_SCORECARD_ROWS))
        .take(row_end.saturating_sub(row_start))
        .filter_map(|entry| {
            let item = items.get(entry.item_index)?;
            Some(ScoreRowData {
                item_key: item.item_key.clone(),
                source_item_index: entry.item_index,
                score: entry.score,
                band: entry.band,
                app: item.app_name.clone(),
                destination: entry
                    .destination_override
                    .clone()
                    .unwrap_or_else(|| item.destination.clone()),
                reason: item.main_reason(),
                unusual: item
                    .result
                    .unusualness
                    .as_ref()
                    .map(|value| value.value.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                suggestion: item.suggestion.clone(),
                decided: item.decision,
                review_text: entry.review_text.clone(),
                is_new: entry.is_new,
            })
        })
        .collect()
}

pub fn build_table_rows(
    items: &[ScoredItem],
    query: &str,
    band_filter: i32,
    needs_review_only: bool,
    new_this_week_only: bool,
    now_unix: i64,
    mode: PresentationMode,
) -> (Vec<ScoreRowData>, usize) {
    build_table_rows_range(
        items,
        query,
        band_filter,
        needs_review_only,
        new_this_week_only,
        now_unix,
        mode,
        0,
        MAX_SCORECARD_ROWS,
    )
}

/// Build only a half-open row slice after applying the unchanged complete
/// filter/order/cap pipeline. `total` is still the complete uncapped match
/// count, so callers can distinguish filtering from publication progress.
#[allow(clippy::too_many_arguments)]
pub fn build_table_rows_range(
    items: &[ScoredItem],
    query: &str,
    band_filter: i32,
    needs_review_only: bool,
    new_this_week_only: bool,
    now_unix: i64,
    mode: PresentationMode,
    row_start: usize,
    row_end: usize,
) -> (Vec<ScoreRowData>, usize) {
    let plan = plan_table_rows(
        items,
        query,
        band_filter,
        needs_review_only,
        new_this_week_only,
        now_unix,
        mode,
    );
    let rows = build_table_rows_from_plan(items, &plan, row_start, row_end);
    (rows, plan.total_rows())
}

fn detail_row(label: &str, value: impl Into<String>) -> ScoreDetailRow {
    ScoreDetailRow {
        is_section: false,
        label: label.into(),
        value: value.into(),
        history: Vec::new(),
    }
}

pub fn score_detail_rows(item: Option<&ScoredItem>, learning_enabled: bool) -> Vec<ScoreDetailRow> {
    let mut rows = vec![ScoreDetailRow {
        is_section: true,
        label: "Why this score".into(),
        value: String::new(),
        history: Vec::new(),
    }];
    let Some(item) = item else {
        rows.push(detail_row("Score", "Score not calculated yet"));
        rows.push(detail_row(
            "Learning",
            if learning_enabled {
                "Baseline factors run after enough per-application learning history exists"
            } else {
                "Learning is off; rules-only scoring is used when a run finishes"
            },
        ));
        rows.push(detail_row(
            "Meaning",
            "The scorecard helps you decide what is worth a look. It does not block anything and can be wrong.",
        ));
        return rows;
    };
    rows.push(detail_row(
        "Score",
        format!(
            "{} of 100 — {}",
            item.result.attention_score,
            item.result.band.label()
        ),
    ));
    rows.push(detail_row("Main reason", item.main_reason()));
    rows.push(detail_row("Suggestion", item.suggestion.clone()));
    let decision_text = match (item.decision, item.decision_source) {
        (0, Some(store::ScorecardFeedbackSource::App)) => {
            "Marked: looks fine (this app)".to_string()
        }
        (0, Some(store::ScorecardFeedbackSource::Destination)) => {
            "Marked: looks fine (this destination)".to_string()
        }
        (1, Some(store::ScorecardFeedbackSource::App)) => {
            "Marked: suspicious (this app)".to_string()
        }
        (1, Some(store::ScorecardFeedbackSource::Destination)) => {
            "Marked: suspicious (this destination)".to_string()
        }
        (0, _) => "Marked: looks fine".to_string(),
        (1, _) => "Marked: suspicious".to_string(),
        _ => "No decision recorded".to_string(),
    };
    rows.push(detail_row("Your decision", decision_text));
    if !item.mark_not_applied_text.is_empty() {
        rows.push(detail_row("Your mark", item.mark_not_applied_text.clone()));
    }
    if let Some(unusualness) = item.result.unusualness.as_ref() {
        rows.push(detail_row(
            "Unusualness",
            format!(
                "{} of 100 — adds +{} attention points",
                unusualness.value, unusualness.bonus
            ),
        ));
        rows.push(detail_row(
            "Unusualness evidence",
            unusualness.evidence_text(),
        ));
        let breakdown = unusualness.breakdown_text();
        if !breakdown.is_empty() {
            rows.push(detail_row("Unusualness breakdown", breakdown));
        }
    } else {
        rows.push(detail_row(
            "Unusualness",
            if learning_enabled {
                "Not computed for this item because its local baseline is still learning, missing, or incomplete"
            } else {
                "Not computed because learning is off"
            },
        ));
    }
    if !item.result.hits.is_empty() {
        rows.push(detail_row(
            "Reasons",
            item.result
                .hits
                .iter()
                .map(|hit| format!("{} ({:+})", hit.text, hit.points))
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    let change_lines = score_change_lines(&item.result);
    if !change_lines.is_empty() {
        rows.push(ScoreDetailRow {
            is_section: true,
            label: score_change_text(SCORE_CHANGES_SECTION_TITLE_KEY)
                .expect("registered score-change section title key")
                .into(),
            value: String::new(),
            history: Vec::new(),
        });
        for line in &change_lines {
            rows.push(detail_row(line.factor_id, line.text.clone()));
        }
    }
    if !item.result.not_checked.is_empty() {
        rows.push(detail_row(
            "Not checked",
            item.result
                .not_checked
                .iter()
                .map(|hit| {
                    hit.text
                        .strip_prefix("Not checked: ")
                        .unwrap_or(&hit.text)
                        .to_string()
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    rows.push(ScoreDetailRow {
        is_section: true,
        label: "Last 30 days".into(),
        value: String::new(),
        history: Vec::new(),
    });
    let mut history = item.history.clone();
    history.sort_by_key(|point| point.day);
    if history.len() > crate::scorecard::SCORECARD_HISTORY_DAYS as usize {
        let excess = history.len() - crate::scorecard::SCORECARD_HISTORY_DAYS as usize;
        history.drain(..excess);
    }
    if history.len() < 3 {
        rows.push(detail_row("History", "Not enough history yet."));
    } else if let Some(summary) = trend_summary(&history) {
        let band = history
            .last()
            .map(|point| point.band)
            .unwrap_or(item.result.band);
        let mut row = detail_row(
            "Trend",
            format!(
                "Score {} to {}. {} since {}.",
                summary.first,
                summary.last,
                band.label(),
                history_day_label(summary.band_since_day)
            ),
        );
        row.history = history;
        rows.push(row);
    }
    let context_rows = context_lines(item, &item.context_facts);
    if !context_rows.is_empty() {
        rows.push(ScoreDetailRow {
            is_section: true,
            label: CONTEXT_SECTION_TITLE.into(),
            value: String::new(),
            history: Vec::new(),
        });
        for line in context_rows.iter().take(MAX_CONTEXT_LINES) {
            rows.push(detail_row(line.label, line.value.clone()));
        }
        rows.push(detail_row("", CONTEXT_LINES_NOTE));
    }
    rows.push(detail_row("Learning", item.learning_status.clone()));
    rows.push(detail_row(
        "Meaning",
        "Advice only: a high score means worth a look, not a verdict. A low score only means fewer attention reasons were found. The scorecard does not block anything.",
    ));
    rows
}

pub fn app_score_rows(
    app_items: &[&ScoredItem],
    learning_enabled: bool,
    now_unix: i64,
) -> Vec<ScoreDetailRow> {
    let mut rows = vec![ScoreDetailRow {
        is_section: true,
        label: "Why this score".into(),
        value: String::new(),
        history: Vec::new(),
    }];
    if app_items.is_empty() {
        rows.push(detail_row("Score", "Score not calculated yet"));
        rows.push(detail_row(
            "Learning",
            if learning_enabled {
                "Baseline factors run after enough per-application learning history exists"
            } else {
                "Learning is off; rules-only scoring is used when a run finishes"
            },
        ));
        return rows;
    }
    let mut items = app_items.to_vec();
    items.sort_by(|a, b| {
        b.result
            .attention_score
            .cmp(&a.result.attention_score)
            .then_with(|| a.item_key.cmp(&b.item_key))
    });
    let worst = items[0];
    rows.push(detail_row(
        "Application score",
        format!(
            "{} of 100 — {} ({} scored destination rows)",
            worst.result.attention_score,
            worst.result.band.label(),
            items.len()
        ),
    ));
    // Display-only application summary above the per-destination roll-up. The
    // band and review counts come straight from the existing roll-up model;
    // the new-this-week count applies the same inclusive seven-day window to
    // the already-scored items. Nothing here recomputes or rescales scoring.
    let rollups = app_rollups(items.iter().map(|item| AppRollupInput {
        app_key: &item.app_key,
        app_name: &item.app_name,
        attention_score: item.result.attention_score,
        first_seen: item.first_seen,
        last_seen: item.last_seen,
    }));
    for rollup in &rollups {
        let new_this_week = items
            .iter()
            .filter(|item| item.app_key == rollup.app_key)
            .filter(|item| is_new_within_days(item.first_seen, now_unix))
            .count();
        rows.push(detail_row(
            scorecard_rollup_text(APP_SUMMARY_LABEL_KEY)
                .expect("registered roll-up summary label key"),
            scorecard_rollup_text(APP_SUMMARY_VALUE_KEY)
                .expect("registered roll-up summary value key")
                .replace("{band}", rollup.highest_band().label())
                .replace("{review}", &rollup.attention_count().to_string())
                .replace("{new}", &new_this_week.to_string()),
        ));
    }
    rows.push(detail_row("Learning", worst.learning_status.clone()));
    rows.push(detail_row(
        "Top scored destinations",
        items
            .iter()
            .take(5)
            .map(|item| {
                format!(
                    "{} — {} ({})",
                    item.destination,
                    item.result.attention_score,
                    item.main_reason()
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    ));
    rows
}

pub const SETTINGS_TITLES: [&str; 6] = [
    "General",
    "Network",
    "Threat intelligence",
    "Adblock lists",
    "Data & storage",
    "Scorecard",
];

pub const SETTINGS_SUBTITLES: [&str; 6] = [
    "Alerts and application attribution",
    "Interfaces, capture, and router flow input",
    "Offline GeoIP, ASN, and local indicator feeds",
    "Daemon-enforced DNS blocking lists and personal rules",
    "Retention, backup, and local database cleanup",
    "Local learning, retention, and advisory scorecard behavior",
];

pub fn settings_title(index: i32) -> &'static str {
    SETTINGS_TITLES
        .get(usize::try_from(index).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or("Settings")
}

pub fn settings_subtitle(index: i32) -> &'static str {
    SETTINGS_SUBTITLES
        .get(usize::try_from(index).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or("Preferences")
}

pub fn should_request_run(current_tab: i32, window_visible: bool, details_visible: bool) -> bool {
    window_visible && (current_tab == SCORECARD_TAB_ID || details_visible)
}

pub fn should_request_run_with_notifications(
    current_tab: i32,
    window_visible: bool,
    details_visible: bool,
    notifications_enabled: bool,
) -> bool {
    notifications_enabled || should_request_run(current_tab, window_visible, details_visible)
}

fn attention_rank(band: ScoreBand) -> u8 {
    match band {
        ScoreBand::Low => 0,
        ScoreBand::Review => 1,
        ScoreBand::HighAttention => 2,
    }
}

pub fn attention_escalated(previous: Option<ScoreBand>, current: ScoreBand) -> bool {
    attention_rank(current) > 0
        && previous.is_none_or(|band| attention_rank(band) < attention_rank(current))
}

pub fn needs_review_count(review_count: usize, high_count: usize) -> usize {
    review_count.saturating_add(high_count)
}

pub const SCORECARD_NOTIFICATION_TITLE: &str = "Scorecard review suggested";

pub fn scorecard_notification_message(item: &ScoredItem) -> String {
    format!(
        "{} → {}: score {}/100 ({}). Worth a look; the scorecard does not block anything. Open the Scorecard tab for the local reasons.",
        item.app_name,
        item.destination,
        item.result.attention_score,
        item.result.band.label()
    )
}

pub fn is_stale_run(result_run: u64, current_run: u64) -> bool {
    result_run != current_run
}

pub fn scorecard_help_rows() -> Vec<ScoreDetailRow> {
    vec![
        ScoreDetailRow {
            is_section: true,
            label: "What the score means".into(),
            value: String::new(),
            history: Vec::new(),
        },
        detail_row(
            "Advice only",
            "A high score means worth a look, not a verdict. A low score only means fewer attention reasons were found. The scorecard does not block anything and can be wrong.",
        ),
        detail_row(
            "Rules in this version",
            "Rows use deterministic local rule factors such as threat-list matches, malware-associated ports, missing catalog identity, regular recorded start intervals, unencrypted administrative protocols, listener exposure, executable location, and mature local baseline comparisons.",
        ),
        detail_row(
            scorecard_context_text(CONTEXT_HELP_LABEL_KEY).expect("scorecard context help label"),
            scorecard_context_text(CONTEXT_HELP_TEXT_KEY).expect("scorecard context help text"),
        ),
        ScoreDetailRow {
            is_section: true,
            label: "Local learning".into(),
            value: String::new(),
            history: Vec::new(),
        },
        detail_row(
            "Learning off by default",
            "When learning is off, Space Net Monitor does not write behavior baseline rows and the table explicitly uses rules-only scoring.",
        ),
        detail_row("What is stored when on", text::LEARNING_STORAGE_DISCLOSURE),
        detail_row(
            "30-day history",
            "When learning is on, a completed scoring run stores at most one attention score per item per UTC day on this computer. Item details show up to 30 days as small bars plus text. Clear learned data or Reset suggestions removes that local history.",
        ),
        detail_row(
            "Learning state",
            "Baseline factors and unusualness need at least 7 days and 50 learned connections for the same application. Until then those factors are listed as not checked instead of being hidden. Unusualness compares destination, port, network owner, and connection start hour using only local history; details show the largest weighted contributions as percentages. Novelty comparisons use completed prior UTC days, so a first contact today does not erase its own novelty when the ingest batch flushes.",
        ),
        ScoreDetailRow {
            is_section: true,
            label: "Decisions and suggestions".into(),
            value: String::new(),
            history: Vec::new(),
        },
        detail_row(
            "Your decisions",
            "Looks fine can apply to this item, this app, or this destination with a 30-day, 1-year, or never expiry. Suspicious remains item feedback. They affect only the R02/R03 score factors: looks fine subtracts attention points and suspicious adds them. Item decisions take precedence over app marks, which take precedence over destination marks. An app or destination looks-fine mark is not applied while blocklist or malware-port evidence is active. Undo removes the decision or scoped mark that is currently applying. Watch uses the existing local Favorites feature and does not block anything. Using Block domain for a scored item also records a Suspicious decision because that is explicit negative feedback.",
        ),
        detail_row(
            "Suggestion model",
            "After at least 30 item decisions with at least 8 of each label, a small deterministic logistic-regression model trained only on this computer can say whether an item is similar to items you marked fine or suspicious. App and destination marks are never training samples. The suggestion is separate advice and never changes the score or band. Reset learned suggestions removes the model, scoped marks, and daily score history while keeping item decisions; Clear learned data removes learned behavior rows, decisions, scoped marks, the model, and history.",
        ),
        ScoreDetailRow {
            is_section: true,
            label: "Controls".into(),
            value: String::new(),
            history: Vec::new(),
        },
        detail_row(
            "Filter tokens",
            "Use the main toolbar filter. In addition to app:, host:, port: and proto:, this tab understands band:high, band:review, band:low and score comparisons such as score:>=60.",
        ),
        detail_row(
            "Scale cap",
            "The table renders at most 1000 rows in the current filter, sort, and presentation mode; narrow the filter when more matching items exist. Large results publish the first 50 rows and then fill in bounded chunks; the partial-row progress text means publication is not complete yet. While the tab or window is hidden, decoded UI rows are released; reopening rebuilds the bounded rows from the latest cached scoring state.",
        ),
        detail_row(ROLLUP_HELP_TITLE, ROLLUP_HELP_TEXT),
        detail_row(
            "CSV export",
            "Export CSV writes at most 1000 rows in the current filter, sort, and presentation order to a local file you choose. Applications mode exports the representative scored destination behind each visible application row because the fixed CSV columns are item-shaped. Times are ISO 8601 UTC; ports and factor ids are semicolon-separated; decision text is undecided, looks fine, or suspicious. Cells beginning with a spreadsheet formula character receive a leading apostrophe, and cancelling the save dialog writes nothing.",
        ),
        detail_row(ASSISTANT_LINK_HELP_LABEL, ASSISTANT_LINK_HELP),
        detail_row(
            "Marks list",
            "The Marks button lists active app and destination marks with their scope, key, decision, expiry, and a Remove control. Expired marks are pruned by normal local maintenance.",
        ),
        detail_row(
            "Tray count",
            "When the tray setting is on, completed scoring runs publish the count of Review plus High-attention rows to the quick activity panel and Linux tray menu. Windows and macOS keep their native menus unchanged, so the panel is the only tray count surface there. Open Scorecard tab is available from the Linux tray menu.",
        ),
        detail_row(
            "Notifications",
            "Notifications are off by default. When enabled, scoring can continue in the background while the window is hidden. The first completed run establishes the comparison baseline; after that, a row that first appears in or escalates to Review/High attention can raise advice-only text, repeated for the same item at most once every 24 hours, and the same text is written to Events. Notification privacy still hides application and destination names when configured.",
        ),
        detail_row(
            "Clear learned data",
            "Settings → Scorecard can clear local learned rows, feedback, scoped marks, model state, and daily score history. The control requires a second click so a single accidental click cannot erase them. Reset suggestions also removes scoped marks and the daily score history while keeping item feedback decisions.",
        ),
    ]
}

fn item_learning_status(context: &ItemContext<'_>) -> String {
    if !context.learning_enabled {
        return "Learning is off. This score used deterministic rule factors only.".to_string();
    }
    let Some(baseline) = context.baseline else {
        return "Learning is on. No learned baseline is available yet for this application."
            .to_string();
    };
    if baseline.is_learning() {
        format!(
            "{} for this application; baseline factors and unusualness are not active yet",
            baseline.learning_summary()
        )
    } else {
        format!(
            "Learning active for this application: {} days and {} learned connections in the local baseline",
            baseline.days_observed, baseline.total_conns
        )
    }
}

fn computer_learning_status(
    learning_enabled: bool,
    baselines: &HashMap<String, Baseline>,
) -> String {
    if !learning_enabled {
        return "Learning is off: scores use rules only".to_string();
    }
    if baselines.is_empty() {
        return "Learning: no local baseline rows yet".to_string();
    }
    let learning = baselines
        .values()
        .filter(|baseline| baseline.is_learning())
        .collect::<Vec<_>>();
    let ready = baselines.len().saturating_sub(learning.len());
    if learning.is_empty() {
        format!(
            "Learning on: local baseline and unusualness active for {} application{}",
            baselines.len(),
            if baselines.len() == 1 { "" } else { "s" }
        )
    } else {
        let most_advanced = learning
            .iter()
            .max_by_key(|baseline| {
                (
                    baseline.days_observed.min(LEARNING_MIN_DAYS),
                    baseline.total_conns.min(LEARNING_MIN_CONNECTIONS),
                )
            })
            .map(|baseline| baseline.learning_summary())
            .unwrap_or_else(|| "Learning: baseline not ready".to_string());
        format!(
            "Learning on: {} of {} application baselines ready; {most_advanced}",
            ready,
            baselines.len()
        )
    }
}

/// Shared immutable matcher snapshot holder. The UI and scorecard worker both
/// replace this atomically reference-counted snapshot when the blacklist
/// revision changes, avoiding a second permanently resident copy of the large
/// compressed domain index. The mutex protects only the tiny revision/Arc cell,
/// never matcher lookups.
pub type SharedBlacklistMatcher = Arc<Mutex<Option<(u64, Arc<BlacklistMatcher>)>>>;

#[derive(Default)]
struct ResolvedFeedbackMaps {
    feedback: HashMap<String, i32>,
    sources: HashMap<String, store::ScorecardFeedbackSource>,
    blocked_texts: HashMap<String, String>,
}

struct ItemFeedbackInput {
    app_key: String,
    host_key: String,
    security_factor: Option<&'static str>,
}

fn resolve_feedback_maps(
    observations: &[ConnectionObservation<'_>],
    item_feedback: &HashMap<String, i32>,
    marks: &[store::ScorecardMark],
    blacklist: Option<&BlacklistMatcher>,
    now_unix: i64,
) -> ResolvedFeedbackMaps {
    let mut inputs = BTreeMap::<String, ItemFeedbackInput>::new();
    for observation in observations {
        let conn = observation.conn;
        if conn.remote_port == 0 || conn.state.eq_ignore_ascii_case("LISTEN") {
            continue;
        }
        let app_key = store::app_key(conn);
        if app_key.is_empty() {
            continue;
        }
        let Some(host_key) = store::destination_key(conn) else {
            continue;
        };
        let item_key = format!("{app_key}|{host_key}");
        let input = inputs.entry(item_key).or_insert_with(|| ItemFeedbackInput {
            app_key,
            host_key,
            security_factor: None,
        });
        if input.security_factor.is_none() {
            if blacklist.is_some_and(|matcher| matcher.match_entry(conn).is_some()) {
                input.security_factor = Some("S01");
            } else if malware_port_description(conn.remote_port, &conn.proto).is_some() {
                input.security_factor = Some("S02");
            }
        }
    }

    let app_marks = marks
        .iter()
        .filter(|mark| mark.scope == store::ScorecardMarkScope::App)
        .map(|mark| (mark.key.as_str(), mark))
        .collect::<HashMap<_, _>>();
    let destination_marks = marks
        .iter()
        .filter(|mark| mark.scope == store::ScorecardMarkScope::Destination)
        .map(|mark| (mark.key.as_str(), mark))
        .collect::<HashMap<_, _>>();
    let mut output = ResolvedFeedbackMaps::default();
    for (item_key, input) in inputs {
        let resolution = store::resolve_feedback_detailed(
            item_feedback.get(&item_key).copied(),
            app_marks.get(input.app_key.as_str()).copied(),
            destination_marks.get(input.host_key.as_str()).copied(),
            now_unix,
            input.security_factor,
        );
        if let (Some(label), Some(source)) = (resolution.label, resolution.source) {
            output.feedback.insert(item_key.clone(), label);
            output.sources.insert(item_key.clone(), source);
        }
        if let Some(factor) = resolution.blocked_security_factor {
            output.blocked_texts.insert(
                item_key,
                format!(
                    "Your mark is not applied because: {}.",
                    factor_title(factor)
                ),
            );
        }
    }
    output
}

fn compile_blacklist(db: &Db) -> BlacklistMatcher {
    let mut matcher = BlacklistMatcher::default();
    let mut after_id = 0_i64;
    loop {
        let entries = db.blacklists_after_id(after_id, crate::db::BLACKLIST_SCAN_BATCH_ROWS);
        let Some(last) = entries.last() else { break };
        after_id = last.id;
        let count = entries.len();
        for entry in entries {
            matcher.add_entry(entry);
        }
        if count < crate::db::BLACKLIST_SCAN_BATCH_ROWS {
            break;
        }
    }
    matcher.finish()
}

fn shared_blacklist_for_revision(
    db: &Db,
    shared: &SharedBlacklistMatcher,
) -> Arc<BlacklistMatcher> {
    loop {
        let revision = db.blacklist_revision();
        {
            let guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((shared_revision, matcher)) = guard.as_ref()
                && *shared_revision == revision
            {
                return Arc::clone(matcher);
            }
        }
        let compiled = Arc::new(compile_blacklist(db));
        if db.blacklist_revision() != revision {
            continue;
        }
        let mut guard = shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((shared_revision, matcher)) = guard.as_ref()
            && *shared_revision == revision
        {
            return Arc::clone(matcher);
        }
        let replace = guard
            .as_ref()
            .is_none_or(|(shared_revision, _)| *shared_revision <= revision);
        if replace {
            *guard = Some((revision, Arc::clone(&compiled)));
        }
        return compiled;
    }
}

struct WorkerResources {
    catalog: Catalog,
}

impl WorkerResources {
    fn load() -> Self {
        let started = crate::benchmark::timer();
        let resources = Self {
            catalog: Catalog::load(),
        };
        crate::benchmark::log_elapsed(
            "scorecard_worker_catalog_load",
            || "state=worker_local".to_string(),
            started,
        );
        resources
    }
}

pub fn start_worker(
    db: Arc<Db>,
    capture_state: SharedCaptureState,
) -> (Sender<ScorecardRunRequest>, Receiver<ScorecardRunResult>) {
    let (request_tx, request_rx) = bounded::<ScorecardRunRequest>(1);
    let (result_tx, result_rx) = bounded::<ScorecardRunResult>(2);
    std::thread::Builder::new()
        .name("snm-scorecard".into())
        .spawn(move || {
            crate::set_background_qos(crate::WorkerQosClass::Utility);
            let mut resources: Option<WorkerResources> = None;
            while let Ok(first_request) = request_rx.recv() {
                // Coalesce queued requests before starting expensive work. Results
                // produced after a newer request are still dropped by the UI run id.
                // Warm-up control messages never displace a real scoring request.
                let mut request = first_request;
                while let Ok(newer) = request_rx.try_recv() {
                    if newer_request_replaces_coalesced(request.warmup_only, newer.warmup_only) {
                        request = newer;
                    }
                }
                let warmup_started = crate::benchmark::timer();
                let resources = resources.get_or_insert_with(WorkerResources::load);
                if request.warmup_only {
                    warm_scoring_inputs(&db);
                    crate::benchmark::log_elapsed(
                        "scorecard_warmup",
                        || "state=resources_ready".to_string(),
                        warmup_started,
                    );
                    continue;
                }
                let result = run_scoring(&db, &capture_state, resources, &request);
                if result_tx.send(result).is_err() {
                    break;
                }
            }
        })
        .expect("cannot start Scorecard worker thread");
    (request_tx, result_rx)
}

fn capture_bytes_for(
    capture_state: &SharedCaptureState,
    connections: &[Connection],
) -> HashMap<String, (u64, u64)> {
    let capture = capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    connections
        .iter()
        .filter_map(|conn| {
            capture
                .conn_bytes
                .peek(&conn.key)
                .map(|bytes| (conn.key.clone(), (bytes.rx, bytes.tx)))
        })
        .collect()
}

/// Exact last-24-hour per-item traffic totals for the display-only context
/// line, summed from capture minute buckets rather than the cumulative
/// per-socket counters. Capture maintenance prunes those buckets only lazily,
/// so this reader applies the current 24-hour cutoff itself. Because the
/// buckets are minute-granular, a bucket that straddles the cutoff makes the
/// exact split unknowable; the item is then omitted and the line stays hidden
/// rather than presenting bytes from outside the window or guessing how much
/// of the boundary minute belongs inside it. When that boundary minute has no
/// bucket there was no attributed traffic in it, so the whole-minute sum is
/// exact for the available capture-attribution evidence.
///
/// An item is considered only when every one of its connection keys has
/// positive capture attribution evidence (`conn_bytes`), mirroring the
/// conservative availability rule scoring already uses; a missing minute
/// bucket then means zero attributed traffic inside the window, not missing
/// evidence. Items with incomplete or absent capture attribution are omitted
/// so their line stays hidden rather than estimated. This is presentation
/// evidence only and never feeds scoring.
fn capture_traffic_24h_for_items(
    capture_state: &SharedCaptureState,
    item_connection_keys: &HashMap<String, Vec<String>>,
    now_unix: u64,
) -> HashMap<String, (u64, u64)> {
    let capture = capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cutoff_unix = now_unix.saturating_sub(24 * 60 * 60);
    let boundary_minute = cutoff_unix / 60;
    let boundary_aligned = cutoff_unix.is_multiple_of(60);
    let mut totals = HashMap::new();
    for (item_key, keys) in item_connection_keys {
        if keys.is_empty() || !keys.iter().all(|key| capture.conn_bytes.contains_key(key)) {
            continue;
        }
        let mut received = 0_u64;
        let mut sent = 0_u64;
        let mut exact_window = true;
        for key in keys {
            if let Some(minutes) = capture.conn_minute_activity.peek(key) {
                for (minute, counts) in minutes {
                    if *minute < boundary_minute {
                        continue;
                    }
                    if *minute == boundary_minute && !boundary_aligned {
                        exact_window = false;
                        break;
                    }
                    received = received.saturating_add(counts.rx);
                    sent = sent.saturating_add(counts.tx);
                }
            }
            if !exact_window {
                break;
            }
        }
        if exact_window {
            totals.insert(item_key.clone(), (received, sent));
        }
    }
    totals
}

pub const MAX_OUTBOUND_INITIATION_EVIDENCE_KEYS: usize = 4096;

/// Refreshes positive-only TCP outbound-initiation evidence for currently
/// active rows. SYN_SENT is the one socket-table state that positively shows
/// the local endpoint initiated a TCP open; ESTABLISHED does not encode which
/// side initiated, and accepted inbound TCP connections must therefore stay
/// unmarked. Evidence is retained across the rest of that row's continuous
/// active lifetime, but is cleared as soon as the row disappears so it cannot
/// leak onto a later socket that happens to reuse the display key.
pub fn refresh_outbound_initiation_evidence(
    evidence: &mut HashSet<String>,
    rows: &HashMap<String, Connection>,
) {
    evidence.retain(|key| rows.contains_key(key));
    for conn in rows.values() {
        if conn.proto.eq_ignore_ascii_case("tcp")
            && conn.state.eq_ignore_ascii_case("SYN_SENT")
            && conn.remote_port != 0
            && !conn.remote_ip.is_empty()
            && (evidence.len() < MAX_OUTBOUND_INITIATION_EVIDENCE_KEYS
                || evidence.contains(&conn.key))
        {
            evidence.insert(conn.key.clone());
        }
    }
}

fn normalized_ip_for_same_host_compare(value: &str) -> Option<std::net::IpAddr> {
    match value.trim().parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .or(Some(std::net::IpAddr::V6(v6))),
        v4 => Some(v4),
    }
}

fn live_connection_leaves_this_computer(conn: &Connection) -> bool {
    if conn.remote_port == 0 {
        return false;
    }
    let Some(remote) = normalized_ip_for_same_host_compare(&conn.remote_ip) else {
        return false;
    };
    if remote.is_loopback() {
        return false;
    }
    !normalized_ip_for_same_host_compare(&conn.local_ip).is_some_and(|local| local == remote)
}

fn newer_request_replaces_coalesced(current_warmup_only: bool, newer_warmup_only: bool) -> bool {
    !newer_warmup_only || current_warmup_only
}

const SCORECARD_WARMUP_ROWS_PER_TABLE: usize = 512;

fn warm_table_pages(db: &Db, sql: &str) {
    db.with_connection(|conn| {
        let Ok(mut statement) = conn.prepare(sql) else {
            return;
        };
        let Ok(mut rows) = statement.query([]) else {
            return;
        };
        let mut scanned = 0usize;
        while scanned < SCORECARD_WARMUP_ROWS_PER_TABLE {
            match rows.next() {
                Ok(Some(_row)) => scanned += 1,
                Ok(None) | Err(_) => break,
            }
        }
    });
}

/// Strictly bounded read-only warm-up for inputs the first scoring run
/// otherwise touches through the shared SQLite connection. This intentionally
/// avoids preference-model training/writes and does not read connection
/// history. The row cap bounds background work even if learned local state is
/// large; partial scans still warm SQLite schema/page caches and the worker-
/// local catalog connection already held by the worker.
fn warm_scoring_inputs(db: &Db) {
    let _ = store::learning_enabled(db);
    for sql in [
        "SELECT app_key,day,host_key,remote_port,country,asn_org,conn_count,tx_bytes FROM behaviour_daily LIMIT 512",
        "SELECT app_key,hour,count FROM behaviour_app_hour LIMIT 512",
        "SELECT item_key,label,features FROM score_feedback LIMIT 512",
        "SELECT scope,key,decision,expires_at,created_at FROM scorecard_marks LIMIT 512",
    ] {
        warm_table_pages(db, sql);
    }
}

fn run_scoring(
    db: &Db,
    capture_state: &SharedCaptureState,
    resources: &WorkerResources,
    request: &ScorecardRunRequest,
) -> ScorecardRunResult {
    let benchmark_started = crate::benchmark::timer();
    let mut active_item_keys = std::collections::HashSet::new();
    let mut active_leaves_computer_keys = std::collections::HashSet::new();
    let mut active_outbound_initiation_keys = std::collections::HashSet::new();
    for live in &request.live_connections {
        if let Some(key) = item_key_for_connection(&live.conn) {
            active_item_keys.insert(key.clone());
            if live_connection_leaves_this_computer(&live.conn) {
                active_leaves_computer_keys.insert(key.clone());
                if live.outbound_initiation_observed {
                    active_outbound_initiation_keys.insert(key);
                }
            }
        }
    }
    let activity_started = crate::benchmark::timer();
    let stored = db.connection_activity_since(request.cutoff_unix);
    let stored_rows = stored.len();
    let mut connections = Vec::with_capacity(stored.len() + request.live_connections.len());
    let mut spans = Vec::with_capacity(stored.len() + request.live_connections.len());
    for row in stored {
        connections.push(row.conn);
        spans.push((row.first_seen, row.last_seen));
    }
    for live in &request.live_connections {
        connections.push(live.conn.clone());
        spans.push((live.first_seen, live.last_seen));
    }
    let bytes = capture_bytes_for(capture_state, &connections);
    let observations = connections
        .iter()
        .zip(spans.iter())
        .map(|(conn, (first_seen, last_seen))| ConnectionObservation {
            conn,
            first_seen: *first_seen,
            last_seen: *last_seen,
            bytes: bytes.get(&conn.key).copied(),
        })
        .collect::<Vec<_>>();
    crate::benchmark::log_elapsed(
        "scorecard_worker_activity",
        || {
            format!(
                "stored_rows={stored_rows} live_rows={} observations={}",
                request.live_connections.len(),
                observations.len()
            )
        },
        activity_started,
    );
    let learning_inputs_started = crate::benchmark::timer();
    let learning_enabled = store::learning_enabled(db);
    let baseline_inputs_started = crate::benchmark::timer();
    let baselines = store::load_baselines_before_day(db, request.now_unix.div_euclid(86_400));
    crate::benchmark::log_elapsed(
        "scorecard_worker_baseline_inputs",
        || format!("baselines={}", baselines.len()),
        baseline_inputs_started,
    );
    let start_items = connections
        .iter()
        .filter_map(|conn| {
            let app_key = store::app_key(conn);
            let host_key = store::destination_key(conn)?;
            (!app_key.is_empty() && !host_key.is_empty()).then_some((app_key, host_key))
        })
        .collect::<std::collections::HashSet<_>>();
    let start_series = store::load_start_series_for_items(db, &start_items);
    crate::benchmark::log_elapsed(
        "scorecard_worker_learning_inputs",
        || {
            format!(
                "baselines={} start_items={}",
                baselines.len(),
                start_items.len()
            )
        },
        learning_inputs_started,
    );
    let feedback_inputs_started = crate::benchmark::timer();
    let blacklist = shared_blacklist_for_revision(db, &request.blacklist);
    let item_feedback = store::load_feedback(db);
    let marks = store::load_marks(db);
    let feedback_maps = resolve_feedback_maps(
        &observations,
        &item_feedback,
        &marks,
        Some(blacklist.as_ref()),
        request.now_unix,
    );
    crate::benchmark::log_elapsed(
        "scorecard_worker_feedback_inputs",
        || {
            format!(
                "feedback_rows={} marks={}",
                item_feedback.len(),
                marks.len()
            )
        },
        feedback_inputs_started,
    );
    let preference_started = crate::benchmark::timer();
    let preference_state = store::load_or_train_preference_model(db, request.now_unix);
    crate::benchmark::log_elapsed(
        "scorecard_worker_preference",
        || "state=ready_or_recorded".to_string(),
        preference_started,
    );
    let prefetch = Prefetch {
        catalog: Some(&resources.catalog),
        blacklist: Some(blacklist.as_ref()),
        geo: Some(request.geo.as_ref()),
        baselines: &baselines,
        start_series: &start_series,
        feedback: &feedback_maps.feedback,
        learning_enabled,
    };

    let mut newest = HashMap::<String, (i64, &Connection)>::new();
    for observation in &observations {
        if let Some(key) = item_key_for_connection(observation.conn) {
            newest
                .entry(key)
                .and_modify(|(seen, conn)| {
                    if observation.last_seen > *seen {
                        *seen = observation.last_seen;
                        *conn = observation.conn;
                    }
                })
                .or_insert_with(|| (observation.last_seen, observation.conn));
        }
    }

    let context_build_started = crate::benchmark::timer();
    let contexts = build_item_contexts(&observations, &prefetch);
    crate::benchmark::log_elapsed(
        "scorecard_worker_context_build",
        || format!("items={}", contexts.len()),
        context_build_started,
    );
    // Display-only SX08 fact inputs, derived strictly after scoring inputs are
    // frozen. None of these values ever enter ItemContext or scoring.
    let mut item_connection_keys = HashMap::<String, Vec<String>>::new();
    for observation in &observations {
        if let Some(key) = item_key_for_connection(observation.conn) {
            let keys = item_connection_keys.entry(key).or_default();
            if !keys.contains(&observation.conn.key) {
                keys.push(observation.conn.key.clone());
            }
        }
    }
    let mut destination_apps = BTreeMap::<&str, BTreeSet<&str>>::new();
    for context in &contexts {
        destination_apps
            .entry(context.host_key.as_str())
            .or_default()
            .insert(context.app_key.as_str());
    }
    let network_history_apps = if contexts.is_empty() {
        HashMap::new()
    } else {
        let keys = contexts
            .iter()
            .map(|context| context.app_key.clone())
            .filter(|key| !key.is_empty())
            .collect::<BTreeSet<_>>();
        crate::assistant::network_history_snapshot_for_apps(db, &keys)
            .map(|snapshot| snapshot.apps)
            .unwrap_or_default()
            .into_iter()
            .map(|(key, row)| (key, row.days_seen))
            .collect::<HashMap<String, i64>>()
    };
    let traffic_now_unix = u64::try_from(request.now_unix).unwrap_or(0);
    let traffic_24h =
        capture_traffic_24h_for_items(capture_state, &item_connection_keys, traffic_now_unix);
    let assistant_inputs_started = crate::benchmark::timer();
    let assistant_baseline_app_keys = contexts
        .iter()
        .map(|context| context.app_key.clone())
        .filter(|key| !key.is_empty())
        .collect::<BTreeSet<_>>();
    let assistant_baseline_apps =
        if assistant_baseline_app_keys.is_empty() || !crate::assistant::learn_normal_enabled(db) {
            HashMap::new()
        } else {
            crate::assistant::baseline_apps_for_keys(db, &assistant_baseline_app_keys)
                .unwrap_or_default()
        };
    crate::benchmark::log_elapsed(
        "scorecard_worker_assistant_inputs",
        || format!("apps={}", assistant_baseline_apps.len()),
        assistant_inputs_started,
    );
    let item_scoring_started = crate::benchmark::timer();
    let mut additive_fact_cache =
        HashMap::<String, Option<crate::catalog::CatalogEntryAdditiveFacts>>::new();
    let mut file_name_match_cache = HashMap::<(String, String), bool>::new();
    let mut linked_service_domain_cache = HashMap::<String, Arc<Vec<String>>>::new();
    let mut domain_purpose_cache =
        HashMap::<String, Vec<crate::catalog::CatalogDomainPurposeTag>>::new();
    let catalog_os = current_catalog_os();
    let home = std::env::var("HOME").ok();
    let mut items = contexts
        .iter()
        .map(|context| {
            let result = score_item(context);
            let features = preference_features(context, &result);
            let suggestion = match &preference_state {
                PreferenceModelState::Ready(model) => suggestion_text(model, &features),
                PreferenceModelState::Insufficient { decisions } => {
                    insufficient_suggestion(*decisions)
                }
                PreferenceModelState::Reset { .. } => "-".to_string(),
            };
            let decision = context.feedback.unwrap_or(-1);
            let conn = newest
                .get(&context.item_key)
                .map(|entry| (*entry.1).clone())
                .unwrap_or_else(|| Connection {
                    key: context.item_key.clone(),
                    app: context.app_name.clone(),
                    exe: context.exe.clone(),
                    pid: 0,
                    proto: context.proto.clone(),
                    local_ip: String::new(),
                    local_port: 0,
                    remote_ip: context.remote_ip.clone(),
                    remote_port: context
                        .remote_ports
                        .first()
                        .map(|port| port.port)
                        .unwrap_or(0),
                    remote_host: context.remote_host.clone(),
                    state: context
                        .states
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "stored".into()),
                    is_local: context.is_local,
                    service: context.service.clone(),
                    service_category: context.service_category.clone(),
                });
            let learning_status = item_learning_status(context);
            let catalog_entry_name = context
                .catalog
                .as_ref()
                .map(|catalog| catalog.entry_name.clone())
                .unwrap_or_default();
            let catalog_category = context
                .catalog
                .as_ref()
                .map(|catalog| catalog.category.clone())
                .unwrap_or_default();
            let catalog_additive_facts = if catalog_entry_name.is_empty() {
                None
            } else {
                additive_fact_cache
                    .entry(catalog_entry_name.clone())
                    .or_insert_with(|| {
                        resources
                            .catalog
                            .additive_facts_for_entry(&catalog_entry_name)
                    })
                    .as_ref()
            };
            let catalog_file_name_match = if catalog_entry_name.is_empty() {
                false
            } else {
                *file_name_match_cache
                    .entry((catalog_entry_name.clone(), context.exe.clone()))
                    .or_insert_with(|| {
                        resources.catalog.exe_file_name_matches_entry_for_platform(
                            &catalog_entry_name,
                            &context.exe,
                            catalog_os,
                        )
                    })
            };
            let catalog_expected_domain_suffixes: Vec<String> = catalog_additive_facts
                .map(|facts| {
                    facts
                        .expected_domains
                        .iter()
                        .map(|fact| fact.domain_suffix.clone())
                        .collect()
                })
                .unwrap_or_default();
            let catalog_linked_service_domain_suffixes = if catalog_entry_name.is_empty() {
                Arc::default()
            } else {
                linked_service_domain_cache
                    .entry(catalog_entry_name.clone())
                    .or_insert_with(|| {
                        Arc::new(
                            resources
                                .catalog
                                .linked_service_domains(&catalog_entry_name),
                        )
                    })
                    .clone()
            };
            let prepared_install_folders = catalog_additive_facts
                .map(|facts| {
                    prepare_install_folder_hints(
                        &facts.location_hints,
                        catalog_os,
                        |name| std::env::var(name).ok(),
                        home.as_deref(),
                    )
                })
                .unwrap_or_default();
            let catalog_domain_purpose_tags = domain_purpose_cache
                .entry(context.host_key.clone())
                .or_insert_with(|| {
                    resources
                        .catalog
                        .domain_purpose_tags_for_domain(&context.host_key)
                })
                .clone();
            let mut destination_purposes = Vec::new();
            for purpose in catalog_domain_purpose_tags
                .iter()
                .map(|tag| tag.purpose.clone())
            {
                if !destination_purposes.contains(&purpose) {
                    destination_purposes.push(purpose);
                }
            }
            let program_file_changed =
                assistant_baseline_apps
                    .get(&context.app_key)
                    .and_then(|baseline| {
                        program_file_changed_fact(
                            &context.exe,
                            &baseline.exe_path,
                            baseline.file_observed,
                            baseline.file_change_detected,
                            baseline.file_size.is_some()
                                && baseline.file_modified_unix_ns.is_some(),
                        )
                    });
            let context_facts = ContextFacts {
                expected_destination: expected_destination_fact(
                    &context.host_key,
                    &catalog_expected_domain_suffixes,
                ),
                destination_purposes,
                dual_use: catalog_additive_facts.is_some_and(|facts| facts.dual_use),
                remote_access: catalog_category.eq_ignore_ascii_case("remote-access"),
                security_program: catalog_category.eq_ignore_ascii_case("security"),
                install_folder_usual: install_folder_fact(
                    &context.exe,
                    &prepared_install_folders.folders,
                    prepared_install_folders.current_os_hint_count,
                    prepared_install_folders.unresolved_hint_count,
                    catalog_os,
                ),
                program_file_changed,
                other_apps_same_destination: Some(
                    destination_apps
                        .get(context.host_key.as_str())
                        .map(|apps| {
                            apps.len().saturating_sub(usize::from(
                                apps.contains(context.app_key.as_str()),
                            ))
                        })
                        .unwrap_or(0),
                ),
                days_seen: network_history_apps
                    .get(&context.app_key)
                    .and_then(|days| u64::try_from(*days).ok())
                    .or_else(|| {
                        context
                            .baseline
                            .map(|baseline| u64::from(baseline.days_observed))
                    }),
                traffic_24h: traffic_24h.get(&context.item_key).copied(),
            };
            ScoredItem {
                item_key: context.item_key.clone(),
                app_key: context.app_key.clone(),
                host_key: context.host_key.clone(),
                app_name: context.app_name.clone(),
                exe: context.exe.clone(),
                destination: context.remote_host.clone(),
                remote_ip: context.remote_ip.clone(),
                proto: context.proto.clone(),
                ports: context.remote_ports.iter().map(|port| port.port).collect(),
                country: context
                    .geo
                    .as_ref()
                    .map(|geo| geo.country_code.clone())
                    .unwrap_or_default(),
                asn: context
                    .geo
                    .as_ref()
                    .map(|geo| geo.asn_org.clone())
                    .unwrap_or_default(),
                service: context.service.clone(),
                catalog_category,
                catalog_entry_name,
                catalog_expected_domain_suffixes,
                catalog_linked_service_domain_suffixes,
                catalog_protected_path: context.catalog.as_ref().is_some_and(|catalog| {
                    catalog.confidence == CatalogConfidence::ProtectedExePath
                }),
                catalog_file_name_match,
                catalog_dual_use: catalog_additive_facts.is_some_and(|facts| facts.dual_use),
                catalog_install_folders: prepared_install_folders.folders,
                catalog_location_hint_count: prepared_install_folders.current_os_hint_count,
                catalog_unresolved_location_hint_count: prepared_install_folders
                    .unresolved_hint_count,
                catalog_background_class: catalog_additive_facts
                    .map(|facts| facts.background_class.clone())
                    .unwrap_or_default(),
                catalog_domain_purpose_tags,
                active_now: active_item_keys.contains(&context.item_key),
                active_leaves_computer: active_leaves_computer_keys.contains(&context.item_key),
                active_outbound_initiation_observed: active_outbound_initiation_keys
                    .contains(&context.item_key),
                is_local: context.is_local,
                first_seen: context.first_seen,
                last_seen: context.last_seen,
                conn,
                result,
                learning_status,
                decision,
                decision_source: feedback_maps.sources.get(&context.item_key).copied(),
                mark_not_applied_text: feedback_maps
                    .blocked_texts
                    .get(&context.item_key)
                    .cloned()
                    .unwrap_or_default(),
                suggestion,
                features,
                context_facts,
                history: Vec::new(),
            }
        })
        .collect::<Vec<_>>();
    crate::benchmark::log_elapsed(
        "scorecard_worker_item_scoring",
        || format!("items={}", items.len()),
        item_scoring_started,
    );
    let history_inputs_started = crate::benchmark::timer();
    let mut histories =
        load_histories(db, items.iter().map(|item| item.item_key.as_str())).unwrap_or_default();
    for item in &mut items {
        item.history = histories.remove(&item.item_key).unwrap_or_default();
    }
    crate::benchmark::log_elapsed(
        "scorecard_worker_history_inputs",
        || format!("items={}", items.len()),
        history_inputs_started,
    );
    items = sorted_items(items, ScoreSort::Score);
    let low_count = items
        .iter()
        .filter(|item| item.result.band == ScoreBand::Low)
        .count();
    let review_count = items
        .iter()
        .filter(|item| item.result.band == ScoreBand::Review)
        .count();
    let high_count = items
        .iter()
        .filter(|item| item.result.band == ScoreBand::HighAttention)
        .count();
    let learning_status = computer_learning_status(learning_enabled, &baselines);
    let item_count = items.len();
    let result = ScorecardRunResult {
        run_id: request.run_id,
        items,
        low_count,
        review_count,
        high_count,
        learning_enabled,
        learning_status,
        generated_at: request.now_unix,
        resort: request.resort,
    };
    crate::benchmark::log_elapsed(
        "scorecard_worker",
        || format!("observations={} items={item_count}", observations.len()),
        benchmark_started,
    );
    result
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/ui_glue.rs"]
mod tests;
