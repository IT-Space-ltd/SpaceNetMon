use super::graph::{
    GRAPH_APP_NODE_PREFIX, GRAPH_DESTINATION_NODE_PREFIX, GRAPH_MORE_NODE_ID, GraphVirtualKind,
    GraphVirtualNodeInput, INTERNET_NODE_ID,
};
use crate::assistant::facts::sanitize_fact_text;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_EXPANDED_APPLICATIONS: usize = 12;
pub const MAX_EXPANDED_DESTINATIONS: usize = 15;
pub const INTERNET_EXPANSION_PANEL_NOTE: &str = "Shows connections this computer made. It does not show other devices' traffic unless forwarding is on.";
const MAX_INLINE_NODE_KEY_BYTES: usize = 240;
const MAX_DISPLAY_BYTES: usize = 120;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InternetExpansionConnection {
    pub connection_key: String,
    pub app_key: String,
    pub app_name: String,
    pub exe: String,
    pub pid: u32,
    pub item_key: String,
    pub network_owner: String,
    pub country: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InternetExpansionScoreOwned {
    pub item_key: String,
    pub app_key: String,
    pub band_index: i32,
    pub attention_score: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InternetExpansionApp {
    pub node_id: String,
    pub app_key: String,
    pub app_name: String,
    pub exe: String,
    pub pid: u32,
    pub connections: u32,
    pub bytes: u64,
    pub band_index: Option<i32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InternetExpansionDestination {
    pub node_id: String,
    pub parent_node_id: String,
    pub network_owner: String,
    pub country: String,
    pub connections: u32,
    pub bytes: u64,
    pub score_item_key: String,
    pub score_result_exists: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InternetExpansion {
    pub virtual_nodes: Vec<GraphVirtualNodeInput>,
    pub applications: BTreeMap<String, InternetExpansionApp>,
    pub destinations: BTreeMap<String, InternetExpansionDestination>,
    pub hidden_applications: usize,
    pub hidden_destination_groups: usize,
    pub more_count: usize,
    pub expanded_app_valid: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InternetExpansionClick {
    Application {
        node_id: String,
    },
    Destination {
        item_key: String,
        score_result_exists: bool,
    },
    More,
    NotVirtual,
}

fn truncate_bytes(value: &str, max_bytes: usize) -> String {
    let mut end = 0;
    for (index, character) in value.char_indices() {
        let next = index + character.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    value[..end].to_string()
}

fn clean_key(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .collect::<String>()
}

fn clean_display(value: &str, fallback: &str) -> String {
    let cleaned = truncate_bytes(&sanitize_fact_text(value), MAX_DISPLAY_BYTES);
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn stable_hash(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn hash_hex(text: &str) -> String {
    format!("{:016x}", stable_hash(text))
}

pub fn application_node_id(app_key: &str) -> String {
    let key = clean_key(app_key);
    if key.len() <= MAX_INLINE_NODE_KEY_BYTES {
        format!("{GRAPH_APP_NODE_PREFIX}{key}")
    } else {
        format!("{GRAPH_APP_NODE_PREFIX}h:{}", hash_hex(&key))
    }
}

fn destination_node_id(parent_node_id: &str, group_key: &str) -> String {
    format!(
        "{GRAPH_DESTINATION_NODE_PREFIX}{}:{}",
        hash_hex(parent_node_id),
        hash_hex(group_key)
    )
}

#[derive(Default)]
struct ApplicationAccumulator {
    app_key: String,
    node_id: String,
    app_name: String,
    exe: String,
    pid: u32,
    connections: u32,
    bytes: u64,
}

#[derive(Default)]
struct DestinationAccumulator {
    group_key: String,
    network_owner: String,
    country: String,
    connections: u32,
    bytes: u64,
    item_keys: BTreeSet<String>,
}

fn normalized_rows(
    connections: &[InternetExpansionConnection],
) -> Vec<InternetExpansionConnection> {
    let mut rows = connections
        .iter()
        .filter(|row| !row.app_key.trim().is_empty() && !row.item_key.trim().is_empty())
        .cloned()
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        left.app_key
            .cmp(&right.app_key)
            .then_with(|| left.item_key.cmp(&right.item_key))
            .then_with(|| left.connection_key.cmp(&right.connection_key))
            .then_with(|| left.app_name.cmp(&right.app_name))
            .then_with(|| left.exe.cmp(&right.exe))
            .then_with(|| left.pid.cmp(&right.pid))
            .then_with(|| left.network_owner.cmp(&right.network_owner))
            .then_with(|| left.country.cmp(&right.country))
    });
    rows
}

/// Builds the bounded, deterministic Internet-expansion projection exclusively
/// from live rows and scorecard results that already exist. The caller owns
/// live-row eligibility and GeoIP resolution; this function performs no I/O,
/// no scoring, and no work that can start a Scorecard run.
pub fn build_internet_expansion(
    connections: &[InternetExpansionConnection],
    scores: &[InternetExpansionScoreOwned],
    expanded_app: Option<&str>,
) -> InternetExpansion {
    let rows = normalized_rows(connections);
    let mut applications = BTreeMap::<String, ApplicationAccumulator>::new();
    for row in &rows {
        let app_key = clean_key(&row.app_key);
        if app_key.is_empty() {
            continue;
        }
        let entry = applications
            .entry(app_key.clone())
            .or_insert_with(|| ApplicationAccumulator {
                node_id: application_node_id(&app_key),
                app_key: app_key.clone(),
                app_name: clean_display(&row.app_name, "unknown application"),
                exe: row.exe.clone(),
                pid: row.pid,
                ..Default::default()
            });
        entry.connections = entry.connections.saturating_add(1);
        entry.bytes = entry.bytes.saturating_add(row.bytes);
    }

    let mut score_by_item = BTreeMap::new();
    let mut best_band_by_app = BTreeMap::<String, (i32, i32, String)>::new();
    for score in scores {
        if score.item_key.is_empty() || score.app_key.is_empty() {
            continue;
        }
        score_by_item.insert(
            score.item_key.clone(),
            (score.band_index, score.attention_score),
        );
        let candidate = (
            score.attention_score,
            score.band_index,
            score.item_key.clone(),
        );
        match best_band_by_app.entry(score.app_key.clone()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let current = entry.get();
                if candidate.0 > current.0
                    || (candidate.0 == current.0 && candidate.1 > current.1)
                    || (candidate.0 == current.0
                        && candidate.1 == current.1
                        && candidate.2 < current.2)
                {
                    entry.insert(candidate);
                }
            }
        }
    }

    let total_applications = applications.len();
    let mut ordered_applications = applications.into_values().collect::<Vec<_>>();
    ordered_applications.sort_by(|left, right| {
        right
            .connections
            .cmp(&left.connections)
            .then_with(|| right.bytes.cmp(&left.bytes))
            .then_with(|| left.app_key.cmp(&right.app_key))
    });
    let hidden_applications = total_applications.saturating_sub(MAX_EXPANDED_APPLICATIONS);
    ordered_applications.truncate(MAX_EXPANDED_APPLICATIONS);

    let expanded_app_valid = expanded_app.is_some_and(|node_id| {
        ordered_applications
            .iter()
            .any(|application| application.node_id == node_id)
    });
    let selected_app_node = expanded_app
        .filter(|node_id| {
            ordered_applications
                .iter()
                .any(|application| application.node_id == *node_id)
        })
        .map(str::to_string);

    let mut output = InternetExpansion {
        hidden_applications,
        expanded_app_valid,
        ..Default::default()
    };
    for (index, application) in ordered_applications.iter().enumerate() {
        let node_id = application.node_id.clone();
        output.virtual_nodes.push(GraphVirtualNodeInput {
            id: node_id.clone(),
            parent_id: INTERNET_NODE_ID.to_string(),
            kind: GraphVirtualKind::Application,
            rank: index as u32,
        });
        output.applications.insert(
            node_id.clone(),
            InternetExpansionApp {
                node_id,
                app_key: application.app_key.clone(),
                app_name: application.app_name.clone(),
                exe: application.exe.clone(),
                pid: application.pid,
                connections: application.connections,
                bytes: application.bytes,
                band_index: best_band_by_app
                    .get(&application.app_key)
                    .map(|(_, band, _)| *band),
            },
        );
    }

    let mut hidden_destination_groups = 0_usize;
    if let Some(selected_app_node) = selected_app_node {
        let mut groups = BTreeMap::<String, DestinationAccumulator>::new();
        for row in rows
            .iter()
            .filter(|row| application_node_id(&clean_key(&row.app_key)) == selected_app_node)
        {
            let owner = clean_display(&row.network_owner, "unknown network");
            let country = clean_display(&row.country, "unknown country");
            let group_key = format!("{}\u{1f}{}", owner.to_lowercase(), country.to_lowercase());
            let entry = groups
                .entry(group_key.clone())
                .or_insert_with(|| DestinationAccumulator {
                    group_key,
                    network_owner: owner.clone(),
                    country: country.clone(),
                    ..Default::default()
                });
            entry.connections = entry.connections.saturating_add(1);
            entry.bytes = entry.bytes.saturating_add(row.bytes);
            entry.item_keys.insert(row.item_key.clone());
        }
        let total_groups = groups.len();
        let mut ordered_groups = groups.into_values().collect::<Vec<_>>();
        ordered_groups.sort_by(|left, right| {
            right
                .connections
                .cmp(&left.connections)
                .then_with(|| right.bytes.cmp(&left.bytes))
                .then_with(|| left.network_owner.cmp(&right.network_owner))
                .then_with(|| left.country.cmp(&right.country))
                .then_with(|| left.group_key.cmp(&right.group_key))
        });
        hidden_destination_groups = total_groups.saturating_sub(MAX_EXPANDED_DESTINATIONS);
        ordered_groups.truncate(MAX_EXPANDED_DESTINATIONS);
        for (index, group) in ordered_groups.iter().enumerate() {
            let node_id = destination_node_id(&selected_app_node, &group.group_key);
            let mut best_scored: Option<(i32, i32, String)> = None;
            for item_key in &group.item_keys {
                if let Some((band, attention)) = score_by_item.get(item_key) {
                    let candidate = (*attention, *band, item_key.clone());
                    if best_scored.as_ref().is_none_or(|current| {
                        candidate.0 > current.0
                            || (candidate.0 == current.0 && candidate.1 > current.1)
                            || (candidate.0 == current.0
                                && candidate.1 == current.1
                                && candidate.2 < current.2)
                    }) {
                        best_scored = Some(candidate);
                    }
                }
            }
            let (score_item_key, score_result_exists) = best_scored
                .map(|(_, _, key)| (key, true))
                .or_else(|| {
                    group
                        .item_keys
                        .iter()
                        .next()
                        .cloned()
                        .map(|key| (key, false))
                })
                .unwrap_or_default();
            output.virtual_nodes.push(GraphVirtualNodeInput {
                id: node_id.clone(),
                parent_id: selected_app_node.clone(),
                kind: GraphVirtualKind::Destination,
                rank: index as u32,
            });
            output.destinations.insert(
                node_id.clone(),
                InternetExpansionDestination {
                    node_id,
                    parent_node_id: selected_app_node.clone(),
                    network_owner: group.network_owner.clone(),
                    country: group.country.clone(),
                    connections: group.connections,
                    bytes: group.bytes,
                    score_item_key,
                    score_result_exists,
                },
            );
        }
    }
    output.hidden_destination_groups = hidden_destination_groups;
    output.more_count = hidden_applications.saturating_add(hidden_destination_groups);
    if output.more_count > 0 {
        output.virtual_nodes.push(GraphVirtualNodeInput {
            id: GRAPH_MORE_NODE_ID.to_string(),
            parent_id: INTERNET_NODE_ID.to_string(),
            kind: GraphVirtualKind::More,
            rank: 0,
        });
    }
    output
}

pub fn expansion_click(expansion: &InternetExpansion, node_id: &str) -> InternetExpansionClick {
    if expansion.applications.contains_key(node_id) {
        return InternetExpansionClick::Application {
            node_id: node_id.to_string(),
        };
    }
    if let Some(destination) = expansion.destinations.get(node_id) {
        return InternetExpansionClick::Destination {
            item_key: destination.score_item_key.clone(),
            score_result_exists: destination.score_result_exists,
        };
    }
    if node_id == GRAPH_MORE_NODE_ID && expansion.more_count > 0 {
        return InternetExpansionClick::More;
    }
    InternetExpansionClick::NotVirtual
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/network/graph_expand.rs"]
mod tests;
