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
mod tests {
    use super::*;

    fn row(
        connection: &str,
        app: &str,
        item: &str,
        owner: &str,
        country: &str,
        bytes: u64,
    ) -> InternetExpansionConnection {
        InternetExpansionConnection {
            connection_key: connection.to_string(),
            app_key: app.to_string(),
            app_name: format!("{app} display"),
            exe: format!("/usr/bin/{app}"),
            pid: 100,
            item_key: item.to_string(),
            network_owner: owner.to_string(),
            country: country.to_string(),
            bytes,
        }
    }

    fn score(item: &str, app: &str, band: i32, attention: i32) -> InternetExpansionScoreOwned {
        InternetExpansionScoreOwned {
            item_key: item.to_string(),
            app_key: app.to_string(),
            band_index: band,
            attention_score: attention,
        }
    }

    #[test]
    fn applications_are_deterministic_capped_and_carry_existing_band_only() {
        let mut rows = Vec::new();
        for index in 0..14 {
            let app = format!("app{index:02}");
            for conn in 0..(15 - index) {
                rows.push(row(
                    &format!("{app}|{conn}"),
                    &app,
                    &format!("{app}|host"),
                    "owner",
                    "country",
                    index as u64,
                ));
            }
        }
        let scores = vec![
            score("app00|host", "app00", 1, 40),
            score("app01|host", "app01", 2, 70),
        ];
        let first = build_internet_expansion(&rows, &scores, None);
        let mut reversed = rows.clone();
        reversed.reverse();
        let second = build_internet_expansion(&reversed, &scores, None);
        assert_eq!(first, second);
        assert_eq!(first.applications.len(), MAX_EXPANDED_APPLICATIONS);
        assert_eq!(first.hidden_applications, 2);
        assert_eq!(first.more_count, 2);
        assert_eq!(
            expansion_click(&first, GRAPH_MORE_NODE_ID),
            InternetExpansionClick::More
        );
        assert!(
            first.virtual_nodes.iter().any(|node| {
                node.kind == GraphVirtualKind::More && node.id == GRAPH_MORE_NODE_ID
            })
        );
        let top = first
            .applications
            .get(&application_node_id("app00"))
            .expect("top application");
        assert_eq!(top.connections, 15);
        assert_eq!(top.band_index, Some(1));
        let second_app = first
            .applications
            .get(&application_node_id("app01"))
            .expect("second application");
        assert_eq!(second_app.band_index, Some(2));
        let unscored = first
            .applications
            .get(&application_node_id("app02"))
            .expect("unscored application");
        assert_eq!(unscored.band_index, None);
        assert!(first.destinations.is_empty());
        assert!(!first.expanded_app_valid);
    }

    #[test]
    fn destinations_group_owner_country_unknowns_and_cap_deterministically() {
        let app_node = application_node_id("browser");
        let mut rows = vec![
            row(
                "c1",
                "browser",
                "browser|one.example",
                "AS1 Example",
                "Finland",
                10,
            ),
            row(
                "c2",
                "browser",
                "browser|two.example",
                "AS1 Example",
                "Finland",
                20,
            ),
            row("c3", "browser", "browser|three.example", "", "", 30),
            row(
                "c4",
                "other",
                "other|other.example",
                "other owner",
                "Sweden",
                40,
            ),
        ];
        for index in 0..20 {
            rows.push(row(
                &format!("extra{index}"),
                "browser",
                &format!("browser|extra{index}"),
                &format!("owner{index}"),
                "Finland",
                1,
            ));
        }
        let scores = vec![
            score("browser|one.example", "browser", 1, 30),
            score("browser|two.example", "browser", 2, 70),
        ];
        let expansion = build_internet_expansion(&rows, &scores, Some(&app_node));
        assert!(expansion.expanded_app_valid);
        assert_eq!(expansion.destinations.len(), MAX_EXPANDED_DESTINATIONS);
        assert_eq!(expansion.hidden_destination_groups, 7);
        assert_eq!(expansion.more_count, 7);
        let grouped = expansion
            .destinations
            .values()
            .find(|destination| destination.network_owner == "AS1 Example")
            .expect("owner/country group");
        assert_eq!(grouped.connections, 2);
        assert_eq!(grouped.bytes, 30);
        assert_eq!(grouped.score_item_key, "browser|two.example");
        assert!(grouped.score_result_exists);
        let unknown = expansion
            .destinations
            .values()
            .find(|destination| destination.network_owner == "unknown network")
            .expect("unknown network group");
        assert_eq!(unknown.country, "unknown country");
        assert!(unknown.node_id.starts_with(GRAPH_DESTINATION_NODE_PREFIX));
    }

    #[test]
    fn click_mapping_distinguishes_app_destination_more_and_physical_nodes() {
        let app_node = application_node_id("browser");
        let rows = vec![row(
            "c1",
            "browser",
            "browser|one.example",
            "owner",
            "country",
            10,
        )];
        let expansion = build_internet_expansion(&rows, &[], Some(&app_node));
        assert_eq!(
            expansion_click(&expansion, &app_node),
            InternetExpansionClick::Application {
                node_id: app_node.clone()
            }
        );
        let destination = expansion
            .destinations
            .keys()
            .next()
            .expect("destination node")
            .clone();
        assert_eq!(
            expansion_click(&expansion, &destination),
            InternetExpansionClick::Destination {
                item_key: "browser|one.example".to_string(),
                score_result_exists: false,
            }
        );
        assert_eq!(
            expansion_click(&expansion, "mac:physical"),
            InternetExpansionClick::NotVirtual
        );
        assert_eq!(
            expansion_click(&expansion, GRAPH_MORE_NODE_ID),
            InternetExpansionClick::NotVirtual
        );
    }

    #[test]
    fn panel_note_matches_owner_exact_text() {
        assert_eq!(
            INTERNET_EXPANSION_PANEL_NOTE,
            "Shows connections this computer made. It does not show other devices' traffic unless forwarding is on."
        );
    }

    #[test]
    fn untrusted_display_text_is_sanitized_and_bounded() {
        let app_node = application_node_id("browser");
        let rows = vec![InternetExpansionConnection {
            network_owner: "bad\u{1b}owner\nwith very long text".repeat(20),
            country: "c\u{0}ountry".to_string(),
            ..row("c1", "browser", "browser|one.example", "", "", 1)
        }];
        let expansion = build_internet_expansion(&rows, &[], Some(&app_node));
        let destination = expansion.destinations.values().next().expect("destination");
        assert!(!destination.network_owner.chars().any(char::is_control));
        assert!(!destination.country.chars().any(char::is_control));
        assert!(destination.network_owner.len() <= MAX_DISPLAY_BYTES + 3);
    }
}
