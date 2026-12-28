use super::{NetworkDevice, THIS_COMPUTER_ID};
use crossbeam_channel::{Receiver, Sender, bounded};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const NETWORK_GRAPH_TAB_ID: i32 = 11;
pub const NETWORK_GRAPH_SETTINGS_INDEX: i32 = 6;
pub const MAX_GRAPH_NODES: usize = 500;
pub const GRAPH_POSITIONS_SETTING: &str = "network_graph_positions";
pub const GRAPH_OVERLAY_SETTING: &str = "network_graph_overlay";
pub const GRAPH_NOTIFY_SETTING: &str = "notify_network_devices";
pub const GRAPH_WORLD_LIMIT: f32 = 1_200.0;
pub const INTERNET_NODE_ID: &str = "internet";
pub const MAX_VIRTUAL_GRAPH_NODES: usize = 40;
pub const GRAPH_APP_NODE_PREFIX: &str = "app:";
pub const GRAPH_DESTINATION_NODE_PREFIX: &str = "dest:";
pub const GRAPH_MORE_NODE_ID: &str = "more:internet";
const MAX_SAVED_POSITIONS: usize = MAX_GRAPH_NODES;
const MAX_VIRTUAL_NODE_ID_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct GraphPosition {
    pub x: f32,
    pub y: f32,
}

pub fn is_virtual_graph_node_id(id: &str) -> bool {
    id.starts_with(GRAPH_APP_NODE_PREFIX)
        || id.starts_with(GRAPH_DESTINATION_NODE_PREFIX)
        || id == GRAPH_MORE_NODE_ID
}

impl GraphPosition {
    fn finite_bounded(self) -> Option<Self> {
        (self.x.is_finite() && self.y.is_finite()).then(|| Self {
            x: self.x.clamp(-GRAPH_WORLD_LIMIT, GRAPH_WORLD_LIMIT),
            y: self.y.clamp(-GRAPH_WORLD_LIMIT, GRAPH_WORLD_LIMIT),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum GraphVirtualKind {
    #[default]
    None,
    Application,
    Destination,
    More,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphVirtualNodeInput {
    pub id: String,
    pub parent_id: String,
    pub kind: GraphVirtualKind,
    pub rank: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphLayoutNode {
    pub id: String,
    pub x: f32,
    pub y: f32,
    pub gateway: bool,
    pub this_computer: bool,
    pub internet: bool,
    pub offline: bool,
    pub cluster: String,
    pub virtual_kind: GraphVirtualKind,
    pub parent_id: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphLayoutResult {
    pub revision: u64,
    pub nodes: Vec<GraphLayoutNode>,
    pub truncated_devices: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphLayoutRequest {
    pub revision: u64,
    pub devices: Vec<NetworkDevice>,
    pub manual_positions: BTreeMap<String, GraphPosition>,
    pub include_internet: bool,
    /// Bounded virtual Internet-expansion nodes. They are deliberately not
    /// looked up in manual_positions: expansion cards are transient views and
    /// must never become persisted user pins.
    pub virtual_nodes: Vec<GraphVirtualNodeInput>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GraphEdgeGeometry {
    pub x1: f32,
    pub y1: f32,
    pub x2: f32,
    pub y2: f32,
    pub center_x: f32,
    pub center_y: f32,
    pub length: f32,
    pub angle_degrees: f32,
}

fn clamp_world(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(-GRAPH_WORLD_LIMIT, GRAPH_WORLD_LIMIT)
    } else {
        0.0
    }
}

pub fn decode_positions(text: &str) -> BTreeMap<String, GraphPosition> {
    let parsed =
        serde_json::from_str::<BTreeMap<String, GraphPosition>>(text.trim()).unwrap_or_default();
    parsed
        .into_iter()
        .filter(|(id, _)| !id.is_empty() && id.len() <= 160 && !is_virtual_graph_node_id(id))
        .filter_map(|(id, position)| position.finite_bounded().map(|position| (id, position)))
        .take(MAX_SAVED_POSITIONS)
        .collect()
}

pub fn encode_positions(positions: &BTreeMap<String, GraphPosition>) -> String {
    let bounded = positions
        .iter()
        .filter(|(id, _)| !id.is_empty() && id.len() <= 160 && !is_virtual_graph_node_id(id))
        .filter_map(|(id, position)| {
            position
                .finite_bounded()
                .map(|position| (id.clone(), position))
        })
        .take(MAX_SAVED_POSITIONS)
        .collect::<BTreeMap<_, _>>();
    serde_json::to_string(&bounded).unwrap_or_else(|_| "{}".to_string())
}

fn placement_priority(device: &NetworkDevice) -> (u8, u8, i64, String) {
    let class = if device.id == THIS_COMPUTER_ID {
        0
    } else if device.gateway {
        1
    } else if device.online {
        2
    } else {
        3
    };
    (
        class,
        if device.online { 0 } else { 1 },
        device.last_seen.saturating_neg(),
        device.id.clone(),
    )
}

fn manually_positioned(
    id: &str,
    manual_positions: &BTreeMap<String, GraphPosition>,
    default_x: f32,
    default_y: f32,
) -> (f32, f32) {
    manual_positions
        .get(id)
        .copied()
        .and_then(GraphPosition::finite_bounded)
        .map(|position| (position.x, position.y))
        .unwrap_or((clamp_world(default_x), clamp_world(default_y)))
}

fn cluster_ring_capacity(radius: f32, spread: f32) -> usize {
    // Leave enough arc for an 88 px card. Very narrow cluster sectors keep a
    // minimum capacity so their rings do not grow without bound; dense caps may
    // touch, but remain deterministic and inside the bounded world.
    ((radius * spread).max(1.0) / 88.0).floor().max(3.0) as usize
}

fn virtual_input_shape_valid(node: &GraphVirtualNodeInput) -> bool {
    if node.id.is_empty()
        || node.id.len() > MAX_VIRTUAL_NODE_ID_BYTES
        || node.parent_id.len() > MAX_VIRTUAL_NODE_ID_BYTES
    {
        return false;
    }
    match node.kind {
        GraphVirtualKind::Application => {
            node.id.starts_with(GRAPH_APP_NODE_PREFIX)
                && node.parent_id == INTERNET_NODE_ID
                && node.id.len() > GRAPH_APP_NODE_PREFIX.len()
        }
        GraphVirtualKind::Destination => {
            node.id.starts_with(GRAPH_DESTINATION_NODE_PREFIX)
                && node.parent_id.starts_with(GRAPH_APP_NODE_PREFIX)
                && node.id.len() > GRAPH_DESTINATION_NODE_PREFIX.len()
        }
        GraphVirtualKind::More => node.id == GRAPH_MORE_NODE_ID,
        GraphVirtualKind::None => false,
    }
}

/// Deterministically orders and bounds worker-owned virtual nodes. If a More
/// marker is present it reserves one of the forty slots so overflow can never
/// silently push the explicit truncation marker out of the graph.
fn normalized_virtual_nodes(virtual_nodes: &[GraphVirtualNodeInput]) -> Vec<GraphVirtualNodeInput> {
    let mut more = None;
    let mut normal = Vec::new();
    for node in virtual_nodes {
        if !virtual_input_shape_valid(node) {
            continue;
        }
        if node.kind == GraphVirtualKind::More {
            if more.is_none() {
                more = Some(node.clone());
            }
        } else {
            normal.push(node.clone());
        }
    }
    normal.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.parent_id.cmp(&right.parent_id))
            .then_with(|| left.rank.cmp(&right.rank))
            .then_with(|| left.id.cmp(&right.id))
    });
    let normal_limit = MAX_VIRTUAL_GRAPH_NODES.saturating_sub(usize::from(more.is_some()));
    normal.truncate(normal_limit);
    if let Some(more) = more {
        normal.push(more);
    }
    normal
}

fn ring_position(center_x: f32, center_y: f32, radius: f32, angle: f32) -> (f32, f32) {
    (
        clamp_world(center_x + angle.cos() * radius),
        clamp_world(center_y + angle.sin() * radius),
    )
}

fn virtual_layout_node(input: &GraphVirtualNodeInput, x: f32, y: f32) -> GraphLayoutNode {
    GraphLayoutNode {
        id: input.id.clone(),
        x,
        y,
        offline: false,
        cluster: "internet-virtual".to_string(),
        virtual_kind: input.kind,
        parent_id: input.parent_id.clone(),
        ..Default::default()
    }
}

/// Deterministic radial layout. The gateway is the hub when one is visible,
/// this computer is placed below it, and interface/virtual clusters receive
/// stable population-proportional angular sectors. Manual positions are exact
/// user pins; unpositioned nodes are derived only from sorted durable
/// identifiers and cluster keys.
pub fn compute_layout(request: &GraphLayoutRequest) -> GraphLayoutResult {
    let mut devices = request.devices.clone();
    devices.sort_by_key(placement_priority);
    let max_devices = MAX_GRAPH_NODES.saturating_sub(usize::from(request.include_internet));
    let truncated_devices = devices.len().saturating_sub(max_devices);
    devices.truncate(max_devices);
    devices.sort_by(|left, right| {
        left.cluster
            .cmp(&right.cluster)
            .then_with(|| left.id.cmp(&right.id))
    });

    let mut nodes = Vec::new();
    let gateways = devices
        .iter()
        .filter(|device| device.gateway)
        .cloned()
        .collect::<Vec<_>>();
    let gateway_count = gateways.len().max(1) as f32;
    for (index, gateway) in gateways.iter().enumerate() {
        let angle = -90.0_f32.to_radians() + (index as f32 / gateway_count) * std::f32::consts::TAU;
        let radius = if gateways.len() == 1 { 0.0 } else { 72.0 };
        let (x, y) = manually_positioned(
            &gateway.id,
            &request.manual_positions,
            angle.cos() * radius,
            angle.sin() * radius,
        );
        nodes.push(GraphLayoutNode {
            id: gateway.id.clone(),
            x,
            y,
            gateway: true,
            this_computer: false,
            internet: false,
            offline: !gateway.online,
            cluster: gateway.cluster.clone(),
            ..Default::default()
        });
    }

    for device in &devices {
        if device.id != THIS_COMPUTER_ID {
            continue;
        }
        let (x, y) = manually_positioned(&device.id, &request.manual_positions, 0.0, 168.0);
        nodes.push(GraphLayoutNode {
            id: device.id.clone(),
            x,
            y,
            gateway: false,
            this_computer: true,
            internet: false,
            offline: false,
            cluster: device.cluster.clone(),
            ..Default::default()
        });
    }

    let ordinary = devices
        .iter()
        .filter(|device| !device.gateway && device.id != THIS_COMPUTER_ID)
        .cloned()
        .collect::<Vec<_>>();
    let mut clusters = ordinary
        .iter()
        .map(|device| device.cluster.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if clusters.is_empty() {
        clusters.push("unknown".to_string());
    }
    let ordinary_count = ordinary.len() as f32;
    let mut sector_start = -90.0_f32.to_radians();
    for cluster in &clusters {
        let members = ordinary
            .iter()
            .filter(|device| device.cluster == *cluster)
            .collect::<Vec<_>>();
        if members.is_empty() {
            continue;
        }
        // Allocate angle proportionally to cluster population. Equal-width
        // sectors would force a large cluster into a narrow arc merely because
        // a few singleton virtual clusters exist; proportional sectors reduce
        // worst-case outer-ring crowding while preserving stable contiguous
        // cluster regions. Automatic positions remain clamped to the bounded
        // world as a final invariant.
        let sector_width = std::f32::consts::TAU * members.len() as f32 / ordinary_count.max(1.0);
        let cluster_angle = sector_start + sector_width * 0.5;
        sector_start += sector_width;
        let spread = sector_width * 0.72;
        let mut ring = 0usize;
        let mut in_ring = 0usize;
        let mut radius = 260.0f32;
        let mut ring_members = cluster_ring_capacity(radius, spread);
        for device in members {
            if in_ring >= ring_members {
                ring += 1;
                in_ring = 0;
                radius = 260.0 + ring as f32 * 64.0;
                ring_members = cluster_ring_capacity(radius, spread);
            }
            let fraction = (in_ring as f32 + 1.0) / (ring_members as f32 + 1.0);
            let stagger = if ring.is_multiple_of(2) {
                0.0
            } else {
                spread / (ring_members as f32 + 1.0) * 0.5
            };
            let angle = cluster_angle - spread * 0.5 + spread * fraction + stagger;
            let (x, y) = manually_positioned(
                &device.id,
                &request.manual_positions,
                angle.cos() * radius,
                angle.sin() * radius,
            );
            nodes.push(GraphLayoutNode {
                id: device.id.clone(),
                x,
                y,
                gateway: false,
                this_computer: false,
                internet: false,
                offline: !device.online,
                cluster: device.cluster.clone(),
                ..Default::default()
            });
            in_ring += 1;
        }
    }

    if request.include_internet {
        let (x, y) = manually_positioned(INTERNET_NODE_ID, &request.manual_positions, 0.0, -156.0);
        nodes.push(GraphLayoutNode {
            id: INTERNET_NODE_ID.to_string(),
            x,
            y,
            gateway: false,
            this_computer: false,
            internet: true,
            offline: false,
            cluster: "internet".to_string(),
            ..Default::default()
        });
    }

    if request.include_internet
        && let Some((internet_x, internet_y)) = nodes
            .iter()
            .find(|node| node.internet)
            .map(|node| (node.x, node.y))
    {
        let virtual_nodes = normalized_virtual_nodes(&request.virtual_nodes);
        let applications = virtual_nodes
            .iter()
            .filter(|node| node.kind == GraphVirtualKind::Application)
            .collect::<Vec<_>>();
        let application_count = applications.len().max(1) as f32;
        let mut application_angles = BTreeMap::new();
        for (index, input) in applications.iter().enumerate() {
            // A 184 px ring gives twelve application cards enough arc to avoid
            // overlapping their 88 px card rectangles in the common full ring.
            let angle =
                -90.0_f32.to_radians() + (index as f32 / application_count) * std::f32::consts::TAU;
            let (x, y) = ring_position(internet_x, internet_y, 184.0, angle);
            application_angles.insert(input.id.clone(), angle);
            nodes.push(virtual_layout_node(input, x, y));
        }

        let destinations = virtual_nodes
            .iter()
            .filter(|node| node.kind == GraphVirtualKind::Destination)
            .collect::<Vec<_>>();
        let mut destination_counts = BTreeMap::<String, usize>::new();
        for input in &destinations {
            *destination_counts
                .entry(input.parent_id.clone())
                .or_default() += 1;
        }
        let mut destination_indexes = BTreeMap::<String, usize>::new();
        for input in destinations {
            let index_in_parent = {
                let index = destination_indexes
                    .entry(input.parent_id.clone())
                    .or_default();
                let current = *index;
                *index += 1;
                current
            };
            let total_in_parent = destination_counts
                .get(&input.parent_id)
                .copied()
                .unwrap_or(1)
                .max(1);
            let parent_angle = application_angles
                .get(&input.parent_id)
                .copied()
                .unwrap_or(-90.0_f32.to_radians());
            let sector_width = if total_in_parent == 1 {
                0.0
            } else {
                (total_in_parent as f32 * 18.0_f32.to_radians()).min(270.0_f32.to_radians())
            };
            let fraction = if total_in_parent == 1 {
                0.5
            } else {
                index_in_parent as f32 / (total_in_parent - 1) as f32
            };
            let angle = parent_angle - sector_width * 0.5 + sector_width * fraction;
            // Alternate two outer rings. Adjacent destination cards therefore
            // receive radial separation even when fifteen entries share the
            // widest deterministic sector around their selected application.
            let radius = if index_in_parent.is_multiple_of(2) {
                316.0
            } else {
                388.0
            };
            let (x, y) = ring_position(internet_x, internet_y, radius, angle);
            nodes.push(virtual_layout_node(input, x, y));
        }

        for input in virtual_nodes
            .iter()
            .filter(|node| node.kind == GraphVirtualKind::More)
        {
            let (x, y) = ring_position(internet_x, internet_y, 116.0, 90.0_f32.to_radians());
            nodes.push(virtual_layout_node(input, x, y));
        }
    }
    nodes.sort_by(|left, right| left.id.cmp(&right.id));
    GraphLayoutResult {
        revision: request.revision,
        nodes,
        truncated_devices,
    }
}

/// Starts the one-shot layout worker. It blocks on requests and therefore
/// performs no timer/polling work while the graph tab is hidden.
pub fn start_layout_worker() -> (Sender<GraphLayoutRequest>, Receiver<GraphLayoutResult>) {
    let (request_tx, request_rx) = bounded::<GraphLayoutRequest>(1);
    let (result_tx, result_rx) = bounded::<GraphLayoutResult>(2);
    std::thread::Builder::new()
        .name("snm-graph".into())
        .spawn(move || {
            while let Ok(first) = request_rx.recv() {
                let mut request = first;
                while let Ok(newer) = request_rx.try_recv() {
                    request = newer;
                }
                let benchmark_started = crate::benchmark::timer();
                let device_count = request.devices.len();
                let result = compute_layout(&request);
                crate::benchmark::log_elapsed(
                    "network_graph_layout",
                    || {
                        format!(
                            "devices={device_count} nodes={} truncated={}",
                            result.nodes.len(),
                            result.truncated_devices
                        )
                    },
                    benchmark_started,
                );
                if result_tx.send(result).is_err() {
                    break;
                }
            }
        })
        .expect("cannot start Network graph layout worker thread");
    (request_tx, result_rx)
}

/// Signature of only the effective device set and fields that influence
/// layout. Raw neighbour evidence is deliberately excluded: it can change for
/// reasons that do not move nodes, while retention pruning or stored-offline
/// carryover can change the effective inventory without new raw evidence.
/// `last_seen` affects only which devices survive the cap, not their final
/// coordinates; the signature therefore records the selected set rather than
/// republishing a new layout for every observed timestamp tick.
pub fn layout_device_signature(devices: &[NetworkDevice], include_internet: bool) -> String {
    use std::fmt::Write;
    let mut selected = devices.iter().collect::<Vec<_>>();
    selected.sort_by_key(|device| placement_priority(device));
    let max_devices = MAX_GRAPH_NODES.saturating_sub(usize::from(include_internet));
    selected.truncate(max_devices);
    selected.sort_by(|left, right| left.id.cmp(&right.id));
    let mut signature = String::new();
    for device in selected {
        let _ = write!(
            signature,
            "d:{}:{}:{}:{};",
            device.id, device.cluster, device.gateway, device.online
        );
    }
    signature
}

pub fn virtual_layout_signature(virtual_nodes: &[GraphVirtualNodeInput]) -> String {
    use std::fmt::Write;
    let mut signature = String::new();
    for node in normalized_virtual_nodes(virtual_nodes) {
        let kind = match node.kind {
            GraphVirtualKind::Application => 1,
            GraphVirtualKind::Destination => 2,
            GraphVirtualKind::More => 3,
            GraphVirtualKind::None => 0,
        };
        let _ = write!(
            signature,
            "v:{}:{}:{}:{};",
            kind, node.parent_id, node.rank, node.id
        );
    }
    signature
}

pub fn graph_input_signature(
    inventory_signature: &str,
    positions: &BTreeMap<String, GraphPosition>,
    include_internet: bool,
    virtual_nodes: &[GraphVirtualNodeInput],
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    inventory_signature.hash(&mut hasher);
    include_internet.hash(&mut hasher);
    virtual_layout_signature(virtual_nodes).hash(&mut hasher);
    for (id, position) in positions {
        if is_virtual_graph_node_id(id) {
            continue;
        }
        id.hash(&mut hasher);
        position.x.to_bits().hash(&mut hasher);
        position.y.to_bits().hash(&mut hasher);
    }
    hasher.finish().max(1)
}

pub fn should_request_layout(
    current_tab: i32,
    window_visible: bool,
    input_signature: u64,
    applied_signature: u64,
    in_flight: bool,
) -> bool {
    window_visible
        && current_tab == NETWORK_GRAPH_TAB_ID
        && !in_flight
        && input_signature != applied_signature
}

pub fn edge_geometry(x1: f32, y1: f32, x2: f32, y2: f32) -> GraphEdgeGeometry {
    let dx = x2 - x1;
    let dy = y2 - y1;
    let length = dx.hypot(dy);
    GraphEdgeGeometry {
        x1,
        y1,
        x2,
        y2,
        center_x: (x1 + x2) * 0.5,
        center_y: (y1 + y2) * 0.5,
        length,
        angle_degrees: if length <= f32::EPSILON {
            0.0
        } else {
            dy.atan2(dx).to_degrees()
        },
    }
}

/// Overlay width uses exact captured byte totals when they exist. Without
/// capture the only honest local evidence is connection count, so width grows
/// much more slowly and the UI labels that fallback explicitly.
pub fn traffic_thickness(connections: u32, bytes: u64) -> f32 {
    if bytes > 0 {
        (1.5 + (bytes as f32).log10().max(0.0) * 0.55).min(7.0)
    } else {
        (1.0 + connections.min(12) as f32 * 0.28).min(4.5)
    }
}

pub fn fit_view(
    nodes: &[GraphLayoutNode],
    viewport_width: f32,
    viewport_height: f32,
) -> (f32, f32, f32) {
    if nodes.is_empty() || viewport_width <= 1.0 || viewport_height <= 1.0 {
        return (1.0, 0.0, 0.0);
    }
    let min_x = nodes
        .iter()
        .map(|node| node.x)
        .fold(f32::INFINITY, f32::min)
        - 76.0;
    let max_x = nodes
        .iter()
        .map(|node| node.x)
        .fold(f32::NEG_INFINITY, f32::max)
        + 76.0;
    let min_y = nodes
        .iter()
        .map(|node| node.y)
        .fold(f32::INFINITY, f32::min)
        - 76.0;
    let max_y = nodes
        .iter()
        .map(|node| node.y)
        .fold(f32::NEG_INFINITY, f32::max)
        + 76.0;
    let world_width = (max_x - min_x).max(120.0);
    let world_height = (max_y - min_y).max(120.0);
    let zoom = (viewport_width / world_width)
        .min(viewport_height / world_height)
        .clamp(0.25, 2.5);
    (zoom, (min_x + max_x) * 0.5, (min_y + max_y) * 0.5)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GraphNodeVisuals {
    pub opacity: f32,
    pub corner_radius: f32,
    pub offline_label: &'static str,
}

/// Offline state deliberately changes opacity, corner shape, and text. The
/// text/shape channel means the state is not encoded by color alone.
pub fn node_visuals(offline: bool) -> GraphNodeVisuals {
    if offline {
        GraphNodeVisuals {
            opacity: 0.52,
            corner_radius: 4.0,
            offline_label: "offline",
        }
    } else {
        GraphNodeVisuals {
            opacity: 1.0,
            corner_radius: 13.0,
            offline_label: "",
        }
    }
}

pub fn node_visible_in_viewport(
    node_x: f32,
    node_y: f32,
    pan_x: f32,
    pan_y: f32,
    zoom: f32,
    viewport_width: f32,
    viewport_height: f32,
) -> bool {
    let screen_x = (node_x - pan_x) * zoom + viewport_width * 0.5;
    let screen_y = (node_y - pan_y) * zoom + viewport_height * 0.5;
    screen_x >= -96.0
        && screen_x <= viewport_width + 96.0
        && screen_y >= -96.0
        && screen_y <= viewport_height + 96.0
}

pub fn settings_category_or_zero(category: i32, count: usize) -> usize {
    if category >= 0 && (category as usize) < count {
        category as usize
    } else {
        0
    }
}

pub fn network_graph_settings_titles() -> [&'static str; 9] {
    [
        "General",
        "Network",
        "Threat intelligence",
        "Adblock lists",
        "Data & storage",
        "Scorecard",
        "Network graph",
        "Assistant",
        "About",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::DeviceKind;

    fn device(id: &str, cluster: &str, online: bool) -> NetworkDevice {
        NetworkDevice {
            id: id.to_string(),
            ipv4_addresses: vec![format!("192.168.1.{}", id.len() % 200 + 2)],
            kind: DeviceKind::Unknown,
            last_seen: id.len() as i64,
            online,
            cluster: cluster.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn layout_is_deterministic_and_bounded() {
        let mut devices = vec![NetworkDevice {
            id: THIS_COMPUTER_ID.to_string(),
            kind: DeviceKind::ThisComputer,
            online: true,
            cluster: "host:this-computer".into(),
            ..Default::default()
        }];
        devices.push(NetworkDevice {
            id: "mac:aa:bb:cc:00:00:01".into(),
            gateway: true,
            online: true,
            cluster: "physical:enp1s0".into(),
            ..Default::default()
        });
        for index in 0_usize..80 {
            devices.push(device(
                &format!("mac:aa:bb:cc:00:01:{index:02x}"),
                if index.is_multiple_of(2) {
                    "physical:enp1s0"
                } else {
                    "virtual:docker0"
                },
                !index.is_multiple_of(3),
            ));
        }
        let request = GraphLayoutRequest {
            revision: 7,
            devices,
            include_internet: true,
            ..Default::default()
        };
        let first = compute_layout(&request);
        let second = compute_layout(&request);
        assert_eq!(first, second);
        assert_eq!(first.revision, 7);
        assert!(first.nodes.len() <= MAX_GRAPH_NODES);
        assert!(first.nodes.iter().any(|node| node.internet));
        assert!(first.nodes.iter().any(|node| node.this_computer));
        assert!(first.nodes.iter().any(|node| node.gateway));
        for node in &first.nodes {
            assert!(node.x.abs() <= GRAPH_WORLD_LIMIT);
            assert!(node.y.abs() <= GRAPH_WORLD_LIMIT);
        }
    }

    #[test]
    fn layout_caps_to_five_hundred_nodes() {
        let mut devices = Vec::new();
        for index in 0..650 {
            devices.push(device(
                &format!("ip:192.168.2.{index}"),
                "physical:enp1s0",
                true,
            ));
        }
        let result = compute_layout(&GraphLayoutRequest {
            devices,
            include_internet: true,
            ..Default::default()
        });
        assert_eq!(result.nodes.len(), MAX_GRAPH_NODES);
        assert_eq!(result.truncated_devices, 151);
        for node in &result.nodes {
            assert!(node.x.abs() <= GRAPH_WORLD_LIMIT);
            assert!(node.y.abs() <= GRAPH_WORLD_LIMIT);
        }
    }

    #[test]
    fn layout_device_signature_tracks_effective_inventory() {
        let devices = vec![device("mac:aa:bb:cc:00:00:03", "physical:enp1s0", true)];
        let signature = layout_device_signature(&devices, true);
        assert_eq!(signature, layout_device_signature(&devices, true));
        let mut newer = devices.clone();
        newer[0].last_seen += 1;
        assert_eq!(signature, layout_device_signature(&newer, true));
        let mut offline = devices.clone();
        offline[0].online = false;
        assert_ne!(signature, layout_device_signature(&offline, true));
        assert_ne!(signature, layout_device_signature(&[], true));
    }

    #[test]
    fn manual_positions_round_trip_and_win() {
        let mut positions = BTreeMap::new();
        positions.insert(
            "mac:aa:bb:cc:00:00:02".to_string(),
            GraphPosition {
                x: 321.5,
                y: -123.0,
            },
        );
        let encoded = encode_positions(&positions);
        assert_eq!(decode_positions(&encoded), positions);
        assert!(decode_positions("not json").is_empty());
        let mut with_virtual = positions.clone();
        with_virtual.insert(
            "app:transient".to_string(),
            GraphPosition { x: 1.0, y: 2.0 },
        );
        assert!(!encode_positions(&with_virtual).contains("app:transient"));
        assert_eq!(
            decode_positions(&encode_positions(&with_virtual)),
            positions
        );
        let mut test_device = device("mac:aa:bb:cc:00:00:02", "physical:enp1s0", true);
        test_device.gateway = true;
        let result = compute_layout(&GraphLayoutRequest {
            devices: vec![test_device],
            manual_positions: positions,
            ..Default::default()
        });
        let node = result
            .nodes
            .iter()
            .find(|node| node.id == "mac:aa:bb:cc:00:00:02")
            .expect("gateway node");
        assert!((node.x - 321.5).abs() < f32::EPSILON);
        assert!((node.y + 123.0).abs() < f32::EPSILON);

        let mut internet_positions = BTreeMap::new();
        internet_positions.insert(
            INTERNET_NODE_ID.to_string(),
            GraphPosition { x: 44.0, y: -88.0 },
        );
        let internet_result = compute_layout(&GraphLayoutRequest {
            devices: Vec::new(),
            manual_positions: internet_positions,
            include_internet: true,
            ..Default::default()
        });
        let internet = internet_result
            .nodes
            .iter()
            .find(|node| node.internet)
            .expect("internet node");
        assert!((internet.x - 44.0).abs() < f32::EPSILON);
        assert!((internet.y + 88.0).abs() < f32::EPSILON);
    }

    fn virtual_input(
        id: &str,
        parent: &str,
        kind: GraphVirtualKind,
        rank: u32,
    ) -> GraphVirtualNodeInput {
        GraphVirtualNodeInput {
            id: id.to_string(),
            parent_id: parent.to_string(),
            kind,
            rank,
        }
    }

    #[test]
    fn virtual_layout_is_deterministic_and_capped_with_more_marker() {
        let mut virtual_nodes = Vec::new();
        for index in 0..48 {
            virtual_nodes.push(virtual_input(
                &format!("app:example{index:02}"),
                INTERNET_NODE_ID,
                GraphVirtualKind::Application,
                index,
            ));
        }
        virtual_nodes.push(virtual_input(
            GRAPH_MORE_NODE_ID,
            INTERNET_NODE_ID,
            GraphVirtualKind::More,
            0,
        ));
        let request = GraphLayoutRequest {
            devices: Vec::new(),
            include_internet: true,
            virtual_nodes,
            ..Default::default()
        };
        let first = compute_layout(&request);
        let second = compute_layout(&request);
        assert_eq!(first, second);
        let virtual_count = first
            .nodes
            .iter()
            .filter(|node| node.virtual_kind != GraphVirtualKind::None)
            .count();
        assert_eq!(virtual_count, MAX_VIRTUAL_GRAPH_NODES);
        assert_eq!(
            first
                .nodes
                .iter()
                .filter(|node| node.virtual_kind == GraphVirtualKind::More)
                .count(),
            1
        );
        assert!(first.nodes.iter().any(|node| node.internet));
        for node in first.nodes.iter().filter(|node| {
            node.virtual_kind == GraphVirtualKind::Application
                || node.virtual_kind == GraphVirtualKind::Destination
        }) {
            assert!(node.cluster == "internet-virtual");
            assert!(!node.parent_id.is_empty());
        }
    }

    #[test]
    fn collapsing_virtual_expansion_restores_exact_physical_layout() {
        let devices = vec![
            NetworkDevice {
                id: THIS_COMPUTER_ID.to_string(),
                kind: DeviceKind::ThisComputer,
                online: true,
                cluster: "host:this-computer".into(),
                ..Default::default()
            },
            NetworkDevice {
                id: "mac:aa:bb:cc:00:00:01".into(),
                gateway: true,
                online: true,
                cluster: "physical:enp1s0".into(),
                ..Default::default()
            },
            device("mac:aa:bb:cc:00:00:02", "physical:enp1s0", true),
        ];
        let base_request = GraphLayoutRequest {
            revision: 10,
            devices: devices.clone(),
            include_internet: true,
            ..Default::default()
        };
        let base = compute_layout(&base_request);
        let expanded = compute_layout(&GraphLayoutRequest {
            virtual_nodes: vec![
                virtual_input(
                    "app:browser",
                    INTERNET_NODE_ID,
                    GraphVirtualKind::Application,
                    0,
                ),
                virtual_input("dest:abc", "app:browser", GraphVirtualKind::Destination, 0),
                virtual_input(
                    GRAPH_MORE_NODE_ID,
                    INTERNET_NODE_ID,
                    GraphVirtualKind::More,
                    0,
                ),
            ],
            ..base_request.clone()
        });
        assert!(
            expanded
                .nodes
                .iter()
                .any(|node| node.virtual_kind == GraphVirtualKind::Application)
        );
        let collapsed_physical = expanded
            .nodes
            .iter()
            .filter(|node| node.virtual_kind == GraphVirtualKind::None)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(collapsed_physical, base.nodes);
        let collapsed = compute_layout(&base_request);
        assert_eq!(collapsed.nodes, base.nodes);
    }

    #[test]
    fn virtual_nodes_change_layout_signature_but_are_not_positioned_from_saved_pins() {
        let virtual_nodes = vec![virtual_input(
            "app:browser",
            INTERNET_NODE_ID,
            GraphVirtualKind::Application,
            0,
        )];
        let inventory = layout_device_signature(&[], true);
        let positions = BTreeMap::from([(
            "app:browser".to_string(),
            GraphPosition { x: 999.0, y: 999.0 },
        )]);
        let without = graph_input_signature(&inventory, &BTreeMap::new(), true, &[]);
        let without_with_stray_pin = graph_input_signature(&inventory, &positions, true, &[]);
        let with = graph_input_signature(&inventory, &positions, true, &virtual_nodes);
        assert_eq!(without, without_with_stray_pin);
        assert_ne!(without, with);
        let result = compute_layout(&GraphLayoutRequest {
            devices: Vec::new(),
            manual_positions: positions,
            include_internet: true,
            virtual_nodes,
            ..Default::default()
        });
        let app = result
            .nodes
            .iter()
            .find(|node| node.id == "app:browser")
            .expect("virtual app node");
        assert!((app.x - 999.0).abs() > 1.0 && (app.y - 999.0).abs() > 1.0);
    }

    #[test]
    fn hidden_tab_never_requests_layout() {
        assert!(!should_request_layout(1, true, 2, 1, false));
        assert!(!should_request_layout(
            NETWORK_GRAPH_TAB_ID,
            false,
            2,
            1,
            false
        ));
        assert!(!should_request_layout(
            NETWORK_GRAPH_TAB_ID,
            true,
            2,
            1,
            true
        ));
        assert!(should_request_layout(
            NETWORK_GRAPH_TAB_ID,
            true,
            2,
            1,
            false
        ));
    }

    #[test]
    fn edge_geometry_and_traffic_width_are_bounded() {
        let edge = edge_geometry(0.0, 0.0, 30.0, 40.0);
        assert!((edge.length - 50.0).abs() < f32::EPSILON);
        assert!((edge.angle_degrees - 53.13).abs() < 0.01);
        assert!(traffic_thickness(1, 0) < traffic_thickness(12, 0));
        assert!(traffic_thickness(1, 100) < traffic_thickness(1, 10_000_000));
        assert!(traffic_thickness(100, u64::MAX) <= 7.0);
    }

    #[test]
    fn viewport_culling_and_fit_are_deterministic() {
        let nodes = vec![
            GraphLayoutNode {
                id: "a".into(),
                x: -100.0,
                y: 0.0,
                ..Default::default()
            },
            GraphLayoutNode {
                id: "b".into(),
                x: 100.0,
                y: 50.0,
                ..Default::default()
            },
        ];
        let fit = fit_view(&nodes, 800.0, 600.0);
        let repeat = fit_view(&nodes, 800.0, 600.0);
        assert_eq!(
            (fit.0.to_bits(), fit.1.to_bits(), fit.2.to_bits()),
            (repeat.0.to_bits(), repeat.1.to_bits(), repeat.2.to_bits())
        );
        assert!(node_visible_in_viewport(
            0.0, 0.0, 0.0, 0.0, 1.0, 800.0, 600.0
        ));
        assert!(!node_visible_in_viewport(
            10_000.0, 0.0, 0.0, 0.0, 1.0, 800.0, 600.0
        ));
    }

    #[test]
    fn offline_node_visuals_are_not_color_only() {
        let offline = node_visuals(true);
        let online = node_visuals(false);
        assert_eq!(offline.offline_label, "offline");
        assert!(offline.opacity < online.opacity);
        assert_ne!(offline.corner_radius, online.corner_radius);
        assert_eq!(online.offline_label, "");
    }

    #[test]
    fn network_graph_settings_index_matches_ui() {
        let titles = network_graph_settings_titles();
        assert_eq!(
            titles[NETWORK_GRAPH_SETTINGS_INDEX as usize],
            "Network graph"
        );
        assert_eq!(titles.len(), 9);
        assert_eq!(settings_category_or_zero(-1, titles.len()), 0);
        assert_eq!(settings_category_or_zero(99, titles.len()), 0);
        assert_eq!(
            settings_category_or_zero(NETWORK_GRAPH_SETTINGS_INDEX, titles.len()),
            NETWORK_GRAPH_SETTINGS_INDEX as usize
        );

        // Keep the pure helper honest against the real Slint settings/tab
        // declarations without compiling the UI crate in this library test.
        let ui_source = include_str!("../ui.rs");
        assert!(ui_source.contains(
            r#"settings_titles: ["General", "Network", "Threat intelligence", "Adblock lists", "Data & storage", "Scorecard", "Network graph", "Assistant", "About"]"#
        ));
        assert!(ui_source.contains("settings_category_safe"));
        assert!(ui_source.contains("if root.settings_category_safe == 7: VerticalLayout"));
        assert!(ui_source.contains("if root.settings_category_safe == 8: VerticalLayout"));
        assert!(ui_source.contains("text: root.about_changelog"));
        assert!(ui_source.contains("selected: root.current_tab == 11"));
        assert!(ui_source.contains("if root.current_tab == 11: NetworkGraphTab"));

        let main_source = include_str!("../main.rs");
        assert!(main_source.contains("set_about_version(env!(\"CARGO_PKG_VERSION\").into())"));
        assert!(
            main_source
                .contains("set_about_changelog(include_str!(\"../../../CHANGELOG.md\").into())")
        );
    }

    #[test]
    fn forwarding_off_device_rule_actions_are_visible_but_disabled() {
        // NG-13/FD03 integration is declarative Slint UI. Keep this pure source
        // regression check in the non-UI library so the implementation phase can
        // prove the action cannot silently vanish when forwarding is disabled.
        let ui_source = include_str!("../ui.rs");
        assert!(
            ui_source.contains("if root.detail_item_key != \"this-computer\": DetailActionButton")
        );
        assert!(ui_source.contains("enabled: root.network_forwarding_available"));
        assert!(ui_source.contains(
            "Forwarding is off or unavailable; enable Firewall → Forwarding to create device rules"
        ));
    }
}
