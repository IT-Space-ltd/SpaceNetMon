use super::model::{GatewayInfo, NeighborEntry, mac_is_usable, normalize_mac};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn parse_proc_hex_u32(value: &str) -> Option<u32> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u32::from_str_radix(digits, 16).ok()
}

pub(crate) fn parse_proc_net_arp(text: &str) -> Vec<NeighborEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            if parts.len() < 6 {
                return None;
            }
            let ip = parts[0].parse::<IpAddr>().ok()?;
            let mac = normalize_mac(parts[3]);
            if !mac_is_usable(&mac) {
                return None;
            }
            let complete = parse_proc_hex_u32(parts[2])
                .map(|flags| flags & 0x2 != 0)
                .unwrap_or(false);
            Some(NeighborEntry {
                ip,
                mac,
                interface: parts[5].to_string(),
                state: if complete { "complete" } else { "incomplete" }.into(),
            })
        })
        .collect()
}

pub(crate) fn parse_ip_neigh(text: &str) -> Vec<NeighborEntry> {
    text.lines().filter_map(parse_ip_neigh_line).collect()
}

fn parse_ip_neigh_line(line: &str) -> Option<NeighborEntry> {
    let parts = line.split_whitespace().collect::<Vec<_>>();
    if parts.len() < 2 {
        return None;
    }
    let ip = parts[0].parse::<IpAddr>().ok()?;
    let mut interface = String::new();
    let mut mac = String::new();
    let mut state = String::new();
    let mut index = 1;
    while index < parts.len() {
        match parts[index] {
            "dev" if index + 1 < parts.len() => {
                interface = parts[index + 1].to_string();
                index += 2;
            }
            "lladdr" if index + 1 < parts.len() => {
                mac = normalize_mac(parts[index + 1]);
                index += 2;
            }
            "router" | "proxy" => {
                index += 1;
            }
            token => {
                let lower = token.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "reachable"
                        | "stale"
                        | "delay"
                        | "probe"
                        | "failed"
                        | "incomplete"
                        | "permanent"
                        | "noarp"
                        | "none"
                ) {
                    state = lower;
                }
                index += 1;
            }
        }
    }
    Some(NeighborEntry {
        ip,
        mac,
        interface,
        state,
    })
}

pub(crate) fn merge_neighbor_entries(
    proc_entries: &[NeighborEntry],
    ip_neigh_entries: &[NeighborEntry],
) -> Vec<NeighborEntry> {
    let mut merged = BTreeMap::<String, NeighborEntry>::new();
    for entry in proc_entries {
        merged.insert(neighbor_key(entry), entry.clone());
    }
    for entry in ip_neigh_entries {
        let key = neighbor_key(entry);
        merged
            .entry(key)
            .and_modify(|existing| {
                if !entry.mac.is_empty() {
                    existing.mac = entry.mac.clone();
                }
                if !entry.interface.is_empty() {
                    existing.interface = entry.interface.clone();
                }
                if !entry.state.is_empty() {
                    existing.state = entry.state.clone();
                }
            })
            .or_insert_with(|| entry.clone());
    }
    merged.into_values().collect()
}

fn neighbor_key(entry: &NeighborEntry) -> String {
    format!("{}|{}", entry.interface, entry.ip)
}

fn parse_proc_hex_ipv4(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

pub(crate) fn parse_proc_net_route(text: &str) -> Vec<GatewayInfo> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            if parts.len() < 8 {
                return None;
            }
            let destination = parse_proc_hex_ipv4(parts[1])?;
            let gateway = parse_proc_hex_ipv4(parts[2])?;
            let flags = u32::from_str_radix(parts[3], 16).ok()?;
            let metric = parts[6]
                .parse::<u32>()
                .or_else(|_| u32::from_str_radix(parts[6], 16))
                .ok()?;
            let mask = parse_proc_hex_ipv4(parts[7])?;
            if !destination.is_unspecified()
                || !mask.is_unspecified()
                || gateway.is_unspecified()
                || flags & RTF_UP == 0
                || flags & RTF_GATEWAY == 0
            {
                return None;
            }
            Some(GatewayInfo {
                address: IpAddr::V4(gateway),
                interface: parts[0].to_string(),
                metric,
            })
        })
        .collect()
}

fn parse_proc_hex_ipv6(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(value.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

pub(crate) fn parse_proc_net_ipv6_route(text: &str) -> Vec<GatewayInfo> {
    text.lines()
        .filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            if parts.len() < 10 {
                return None;
            }
            let destination = parse_proc_hex_ipv6(parts[0])?;
            let prefix = u8::from_str_radix(parts[1], 16).ok()?;
            let next_hop = parse_proc_hex_ipv6(parts[4])?;
            let metric = u32::from_str_radix(parts[5], 16).ok()?;
            let interface = parts[9];
            if !destination.is_unspecified()
                || prefix != 0
                || next_hop.is_unspecified()
                || interface == "lo"
            {
                return None;
            }
            Some(GatewayInfo {
                address: IpAddr::V6(next_hop),
                interface: interface.to_string(),
                metric,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn read_neighbor_entries() -> Vec<NeighborEntry> {
    let proc_entries = std::fs::read_to_string("/proc/net/arp")
        .map(|text| parse_proc_net_arp(&text))
        .unwrap_or_default();
    let ip_neigh_entries = std::process::Command::new("ip")
        .args(["neigh", "show"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| parse_ip_neigh(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_default();
    merge_neighbor_entries(&proc_entries, &ip_neigh_entries)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_gateways() -> Vec<GatewayInfo> {
    let mut gateways = std::fs::read_to_string("/proc/net/route")
        .map(|text| parse_proc_net_route(&text))
        .unwrap_or_default();
    if let Ok(text) = std::fs::read_to_string("/proc/net/ipv6_route") {
        gateways.extend(parse_proc_net_ipv6_route(&text));
    }
    super::dedupe_gateways(&mut gateways);
    gateways
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_arp_fixture() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        enp3s0\n\
                    192.168.1.44     0x1         0x0         00:00:00:00:00:00     *        enp3s0\n";
        let entries = parse_proc_net_arp(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip.to_string(), "192.168.1.1");
        assert_eq!(entries[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(entries[0].interface, "enp3s0");
        assert_eq!(entries[0].state, "complete");
    }

    #[test]
    fn ip_neigh_fixture_ipv4_ipv6_router_and_failed() {
        let text = "192.168.1.1 dev enp3s0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n\
                    fe80::1 dev enp3s0 lladdr aa:bb:cc:dd:ee:01 router STALE\n\
                    192.168.1.55 dev enp3s0 FAILED\n";
        let entries = parse_ip_neigh(text);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].state, "reachable");
        assert_eq!(entries[1].ip.to_string(), "fe80::1");
        assert_eq!(entries[1].state, "stale");
        assert_eq!(entries[2].state, "failed");
        assert!(entries[2].mac.is_empty());
    }

    #[test]
    fn merge_prefers_ip_neigh_state_and_keeps_proc_only_entries() {
        let proc_entries = parse_proc_net_arp(
            "IP address HW type Flags HW address Mask Device\n\
             192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:01 * enp3s0\n\
             192.168.1.8 0x1 0x2 aa:bb:cc:dd:ee:08 * enp3s0\n",
        );
        let neigh = parse_ip_neigh("192.168.1.1 dev enp3s0 lladdr aa:bb:cc:dd:ee:01 STALE\n");
        let merged = merge_neighbor_entries(&proc_entries, &neigh);
        assert_eq!(merged.len(), 2);
        assert!(
            merged
                .iter()
                .any(|entry| entry.ip.to_string() == "192.168.1.1" && entry.state == "stale")
        );
        assert!(
            merged
                .iter()
                .any(|entry| entry.ip.to_string() == "192.168.1.8")
        );
    }

    #[test]
    fn proc_net_route_fixture_default_gateway_only() {
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                    enp3s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    enp3s0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        let gateways = parse_proc_net_route(text);
        assert_eq!(gateways.len(), 1);
        assert_eq!(gateways[0].address.to_string(), "192.168.1.1");
        assert_eq!(gateways[0].interface, "enp3s0");
        assert_eq!(gateways[0].metric, 100);
    }

    #[test]
    fn proc_net_ipv6_route_fixture_default_gateway_only() {
        let zero = "00000000000000000000000000000000";
        let gateway = "fe800000000000000000000000000001";
        let text = format!(
            "{zero} 00 {zero} 00 {gateway} 00000064 00000001 00000000 00000001 enp3s0\n\
             fe800000000000000000000000000000 40 {zero} 00 {zero} 00000100 00000001 00000000 00000001 enp3s0\n"
        );
        let gateways = parse_proc_net_ipv6_route(&text);
        assert_eq!(gateways.len(), 1);
        assert_eq!(gateways[0].address.to_string(), "fe80::1");
        assert_eq!(gateways[0].interface, "enp3s0");
        assert_eq!(gateways[0].metric, 100);
    }
}
