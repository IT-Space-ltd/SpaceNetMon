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

#[test]
fn proc_hex_helpers_accept_uppercase_prefix_and_hex_metrics() {
    assert_eq!(parse_proc_hex_u32("0X2"), Some(2));
    let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                    enp3s0\t00000000\t0101A8C0\t0003\t0\t0\tA\t00000000\t0\t0\t0\n";
    let gateways = parse_proc_net_route(text);
    assert_eq!(gateways.len(), 1);
    assert_eq!(gateways[0].metric, 10);
}
