use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn flow(protocol: u8) -> FlowKey {
    FlowKey {
        version: 4,
        protocol,
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        source_port: 45678,
        destination_port: 443,
    }
}

#[test]
fn socket_id_verification_requires_the_full_flow_tuple() {
    let flow = flow(6);
    let mut socket_id = flow_socket_id(&flow, [0; 8]);
    assert!(socket_id_matches_flow(&socket_id, &flow));
    socket_id.destination_address = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));
    assert!(
        !socket_id_matches_flow(&socket_id, &flow),
        "an unconnected UDP-style wildcard remote must not match"
    );
    socket_id.destination_address = flow.destination;
    socket_id.source_port = 1;
    assert!(!socket_id_matches_flow(&socket_id, &flow));
}

#[test]
fn ipv4_mapped_ipv6_reporting_still_matches() {
    let mut flow = flow(6);
    flow.version = 6;
    flow.source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    flow.destination = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let mut socket_id = flow_socket_id(&flow, [0; 8]);
    socket_id.destination_address = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 2).to_ipv6_mapped());
    assert!(
        socket_id_matches_flow(&socket_id, &flow),
        "an IPv4-mapped peer report for an IPv6 socket must still match"
    );
    socket_id.destination_address = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());
    assert!(!socket_id_matches_flow(&socket_id, &flow));
}

#[test]
fn non_tcp_udp_and_portless_flows_are_never_destroyed() {
    let mut flow = flow(1);
    assert_eq!(destroy_flow_socket(&flow), FlowTeardown::NoExactSocket);
    flow.protocol = 6;
    flow.source_port = 0;
    assert_eq!(destroy_flow_socket(&flow), FlowTeardown::NoExactSocket);
}

#[test]
fn inet_diag_query_for_absent_exact_flow_is_explicitly_nondestructive() {
    let mut flow = flow(6);
    flow.source = IpAddr::V4(Ipv4Addr::LOCALHOST);
    flow.source_port = 1;
    flow.destination_port = 9;
    match destroy_flow_socket(&flow) {
        FlowTeardown::NoExactSocket => {}
        FlowTeardown::Failed(error) => {
            assert!(!error.is_empty());
        }
        FlowTeardown::Destroyed => {
            panic!("a TEST-NET destination on source port 1 must not have an exact socket")
        }
    }
}

#[test]
fn inet_diag_ack_error_distinguishes_ack_nack_and_non_error_payloads() {
    let ack = NetlinkMessage::<SockDiagMessage>::new(
        NetlinkHeader::default(),
        NetlinkPayload::Error(netlink_packet_core::ErrorMessage::default()),
    );
    assert_eq!(ack_error(&ack), Some(None));

    let mut nack_error = netlink_packet_core::ErrorMessage::default();
    nack_error.code = std::num::NonZeroI32::new(-1);
    let nack = NetlinkMessage::<SockDiagMessage>::new(
        NetlinkHeader::default(),
        NetlinkPayload::Error(nack_error),
    );
    assert_eq!(ack_error(&nack), Some(Some(-1)));

    let noop =
        NetlinkMessage::<SockDiagMessage>::new(NetlinkHeader::default(), NetlinkPayload::Noop);
    assert_eq!(ack_error(&noop), None);
}
