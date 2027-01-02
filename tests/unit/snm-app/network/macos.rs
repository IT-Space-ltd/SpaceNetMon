use super::*;
use std::mem::offset_of;

fn sockaddr_in(ip: Ipv4Addr) -> Vec<u8> {
    let mut bytes = vec![0_u8; 16];
    bytes[0] = 16;
    bytes[1] = AF_INET;
    bytes[4..8].copy_from_slice(&ip.octets());
    bytes
}

fn sockaddr_in6(ip: Ipv6Addr) -> Vec<u8> {
    let mut bytes = vec![0_u8; 28];
    bytes[0] = 28;
    bytes[1] = AF_INET6;
    bytes[8..24].copy_from_slice(&ip.octets());
    bytes
}

fn sockaddr_dl(interface: &str, mac: [u8; 6]) -> Vec<u8> {
    let len = 8 + interface.len() + mac.len();
    let mut bytes = vec![0_u8; len];
    bytes[0] = len as u8;
    bytes[1] = AF_LINK;
    bytes[2..4].copy_from_slice(&2_u16.to_ne_bytes());
    bytes[5] = interface.len() as u8;
    bytes[6] = mac.len() as u8;
    bytes[8..8 + interface.len()].copy_from_slice(interface.as_bytes());
    bytes[8 + interface.len()..8 + interface.len() + mac.len()].copy_from_slice(&mac);
    bytes
}

fn empty_netmask() -> Vec<u8> {
    vec![0_u8; SA_ALIGN]
}

fn write_header_field<const N: usize>(message: &mut [u8], offset: usize, bytes: [u8; N]) {
    message[offset..offset + N].copy_from_slice(&bytes);
}

fn route_message(parts: &[(usize, Vec<u8>)], flags: i32) -> Vec<u8> {
    let mut message = vec![0_u8; size_of::<RawRtMsghdr>()];
    let mut mask = 0_i32;
    for (bit, sockaddr) in parts {
        mask |= 1 << bit;
        message.extend_from_slice(sockaddr);
        let padded = roundup(sockaddr.len());
        if padded > sockaddr.len() {
            message.resize(message.len() + padded - sockaddr.len(), 0);
        }
    }
    let message_len = message.len() as u16;
    write_header_field(
        &mut message,
        offset_of!(RawRtMsghdr, rtm_msglen),
        message_len.to_ne_bytes(),
    );
    write_header_field(
        &mut message,
        offset_of!(RawRtMsghdr, rtm_version),
        [RTM_VERSION],
    );
    write_header_field(
        &mut message,
        offset_of!(RawRtMsghdr, rtm_index),
        2_u16.to_ne_bytes(),
    );
    write_header_field(
        &mut message,
        offset_of!(RawRtMsghdr, rtm_flags),
        flags.to_ne_bytes(),
    );
    write_header_field(
        &mut message,
        offset_of!(RawRtMsghdr, rtm_addrs),
        mask.to_ne_bytes(),
    );
    message
}

#[test]
fn neighbor_message_fixture_extracts_ipv4_mac_and_interface() {
    let message = route_message(
        &[
            (RTAX_DST, sockaddr_in(Ipv4Addr::new(192, 168, 1, 40))),
            (
                RTAX_GATEWAY,
                sockaddr_dl("en0", [0xaa, 0xbb, 0xcc, 0, 0, 0x40]),
            ),
        ],
        0,
    );
    let entries = parse_neighbor_messages(&message);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].ip.to_string(), "192.168.1.40");
    assert_eq!(entries[0].mac, "aa:bb:cc:00:00:40");
    assert_eq!(entries[0].interface, "en0");
}

#[test]
fn neighbor_message_fixture_extracts_scoped_ipv6() {
    let mut scoped = Ipv6Addr::LOCALHOST.octets();
    scoped[..2].copy_from_slice(&[0xfe, 0x80]);
    scoped[2..4].copy_from_slice(&2_u16.to_be_bytes());
    scoped[15] = 9;
    let message = route_message(
        &[
            (RTAX_DST, sockaddr_in6(Ipv6Addr::from(scoped))),
            (
                RTAX_GATEWAY,
                sockaddr_dl("en1", [0xaa, 0xbb, 0xcc, 0, 0, 9]),
            ),
        ],
        0,
    );
    let entries = parse_neighbor_messages(&message);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].ip.to_string(), "fe80::9");
    assert_eq!(entries[0].interface, "en1");
}

#[test]
fn route_message_fixture_extracts_default_gateway() {
    let message = route_message(
        &[
            (RTAX_DST, sockaddr_in(Ipv4Addr::UNSPECIFIED)),
            (RTAX_GATEWAY, sockaddr_in(Ipv4Addr::new(192, 168, 1, 1))),
            (RTAX_NETMASK, empty_netmask()),
        ],
        RTF_GATEWAY,
    );
    let routes = parse_route_messages(&message);
    assert_eq!(routes.len(), 1);
    assert!(routes[0].destination.is_unspecified());
    assert_eq!(routes[0].flags, RTF_GATEWAY);
    assert_eq!(routes[0].prefix, 0);
    assert_eq!(
        routes[0].gateway.map(|ip| ip.to_string()).as_deref(),
        Some("192.168.1.1")
    );
    assert_eq!(routes[0].interface_index, 2);
}

#[test]
fn truncated_route_messages_are_ignored() {
    assert!(parse_neighbor_messages(&[0_u8; 8]).is_empty());
    assert!(parse_route_messages(&[0_u8; 8]).is_empty());
}
