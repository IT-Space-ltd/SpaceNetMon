//! Exact local-socket teardown for per-application `Reject` verdicts.
//!
//! NFQUEUE verdicts can only accept, drop or repeat the queued packet: there
//! is no userspace verdict that emits the TCP reset or ICMP port-unreachable
//! a kernel `reject` target produces. The daemon therefore expresses a
//! userspace per-application Reject by destroying the attributed socket
//! through the inet_diag `SOCK_DESTROY` control channel — the same mechanism
//! `ss --kill` uses. A destroyed `SYN_SENT` TCP socket fails the blocked
//! `connect()` call immediately instead of letting it retransmit into a
//! timeout, which is the refusal semantics Reject promises.
//!
//! Teardown is attempted only after the kernel reports a socket whose
//! returned 4-tuple exactly matches the queued flow. An unconnected UDP
//! socket answers an exact-tuple query with a wildcard remote, so it is
//! deliberately left alive: destroying it would tear down the process's
//! unrelated destinations, a broader effect than a packet reject. Such
//! flows still get the queued packet dropped like a Block verdict.

#![cfg(target_os = "linux")]

use crate::state::ErrorContextExt;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_sock_diag::{
    SOCK_DESTROY, SOCK_DIAG_BY_FAMILY, SockDiagMessage,
    constants::{AF_INET, AF_INET6},
    inet::{ExtensionFlags, InetRequest, SocketId, StateFlags},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_SOCK_DIAG};
use std::net::IpAddr;

use crate::firewall_prompt::FlowKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FlowTeardown {
    /// The kernel reported an exact socket for the flow and destroyed it.
    Destroyed,
    /// No kernel socket exactly matches the flow 4-tuple, so nothing was
    /// touched. This is normal for unconnected UDP sockets and for races
    /// where the application already closed the socket.
    NoExactSocket,
    /// The diagnostic request or the destroy operation itself failed.
    Failed(String),
}

/// `INET_DIAG_NOCOOKIE`-independent pass-through: the kernel skips cookie
/// validation when both cookie words carry `INET_DIAG_SK_MEMBERSHIP`. The
/// query uses it because we do not know the cookie yet; the destroy uses the
/// cookie the query returned so a recycled socket is never killed.
const MEMBERSHIP_COOKIE: [u8; 8] = [0xff; 8];

fn flow_socket_id(flow: &FlowKey, cookie: [u8; 8]) -> SocketId {
    SocketId {
        source_port: flow.source_port,
        destination_port: flow.destination_port,
        source_address: flow.source,
        destination_address: flow.destination,
        interface_id: 0,
        cookie,
    }
}

fn send_request(
    socket: &Socket,
    flow: &FlowKey,
    message_type: u16,
    cookie: [u8; 8],
) -> Result<(), String> {
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let mut packet = NetlinkMessage::new(
        header,
        SockDiagMessage::InetRequest(InetRequest {
            family: if flow.version == 4 { AF_INET } else { AF_INET6 },
            protocol: flow.protocol,
            extensions: ExtensionFlags::empty(),
            states: StateFlags::all(),
            socket_id: flow_socket_id(flow, cookie),
        })
        .into(),
    );
    packet.finalize();
    // SockDiagMessage always reports SOCK_DIAG_BY_FAMILY; the destroy
    // operation shares the same request layout under a different type.
    packet.header.message_type = message_type;
    let mut buffer = vec![0_u8; packet.buffer_len()];
    packet.serialize(&mut buffer);
    socket
        .send(&buffer, 0)
        .err_context("cannot send inet_diag request")?;
    Ok(())
}

fn recv_message(socket: &Socket) -> Result<NetlinkMessage<SockDiagMessage>, String> {
    let mut buffer = vec![0_u8; 8192];
    let size = socket
        .recv(&mut &mut buffer[..], 0)
        .err_context("cannot receive inet_diag reply")?;
    NetlinkMessage::<SockDiagMessage>::deserialize(&buffer[..size])
        .err_context("cannot parse inet_diag reply")
}

fn ack_error(message: &NetlinkMessage<SockDiagMessage>) -> Option<Option<i32>> {
    if let NetlinkPayload::Error(error) = &message.payload {
        Some(error.code.map(|code| code.get()))
    } else {
        None
    }
}

/// A returned socket only identifies the queued flow when every reported
/// endpoint field matches the packet tuple. Unconnected UDP sockets come
/// back with wildcard source/destination fields and must not be destroyed.
fn socket_id_matches_flow(socket_id: &SocketId, flow: &FlowKey) -> bool {
    socket_id.source_port == flow.source_port
        && socket_id.destination_port == flow.destination_port
        && addresses_match(socket_id.source_address, flow.source)
        && addresses_match(socket_id.destination_address, flow.destination)
}

fn addresses_match(reported: IpAddr, flow: IpAddr) -> bool {
    reported == flow
        || matches!(
            (reported, flow),
            (
                IpAddr::V6(reported),
                IpAddr::V4(flow)
            ) if reported == flow.to_ipv6_mapped()
        )
}

/// Tear down the local kernel socket that exactly matches `flow`. Returns
/// [`FlowTeardown::NoExactSocket`] without side effects when no connected
/// socket owns the full 4-tuple.
pub(crate) fn destroy_flow_socket(flow: &FlowKey) -> FlowTeardown {
    if !matches!(flow.protocol, 6 | 17) || flow.source_port == 0 {
        return FlowTeardown::NoExactSocket;
    }
    let mut socket = match Socket::new(NETLINK_SOCK_DIAG) {
        Ok(socket) => socket,
        Err(error) => return FlowTeardown::Failed(format!("cannot open inet_diag: {error}")),
    };
    if let Err(error) = socket.bind_auto() {
        return FlowTeardown::Failed(format!("cannot bind inet_diag socket: {error}"));
    }
    if let Err(error) = socket.connect(&SocketAddr::new(0, 0)) {
        return FlowTeardown::Failed(format!("cannot connect inet_diag socket: {error}"));
    }
    if let Err(error) = send_request(&socket, flow, SOCK_DIAG_BY_FAMILY, MEMBERSHIP_COOKIE) {
        return FlowTeardown::Failed(error);
    }
    let cookie = match recv_message(&socket) {
        Ok(message) => match message.payload {
            NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response)) => {
                let socket_id = &response.header.socket_id;
                if !socket_id_matches_flow(socket_id, flow) {
                    return FlowTeardown::NoExactSocket;
                }
                socket_id.cookie
            }
            NetlinkPayload::Error(_) => return FlowTeardown::NoExactSocket,
            _ => return FlowTeardown::Failed("unexpected inet_diag query reply".into()),
        },
        Err(error) => return FlowTeardown::Failed(error),
    };
    if let Err(error) = send_request(&socket, flow, SOCK_DESTROY, cookie) {
        return FlowTeardown::Failed(error);
    }
    match recv_message(&socket) {
        Ok(message) => match ack_error(&message) {
            Some(None) => FlowTeardown::Destroyed,
            Some(Some(code)) => {
                if code == -libc::ENOENT {
                    FlowTeardown::NoExactSocket
                } else {
                    FlowTeardown::Failed(format!("SOCK_DESTROY refused with errno {}", -code))
                }
            }
            None => FlowTeardown::Failed("unexpected SOCK_DESTROY reply".into()),
        },
        Err(error) => FlowTeardown::Failed(error),
    }
}

#[cfg(test)]
mod tests {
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
}
