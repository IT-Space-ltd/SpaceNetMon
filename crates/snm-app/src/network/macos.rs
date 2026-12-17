use super::model::NeighborEntry;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const AF_INET: u8 = 2;
const AF_INET6: u8 = 30;
const AF_LINK: u8 = 18;
const RTM_VERSION: u8 = 5;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_WASCLONED: i32 = 0x20000;
const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_MAX: usize = 8;
const SA_ALIGN: usize = 4;

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct RawRtMetrics {
    rmx_locks: u32,
    rmx_mtu: u32,
    rmx_hopcount: u32,
    rmx_expire: i32,
    rmx_recvpipe: u32,
    rmx_sendpipe: u32,
    rmx_ssthresh: u32,
    rmx_rtt: u32,
    rmx_rttvar: u32,
    rmx_pksent: u32,
    rmx_state: u32,
    rmx_filler: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct RawRtMsghdr {
    rtm_msglen: u16,
    rtm_version: u8,
    rtm_type: u8,
    rtm_index: u16,
    rtm_flags: i32,
    rtm_addrs: i32,
    rtm_pid: i32,
    rtm_seq: i32,
    rtm_errno: i32,
    rtm_use: i32,
    rtm_inits: u32,
    rtm_rmx: RawRtMetrics,
}

#[derive(Clone, Copy)]
struct SockaddrSlot {
    offset: usize,
    len: usize,
    family: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct MacosRoute {
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub interface_index: u16,
    pub flags: i32,
}

fn roundup(len: usize) -> usize {
    if len == 0 {
        SA_ALIGN
    } else {
        len.div_ceil(SA_ALIGN) * SA_ALIGN
    }
}

fn read_header(buf: &[u8], offset: usize) -> Option<RawRtMsghdr> {
    if offset.checked_add(size_of::<RawRtMsghdr>())? > buf.len() {
        return None;
    }
    // SAFETY: the bounds check above covers the whole header. read_unaligned
    // copies the bytes, so no unaligned reference is created.
    Some(unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<RawRtMsghdr>()) })
}

fn sockaddr_slots(block: &[u8], addrs: i32) -> Option<[Option<SockaddrSlot>; RTAX_MAX]> {
    let mut slots = [None; RTAX_MAX];
    let mut offset = 0_usize;
    for (index, slot) in slots.iter_mut().enumerate() {
        if addrs & (1 << index) == 0 {
            continue;
        }
        if offset.checked_add(2)? > block.len() {
            return None;
        }
        let len = block[offset] as usize;
        let family = block[offset + 1];
        *slot = Some(SockaddrSlot {
            offset,
            len,
            family,
        });
        let step = roundup(len);
        if offset.checked_add(step)? > block.len() {
            return None;
        }
        offset += step;
    }
    Some(slots)
}

fn normalize_scoped_v6(address: Ipv6Addr) -> Ipv6Addr {
    let mut segments = address.segments();
    let octets = address.octets();
    let link_local_unicast = segments[0] & 0xffc0 == 0xfe80;
    let local_multicast = octets[0] == 0xff && matches!(octets[1] & 0x0f, 0x1 | 0x2);
    if link_local_unicast || local_multicast {
        segments[1] = 0;
    }
    Ipv6Addr::from(segments)
}

fn ip_from_slot(block: &[u8], slot: SockaddrSlot) -> Option<IpAddr> {
    match slot.family {
        AF_INET => {
            if slot.len < 8 || slot.offset.checked_add(8)? > block.len() {
                return None;
            }
            let octets: [u8; 4] = block[slot.offset + 4..slot.offset + 8].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        AF_INET6 => {
            if slot.len < 28 || slot.offset.checked_add(24)? > block.len() {
                return None;
            }
            let octets: [u8; 16] = block[slot.offset + 8..slot.offset + 24].try_into().ok()?;
            Some(IpAddr::V6(normalize_scoped_v6(Ipv6Addr::from(octets))))
        }
        _ => None,
    }
}

fn format_mac(bytes: &[u8]) -> String {
    if bytes.len() < 6 {
        return String::new();
    }
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn link_addr_from_slot(block: &[u8], slot: SockaddrSlot) -> Option<(String, String)> {
    if slot.family != AF_LINK || slot.len < 8 || slot.offset.checked_add(slot.len)? > block.len() {
        return None;
    }
    let base = slot.offset;
    let end = base + slot.len;
    let name_len = block[base + 5] as usize;
    let addr_len = block[base + 6] as usize;
    let data_offset = base + 8;
    let name_end = data_offset.checked_add(name_len)?.min(end);
    let interface = String::from_utf8_lossy(&block[data_offset..name_end])
        .trim_matches(char::from(0))
        .to_string();
    let mac_offset = data_offset.checked_add(name_len)?;
    if addr_len < 6 || mac_offset.checked_add(6)? > end {
        return None;
    }
    Some((format_mac(&block[mac_offset..mac_offset + 6]), interface))
}

fn parse_neighbor_message(header: &RawRtMsghdr, block: &[u8]) -> Option<NeighborEntry> {
    let slots = sockaddr_slots(block, header.rtm_addrs)?;
    let mut ip = None;
    let mut mac = String::new();
    let mut interface = String::new();
    for slot in slots.into_iter().flatten() {
        if ip.is_none() {
            ip = ip_from_slot(block, slot);
        }
        if mac.is_empty()
            && let Some((link_mac, link_interface)) = link_addr_from_slot(block, slot)
        {
            mac = link_mac;
            interface = link_interface;
        }
    }
    if mac.is_empty() {
        return None;
    }
    Some(NeighborEntry {
        ip: ip?,
        mac,
        interface,
        state: "complete".into(),
    })
}

pub(crate) fn parse_neighbor_messages(buf: &[u8]) -> Vec<NeighborEntry> {
    let mut entries = Vec::new();
    let mut offset = 0_usize;
    while let Some(header) = read_header(buf, offset) {
        let message_len = header.rtm_msglen as usize;
        if message_len < size_of::<RawRtMsghdr>()
            || offset
                .checked_add(message_len)
                .is_none_or(|end| end > buf.len())
        {
            break;
        }
        if header.rtm_version == RTM_VERSION && header.rtm_errno == 0 {
            let block = &buf[offset + size_of::<RawRtMsghdr>()..offset + message_len];
            if let Some(entry) = parse_neighbor_message(&header, block) {
                entries.push(entry);
            }
        }
        offset += message_len;
    }
    entries
}

fn mask_len_from_slot(block: &[u8], slot: SockaddrSlot, destination: IpAddr) -> u8 {
    if slot.len == 0 {
        return 0;
    }
    match destination {
        IpAddr::V4(_) => {
            let mut bytes = [0_u8; 4];
            let available = slot.len.saturating_sub(4).min(4);
            if available == 0 || slot.offset + 4 + available > block.len() {
                return 0;
            }
            bytes[..available]
                .copy_from_slice(&block[slot.offset + 4..slot.offset + 4 + available]);
            u32::from_be_bytes(bytes).leading_ones() as u8
        }
        IpAddr::V6(_) => {
            let mut bytes = [0_u8; 16];
            let available = slot.len.saturating_sub(8).min(16);
            if available == 0 || slot.offset + 8 + available > block.len() {
                return 0;
            }
            bytes[..available]
                .copy_from_slice(&block[slot.offset + 8..slot.offset + 8 + available]);
            u128::from_be_bytes(bytes).leading_ones() as u8
        }
    }
}

fn parse_route_message(header: &RawRtMsghdr, block: &[u8]) -> Option<MacosRoute> {
    let slots = sockaddr_slots(block, header.rtm_addrs)?;
    let destination = ip_from_slot(block, slots[RTAX_DST]?)?;
    let mut prefix = if header.rtm_flags & RTF_HOST != 0 {
        match destination {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    } else {
        0
    };
    if let Some(mask_slot) = slots[RTAX_NETMASK] {
        prefix = mask_len_from_slot(block, mask_slot, destination);
    }
    let gateway = slots[RTAX_GATEWAY].and_then(|slot| ip_from_slot(block, slot));
    Some(MacosRoute {
        destination,
        prefix,
        gateway,
        interface_index: header.rtm_index,
        flags: header.rtm_flags,
    })
}

pub(crate) fn parse_route_messages(buf: &[u8]) -> Vec<MacosRoute> {
    let mut routes = Vec::new();
    let mut offset = 0_usize;
    while let Some(header) = read_header(buf, offset) {
        let message_len = header.rtm_msglen as usize;
        if message_len < size_of::<RawRtMsghdr>()
            || offset
                .checked_add(message_len)
                .is_none_or(|end| end > buf.len())
        {
            break;
        }
        if header.rtm_version == RTM_VERSION
            && header.rtm_errno == 0
            && header.rtm_flags & RTF_WASCLONED == 0
        {
            let block = &buf[offset + size_of::<RawRtMsghdr>()..offset + message_len];
            if let Some(route) = parse_route_message(&header, block) {
                routes.push(route);
            }
        }
        offset += message_len;
    }
    routes
}

#[cfg(target_os = "macos")]
mod platform {
    use super::super::model::GatewayInfo;
    use super::*;
    use std::io;
    use std::ptr;

    fn sysctl_route_dump(family: i32, operation: i32, flags: i32) -> io::Result<Vec<u8>> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, family, operation, flags];
        let mut last_error = None;
        for _ in 0..3 {
            let mut len: libc::size_t = 0;
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as u32,
                    ptr::null_mut(),
                    &mut len,
                    ptr::null_mut(),
                    0,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if len == 0 {
                return Ok(Vec::new());
            }
            let mut buf = vec![0_u8; len];
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as u32,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 {
                buf.truncate(len);
                return Ok(buf);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOMEM) {
                return Err(error);
            }
            last_error = Some(error);
        }
        Err(last_error.unwrap_or_else(io::Error::last_os_error))
    }

    fn interface_name(index: u16) -> String {
        if index == 0 {
            return String::new();
        }
        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
        let result = unsafe { libc::if_indextoname(u32::from(index), buf.as_mut_ptr()) };
        if result.is_null() {
            return String::new();
        }
        let len = buf
            .iter()
            .position(|character| *character == 0)
            .unwrap_or(buf.len());
        String::from_utf8_lossy(
            &buf[..len]
                .iter()
                .map(|character| *character as u8)
                .collect::<Vec<_>>(),
        )
        .into_owned()
    }

    pub(crate) fn read_neighbor_entries() -> Vec<NeighborEntry> {
        let mut entries = Vec::new();
        for family in [libc::AF_INET, libc::AF_INET6] {
            if let Ok(buf) = sysctl_route_dump(family, libc::NET_RT_FLAGS, libc::RTF_LLINFO) {
                entries.extend(parse_neighbor_messages(&buf));
            }
        }
        entries
    }

    pub(crate) fn read_gateways() -> Vec<GatewayInfo> {
        let mut messages = Vec::new();
        for family in [libc::AF_INET, libc::AF_INET6] {
            if let Ok(buf) = sysctl_route_dump(family, libc::NET_RT_DUMP, 0) {
                messages.extend(parse_route_messages(&buf));
            }
        }
        let mut gateways = messages
            .into_iter()
            .filter_map(|route| {
                let gateway = route.gateway?;
                if !route.destination.is_unspecified()
                    || route.prefix != 0
                    || route.flags & RTF_GATEWAY == 0
                    || gateway.is_unspecified()
                    || gateway.is_multicast()
                {
                    return None;
                }
                Some(GatewayInfo {
                    address: gateway,
                    interface: interface_name(route.interface_index),
                    metric: 0,
                })
            })
            .collect::<Vec<_>>();
        super::super::dedupe_gateways(&mut gateways);
        gateways
    }
}

#[cfg(target_os = "macos")]
pub(crate) use platform::{read_gateways, read_neighbor_entries};

#[cfg(test)]
mod tests {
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
}
