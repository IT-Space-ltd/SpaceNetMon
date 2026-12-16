use super::model::{GatewayInfo, NeighborEntry};
use super::windows_shape::{
    WindowsGatewayRowShape, WindowsNeighborRowShape, gateway_from_shape, neighbor_entry_from_shape,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToNameW, FreeMibTable, GetIpForwardTable2,
    GetIpNetTable2, MIB_IPFORWARD_TABLE2, MIB_IPNET_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

unsafe fn sockaddr_inet_to_ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    let family = unsafe { address.si_family };
    if family == AF_INET {
        let ipv4 = unsafe { address.Ipv4 };
        let bytes = unsafe { ipv4.sin_addr.S_un.S_un_b };
        Some(IpAddr::V4(Ipv4Addr::new(
            bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4,
        )))
    } else if family == AF_INET6 {
        let ipv6 = unsafe { address.Ipv6 };
        let bytes = unsafe { ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn interface_name(index: u32, cache: &mut HashMap<u32, String>) -> String {
    if let Some(name) = cache.get(&index) {
        return name.clone();
    }
    let name = unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceIndexToLuid(index, &mut luid) != ERROR_SUCCESS {
            String::new()
        } else {
            let mut wide = [0_u16; IF_MAX_STRING_SIZE as usize];
            if ConvertInterfaceLuidToNameW(&luid, wide.as_mut_ptr(), wide.len()) != ERROR_SUCCESS {
                String::new()
            } else {
                let len = wide
                    .iter()
                    .position(|character| *character == 0)
                    .unwrap_or(wide.len());
                String::from_utf16_lossy(&wide[..len])
            }
        }
    };
    cache.insert(index, name.clone());
    name
}

pub(crate) fn read_neighbor_entries() -> Vec<NeighborEntry> {
    unsafe {
        let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        if GetIpNetTable2(AF_UNSPEC, &mut table) != ERROR_SUCCESS || table.is_null() {
            return Vec::new();
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        let mut interfaces = HashMap::new();
        let entries = rows
            .iter()
            .filter_map(|row| {
                let shape = WindowsNeighborRowShape {
                    ip: sockaddr_inet_to_ip(&row.Address),
                    physical_address: row.PhysicalAddress,
                    physical_address_len: row.PhysicalAddressLength,
                    interface_index: row.InterfaceIndex,
                    state: row.State,
                };
                neighbor_entry_from_shape(&shape, |index| interface_name(index, &mut interfaces))
            })
            .collect::<Vec<_>>();
        FreeMibTable(table.cast());
        entries
    }
}

pub(crate) fn read_gateways() -> Vec<GatewayInfo> {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != ERROR_SUCCESS || table.is_null() {
            return Vec::new();
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        let mut interfaces = HashMap::new();
        let mut gateways = rows
            .iter()
            .filter_map(|row| {
                let shape = WindowsGatewayRowShape {
                    prefix_len: row.DestinationPrefix.PrefixLength,
                    next_hop: sockaddr_inet_to_ip(&row.NextHop),
                    interface_index: row.InterfaceIndex,
                    metric: row.Metric,
                };
                gateway_from_shape(&shape, |index| interface_name(index, &mut interfaces))
            })
            .collect::<Vec<_>>();
        FreeMibTable(table.cast());
        super::dedupe_gateways(&mut gateways);
        gateways
    }
}
