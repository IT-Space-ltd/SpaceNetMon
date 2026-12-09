use crate::firewall_client;
use crate::ui::{AppWindow, FirewallListenRow, FirewallServiceRow};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

pub struct FirewallListenSocket {
    pub key: String,
    pub endpoint: String,
    pub process: String,
    pub detail: String,
}

pub enum FirewallUiMessage {
    Status(Result<snm_core::FirewallDaemonStatus, String>),
    ListenSockets(Vec<FirewallListenSocket>),
    Notice(String),
    CustomServiceAdded,
}

static LAST_FIREWALL_STATUS: Mutex<Option<snm_core::FirewallDaemonStatus>> = Mutex::new(None);

pub fn start_status_worker(tx: crossbeam_channel::Sender<FirewallUiMessage>) {
    std::thread::spawn(move || {
        let mut socket_tick = 4_u32;
        loop {
            let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
            socket_tick += 1;
            if socket_tick >= 5 {
                socket_tick = 0;
                let _ = tx.send(FirewallUiMessage::ListenSockets(scan_listen_sockets()));
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

fn firewall_service_detail(service: &snm_core::InboundService) -> String {
    let ports = if service.ports.is_empty() {
        service.protocol.clone()
    } else {
        service
            .ports
            .iter()
            .map(|range| {
                if range.start == range.end {
                    range.start.to_string()
                } else {
                    format!("{}-{}", range.start, range.end)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let source = match &service.source {
        snm_core::InboundSource::Anyone => "anyone".to_string(),
        snm_core::InboundSource::Lan => "LAN".to_string(),
        snm_core::InboundSource::Cidr { cidr } => cidr.clone(),
    };
    let interface = service.interface.as_deref().unwrap_or("all interfaces");
    format!("{ports} · {source} · {interface}")
}

fn process_label(pid: u32) -> String {
    if pid == 0 {
        return "system/kernel".into();
    }
    #[cfg(target_os = "linux")]
    if let Ok(name) = std::fs::read_to_string(format!("/proc/{pid}/comm")) {
        let name = name.trim();
        if !name.is_empty() {
            return format!("{name} ({pid})");
        }
    }
    format!("pid {pid}")
}

fn scan_listen_sockets() -> Vec<FirewallListenSocket> {
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let protocols = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let Ok(sockets) = netstat2::get_sockets_info(flags, protocols) else {
        return rows;
    };
    for socket in sockets {
        let pid = socket.associated_pids.first().copied().unwrap_or(0);
        let (proto, ip, port, detail) = match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                if tcp.state != TcpState::Listen {
                    continue;
                }
                (
                    "tcp",
                    tcp.local_addr.to_string(),
                    tcp.local_port,
                    "TCP listener".to_string(),
                )
            }
            ProtocolSocketInfo::Udp(udp) => (
                "udp",
                udp.local_addr.to_string(),
                udp.local_port,
                "open UDP endpoint".to_string(),
            ),
        };
        if port == 0 {
            continue;
        }
        let key = format!("{proto}:{port}");
        if !seen.insert(key.clone()) {
            continue;
        }
        rows.push(FirewallListenSocket {
            key,
            endpoint: format!("{ip}:{port}/{proto}"),
            process: process_label(pid),
            detail,
        });
    }
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    rows.truncate(200);
    rows
}

pub fn apply_listen_rows(app: &AppWindow, sockets: &[FirewallListenSocket]) {
    let rows = sockets
        .iter()
        .map(|socket| FirewallListenRow {
            key: socket.key.clone().into(),
            endpoint: socket.endpoint.clone().into(),
            process: socket.process.clone().into(),
            detail: socket.detail.clone().into(),
        })
        .collect::<Vec<_>>();
    app.set_firewall_listen_rows(ModelRc::new(VecModel::from(rows)));
}

fn parse_firewall_port_ranges(text: &str) -> Result<Vec<snm_core::PortRange>, String> {
    let mut ranges = Vec::new();
    for part in text
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let (start, end) = if let Some((start, end)) = part.split_once('-') {
            (start.trim(), end.trim())
        } else {
            (part, part)
        };
        let start = start
            .parse::<u16>()
            .map_err(|_| format!("invalid firewall port {start:?}"))?;
        let end = end
            .parse::<u16>()
            .map_err(|_| format!("invalid firewall port {end:?}"))?;
        if start == 0 || start > end {
            return Err(format!("invalid firewall port range {part:?}"));
        }
        ranges.push(snm_core::PortRange { start, end });
    }
    if ranges.is_empty() {
        return Err("enter at least one TCP or UDP port".into());
    }
    Ok(ranges)
}

fn custom_firewall_service(
    name: &str,
    ports_text: &str,
    protocol_index: i32,
    source_index: i32,
    cidr: &str,
    interface: &str,
) -> Result<snm_core::InboundService, String> {
    let name = name.trim();
    if name.len() < 2 || name.len() > 48 {
        return Err("custom service names must be 2–48 characters".into());
    }
    let ports = parse_firewall_port_ranges(ports_text)?;
    let protocol = match protocol_index {
        1 => "udp",
        2 => "tcp_udp",
        _ => "tcp",
    }
    .to_string();
    let source = match source_index {
        1 => snm_core::InboundSource::Anyone,
        2 => {
            let value = cidr.trim();
            if value.is_empty() {
                return Err("enter the allowed CIDR range".into());
            }
            snm_core::InboundSource::Cidr { cidr: value.into() }
        }
        _ => snm_core::InboundSource::Lan,
    };
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in format!("{name}|{ports_text}|{protocol}|{cidr}").bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Ok(snm_core::InboundService {
        id: format!("custom-{hash:016x}"),
        name: name.into(),
        enabled: true,
        ports,
        protocol,
        source,
        interface: if interface.trim().is_empty() {
            None
        } else {
            Some(interface.trim().into())
        },
    })
}

fn inbound_service_covers_port(service: &snm_core::InboundService, port: u16) -> bool {
    service.enabled
        && matches!(service.protocol.as_str(), "tcp" | "tcp_udp")
        && service
            .ports
            .iter()
            .any(|range| port >= range.start && port <= range.end)
}

#[cfg(target_os = "linux")]
fn remote_session_ports_detected() -> Vec<u16> {
    const WATCHED_PORTS: [(&str, u16); 5] = [
        ("0016", 22),   // SSH
        ("0D3D", 3389), // RDP
        ("170C", 5900), // VNC
        ("170D", 5901),
        ("170E", 5902),
    ];
    let mut found = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() <= 3 || fields[3] != "01" {
                continue;
            }
            let Some((_, hex_port)) = fields[1].rsplit_once(':') else {
                continue;
            };
            for (hex, port) in WATCHED_PORTS {
                if hex_port.eq_ignore_ascii_case(hex) && !found.contains(&port) {
                    found.push(port);
                }
            }
        }
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn remote_session_ports_detected() -> Vec<u16> {
    Vec::new()
}

fn firewall_ssh_cutoff_risk(
    status: &snm_core::FirewallDaemonStatus,
    input_policy: &str,
    services: &[snm_core::InboundService],
) -> bool {
    matches!(input_policy, "drop" | "reject")
        && status.enabled
        && remote_session_ports_detected().into_iter().any(|port| {
            !services
                .iter()
                .any(|service| inbound_service_covers_port(service, port))
        })
}

fn rendered_ruleset_text(status: &snm_core::FirewallDaemonStatus) -> String {
    if cfg!(target_os = "linux") {
        let Ok(policy) = snm_core::FirewallInputPolicy::parse(&status.input_policy) else {
            return "Could not parse the daemon input policy".into();
        };
        match snm_fw::linux::render_nftables_script_full(
            snm_fw::LINUX_NFT_TABLE,
            &status.rules,
            policy,
            &status.inbound_services,
        ) {
            Ok(script) => script,
            Err(e) => format!("Could not render the nftables ruleset: {e}"),
        }
    } else {
        "Firewall enforcement is not implemented on this platform yet.".into()
    }
}

pub fn apply_status(app: &AppWindow, status: &snm_core::FirewallDaemonStatus) {
    if let Ok(mut cached) = LAST_FIREWALL_STATUS.lock() {
        *cached = Some(status.clone());
    }
    app.set_firewall_enabled(status.enabled);
    app.set_firewall_active(status.active);
    app.set_firewall_backend_text(status.backend.clone().into());
    app.set_firewall_ruleset_text(rendered_ruleset_text(status).into());
    app.set_firewall_error_text(status.last_error.clone().into());
    app.set_firewall_status_text(
        format!(
            "{} · {} rule(s) · {} inbound service(s)",
            if status.active {
                "enforcing"
            } else if status.enabled {
                "enabled but inactive"
            } else {
                "disabled"
            },
            status.rule_count,
            status.inbound_service_count,
        )
        .into(),
    );
    app.set_firewall_input_policy_index(match status.input_policy.as_str() {
        "drop" => 1,
        "reject" => 2,
        _ => 0,
    });
    app.set_firewall_pending_confirmation(status.pending_confirmation);
    app.set_firewall_pending_text(format!("{}s", status.pending_seconds_remaining).into());
    let rows = status
        .inbound_services
        .iter()
        .map(|service| FirewallServiceRow {
            id: service.id.clone().into(),
            name: service.name.clone().into(),
            detail: firewall_service_detail(service).into(),
            enabled: service.enabled,
            is_custom: service.id.starts_with("custom-"),
        })
        .collect::<Vec<_>>();
    app.set_firewall_service_rows(ModelRc::new(VecModel::from(rows)));
}

pub fn wire(app: &AppWindow, firewall_tx: crossbeam_channel::Sender<FirewallUiMessage>) {
    app.on_firewall_refresh({
        let tx = firewall_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
            });
        }
    });

    app.on_firewall_enabled_toggled({
        let tx = firewall_tx.clone();
        move |enabled| {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::set_enabled(enabled) {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Firewall enforcement {}",
                        if enabled { "enabled" } else { "disabled" }
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not change firewall state: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    app.on_firewall_input_policy_selected({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let policy = match index {
                1 => "drop",
                2 => "reject",
                _ => "allow_all",
            };
            let cached = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone());
            if let Some(status) = &cached {
                if firewall_ssh_cutoff_risk(status, policy, &status.inbound_services)
                    && !app.get_firewall_risk_acknowledged()
                {
                    app.set_firewall_error_text(
                        "Active SSH/remote-desktop session detected. Allow its inbound service or tick the remote-access acknowledgement before blocking inbound traffic.".into(),
                    );
                    app.set_status_text("Firewall change blocked to prevent SSH lockout".into());
                    return;
                }
            }
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::set_input_policy(policy) {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "Inbound firewall policy updated; confirm safe apply if prompted".into(),
                    ));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not update inbound firewall policy: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    app.on_firewall_service_toggled({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |id, enabled| {
            let Some(app) = weak.upgrade() else { return };
            let cached = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone());
            let tx = tx.clone();
            let Some(cached) = cached else {
                app.set_status_text(
                    "Firewall services are unavailable because the daemon is not connected".into(),
                );
                return;
            };
            let mut services = cached.inbound_services.clone();
            let service_name = {
                let Some(service) = services
                    .iter_mut()
                    .find(|service| service.id == id.as_str())
                else {
                    app.set_status_text(format!("Unknown firewall service {id}").into());
                    return;
                };
                service.enabled = enabled;
                service.name.clone()
            };
            if firewall_ssh_cutoff_risk(&cached, &cached.input_policy, &services)
                && !app.get_firewall_risk_acknowledged()
            {
                app.set_firewall_error_text(
                    "Active SSH/remote-desktop session detected. Keep its inbound service enabled or tick the remote-access acknowledgement before disabling it.".into(),
                );
                app.set_status_text("Firewall change blocked to prevent SSH lockout".into());
                return;
            }
            std::thread::spawn(move || {
                match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Inbound service {} {}",
                            service_name,
                            if enabled { "enabled" } else { "disabled" }
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not update inbound service: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                }
            });
        }
    });

    app.on_firewall_add_custom_service({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let source_index = app.get_firewall_custom_source_index();
            if source_index == 1 && !app.get_firewall_custom_anyone_confirmed() {
                app.set_firewall_error_text(
                    "Opening a service to anyone requires the explicit anyone-exposure confirmation.".into(),
                );
                return;
            }
            let service = match custom_firewall_service(
                &app.get_firewall_custom_name(),
                &app.get_firewall_custom_ports(),
                app.get_firewall_custom_protocol_index(),
                source_index,
                &app.get_firewall_custom_cidr(),
                &app.get_firewall_custom_interface(),
            ) {
                Ok(service) => service,
                Err(e) => {
                    app.set_firewall_error_text(e.into());
                    return;
                }
            };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let mut services = cached.inbound_services.clone();
            if services.iter().any(|existing| {
                existing.id == service.id
                    || existing.name.eq_ignore_ascii_case(&service.name)
            }) {
                app.set_firewall_error_text("A service with this name already exists".into());
                return;
            }
            services.push(service);
            let tx = tx.clone();
            std::thread::spawn(move || {
                match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(
                            "Custom inbound service added".into(),
                        ));
                        let _ = tx.send(FirewallUiMessage::CustomServiceAdded);
                        let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not add custom inbound service: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                }
            });
        }
    });

    app.on_firewall_remove_service({
        let tx = firewall_tx.clone();
        move |id| {
            if !id.starts_with("custom-") {
                return;
            }
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let services = cached
                .inbound_services
                .into_iter()
                .filter(|service| service.id != id.as_str())
                .collect::<Vec<_>>();
            let tx = tx.clone();
            std::thread::spawn(
                move || match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(
                            "Custom inbound service removed".into(),
                        ));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not remove custom inbound service: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                },
            );
        }
    });

    app.on_firewall_listen_allow({
        let tx = firewall_tx.clone();
        move |key| {
            let Some((protocol, port_text)) = key.split_once(':') else {
                return;
            };
            let Ok(port) = port_text.parse::<u16>() else {
                return;
            };
            let protocol = protocol.to_string();
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut services = cached.inbound_services.clone();
            let existing = services.iter_mut().find(|service| {
                !service.id.starts_with("custom-")
                    && service
                        .ports
                        .iter()
                        .any(|range| port >= range.start && port <= range.end)
                    && (service.protocol == protocol.as_str() || service.protocol == "tcp_udp")
            });
            let service_id = if let Some(service) = existing {
                service.enabled = true;
                service.id.clone()
            } else {
                let id = format!("custom-listen-{protocol}-{port}");
                if let Some(service) = services.iter_mut().find(|service| service.id == id) {
                    service.enabled = true;
                } else {
                    services.push(snm_core::InboundService {
                        id: id.clone(),
                        name: format!("{} {port}/{protocol}", "Listening service"),
                        enabled: true,
                        ports: vec![snm_core::PortRange::single(port)],
                        protocol: protocol.clone().into(),
                        source: snm_core::InboundSource::Lan,
                        interface: None,
                    });
                }
                id
            };
            let tx = tx.clone();
            std::thread::spawn(
                move || match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Allowed inbound {port}/{protocol} from LAN ({service_id})"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not allow inbound listener: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                },
            );
        }
    });

    app.on_firewall_copy_ruleset({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let text = app.get_firewall_ruleset_text().to_string();
            let copied = !text.is_empty()
                && arboard::Clipboard::new()
                    .and_then(|mut clipboard| clipboard.set_text(text))
                    .is_ok();
            let _ = tx.send(FirewallUiMessage::Notice(if copied {
                "Firewall ruleset copied".into()
            } else {
                "Clipboard unavailable or ruleset is empty".into()
            }));
        }
    });

    app.on_firewall_confirm_apply({
        let tx = firewall_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::confirm_apply() {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "Firewall safe-apply configuration confirmed".into(),
                    ));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(status)));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not confirm firewall apply: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_port_ranges_and_custom_services_are_validated() {
        let ranges = parse_firewall_port_ranges("80, 8000-8010").unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[1].end, 8010);
        assert!(parse_firewall_port_ranges("9000-8000").is_err());
        assert!(parse_firewall_port_ranges("0").is_err());
        let service =
            custom_firewall_service("Game server", "27015", 1, 2, "192.168.1.0/24", "eno1")
                .unwrap();
        assert_eq!(service.protocol, "udp");
        assert!(matches!(
            service.source,
            snm_core::InboundSource::Cidr { .. }
        ));
        assert!(service.id.starts_with("custom-"));
    }
}
